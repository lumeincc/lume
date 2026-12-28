// SPDX-FileCopyrightText: 2026 LUME Inc.
// SPDX-License-Identifier: AGPL-3.0-only

#include "lume/vault/vault.hpp"

#include "lume/crypto/bytes.hpp"
#include "lume/wire/structures.hpp"
#include "support/expected.hpp"
#include "support/memory_vfs.hpp"
#include "support/store_fixture.hpp"
#include "support/vault_fixture.hpp"
#include "support/vault_fuzz.hpp"
#include "vault/store.hpp"

#include <sqlite3.h>

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <functional>
#include <ios>
#include <iterator>
#include <map>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace lume::vault {
namespace {

using crypto::Bytes;
using test::bytes_of;
using test::must;
using test::Rig;
using wire::HardwareMode;

constexpr RecordType contacts = 1;
constexpr RecordType sessions = 2;
constexpr RecordType peers = 3;
constexpr std::size_t peer_count = 20;
constexpr std::size_t small_count = 64;
constexpr std::size_t seeded_count = 3 + peer_count;
constexpr std::size_t large_count = 1 + small_count;
constexpr std::uint64_t pending_search_bound = 128;
constexpr std::string_view other_passphrase = "a second passphrase for the fuzzing seeds";
constexpr std::string_view open_corpus = "vault_open";
constexpr std::string_view scan_corpus = "vault_scan";
constexpr std::string_view wiped_seed = "wiped";
constexpr std::string_view damaged_seed = "damaged";
constexpr std::array<std::pair<std::string_view, std::size_t>, 5> seed_counts{{
    {"empty", 0}, {"records", seeded_count}, {"changed", seeded_count}, {"pending", seeded_count + 1}, {"large", large_count}}};

using Seeds = std::map<std::string, Bytes, std::less<>>;

void keyed(Rig& rig)
{
    rig.hardware().derive_secrets(bytes_of(test::vault_fuzz::key_seed));
}

Bytes image_of(const Rig& rig)
{
    const auto database = test::memory_vfs::content(rig.place().path()).value_or(Bytes{});
    const auto log = test::memory_vfs::content(rig.place().path("-wal")).value_or(Bytes{});
    return test::vault_fuzz::framed(database, log);
}

void seed_records(Vault& vault)
{
    must(vault.put(contacts, bytes_of("alice"), test::payload_of(1)));
    must(vault.put(contacts, bytes_of("bob"), test::payload_of(2, 300)));
    must(vault.put(sessions, bytes_of("alice"), test::payload_of(3, 5000)));
    for (std::size_t index = 0; index < peer_count; ++index) {
        must(vault.put(peers, bytes_of("peer-" + std::to_string(index)), test::payload_of(static_cast<std::uint8_t>(index), 20 + index)));
    }
}

void close_records(Rig& rig)
{
    auto vault = must(rig.create({}, test::vault_fuzz::passphrase));
    seed_records(vault);
    vault.lock();
    must(rig.unlock(test::vault_fuzz::passphrase)).lock();
}

Bytes pending_image(Rig& rig)
{
    const auto start = rig.snapshot();
    const auto id = bytes_of("carol");
    const auto payload = test::payload_of(4, 90);
    const std::vector<Change> changes{Change{.type = contacts, .id = id, .payload = crypto::ByteView(payload)}};
    for (std::uint64_t step = 0; step < pending_search_bound; ++step) {
        rig.restore(start);
        auto vault = must(rig.unlock(test::vault_fuzz::passphrase));
        test::memory_vfs::inject(test::failing_writes(SQLITE_IOERR_WRITE, test::memory_vfs::operations() + step));
        const auto written = vault.write(changes);
        test::heal_storage();
        if (written && vault.erasure_pending()) {
            auto image = image_of(rig);
            vault.lock();
            return image;
        }
    }
    throw std::runtime_error("no fault left a write committed and its checkpoint undone");
}

Seeds written()
{
    Seeds seeds;
    {
        Rig rig(HardwareMode::keystore);
        keyed(rig);
        must(rig.create({}, test::vault_fuzz::passphrase)).lock();
        seeds.emplace("empty", image_of(rig));
    }
    {
        Rig rig(HardwareMode::keystore);
        keyed(rig);
        close_records(rig);
        seeds.emplace("records", image_of(rig));
        {
            auto vault = must(rig.unlock(test::vault_fuzz::passphrase));
            must(vault.change_passphrase(test::vault_fuzz::passphrase, other_passphrase));
            must(vault.change_passphrase(other_passphrase, test::vault_fuzz::passphrase));
        }
        seeds.emplace("changed", image_of(rig));
        const auto stored = test::stored(rig.place());
        const auto smallest = std::ranges::min_element(stored.rows, {}, [](const test::StoredRow& row) { return row.record.size(); });
        auto damaged = smallest->record;
        damaged.back() ^= 1U;
        test::replace_in_file(rig.place(), smallest->record, damaged);
        seeds.emplace(std::string(damaged_seed), image_of(rig));
    }
    {
        Rig rig(HardwareMode::keystore);
        keyed(rig);
        close_records(rig);
        seeds.emplace("pending", pending_image(rig));
    }
    {
        Rig rig(HardwareMode::keystore);
        keyed(rig);
        auto vault = must(rig.create({}, test::vault_fuzz::passphrase));
        must(vault.put(sessions, bytes_of("largest"), test::payload_of(5, payload_bound)));
        test::fill(vault, contacts, small_count, 100);
        vault.lock();
        seeds.emplace("large", image_of(rig));
    }
    {
        Rig rig(HardwareMode::keystore);
        keyed(rig);
        close_records(rig);
        {
            auto store = must(Store::open_existing(rig.place().path(), rig.place().vfs()));
            if (store.mark_wiped().outcome != Outcome::committed) {
                throw std::runtime_error("the seed vault could not be marked wiped");
            }
            must(store.checkpoint());
        }
        seeds.emplace(std::string(wiped_seed), image_of(rig));
    }
    return seeds;
}

std::filesystem::path corpus(std::string_view name)
{
    return std::filesystem::path(LUME_FUZZ_CORPUS_DIR) / std::string(name);
}

Bytes read_file(const std::filesystem::path& file)
{
    std::ifstream input(file, std::ios::binary);
    return {std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
}

void write_file(const std::filesystem::path& file, crypto::ByteView bytes)
{
    std::filesystem::create_directories(file.parent_path());
    std::ofstream output(file, std::ios::binary | std::ios::trunc);
    for (const auto byte : bytes) {
        output.put(static_cast<char>(byte));
    }
    if (!output) {
        throw std::runtime_error("a seed could not be written");
    }
}

Seeds committed(std::string_view name)
{
    Seeds files;
    for (const auto& entry : std::filesystem::directory_iterator(corpus(name))) {
        if (entry.is_regular_file()) {
            files.emplace(entry.path().filename().string(), read_file(entry.path()));
        }
    }
    return files;
}

std::set<std::string, std::less<>> seed_names(bool with_wiped)
{
    std::set<std::string, std::less<>> names{std::string(damaged_seed)};
    for (const auto& [name, count] : seed_counts) {
        names.emplace(name);
    }
    if (with_wiped) {
        names.emplace(wiped_seed);
    }
    return names;
}

std::set<std::string, std::less<>> names_of(const Seeds& seeds)
{
    std::set<std::string, std::less<>> names;
    for (const auto& [name, image] : seeds) {
        names.insert(name);
    }
    return names;
}

std::optional<std::size_t> expected_count(std::string_view name)
{
    for (const auto& [seed, count] : seed_counts) {
        if (seed == name) {
            return count;
        }
    }
    return std::nullopt;
}

void expect_opened(std::string_view name, crypto::ByteView image)
{
    const auto found = test::vault_fuzz::open(image);
    if (name == wiped_seed) {
        EXPECT_EQ(test::error_of(found), Error::wiped);
        return;
    }
    ASSERT_TRUE(found.has_value());
    EXPECT_EQ(found->mode, HardwareMode::keystore);
}

void expect_scanned(std::string_view name, crypto::ByteView image)
{
    const auto scanned = test::vault_fuzz::scan(image);
    if (name == wiped_seed) {
        EXPECT_EQ(scanned.error, std::optional<Error>(Error::wiped));
        return;
    }
    EXPECT_EQ(scanned.error, std::nullopt);
    if (name == damaged_seed) {
        EXPECT_EQ(scanned.status, Status::integrity);
        EXPECT_GT(scanned.salvaged, 0U);
        return;
    }
    EXPECT_EQ(scanned.status, Status::open);
    EXPECT_EQ(std::optional<std::size_t>(scanned.read), expected_count(name));
    EXPECT_TRUE(scanned.wrote);
}

TEST(VaultFuzzSeeds, FrameADatabaseAndALogAndReadAnyInputBack)
{
    const auto database = test::payload_of(1, 300);
    const auto log = test::payload_of(2, 70);
    const auto input = test::vault_fuzz::framed(database, log);
    const auto image = test::vault_fuzz::unframed(input);
    EXPECT_EQ(Bytes(image.database.begin(), image.database.end()), database);
    EXPECT_EQ(Bytes(image.log.begin(), image.log.end()), log);
    const Bytes tiny{1, 2, 3};
    EXPECT_EQ(test::vault_fuzz::unframed(tiny).database.size(), 3U);
    EXPECT_TRUE(test::vault_fuzz::unframed(tiny).log.empty());
    const Bytes overlong{0xff, 0xff, 0xff, 0xff, 9, 9};
    EXPECT_EQ(test::vault_fuzz::unframed(overlong).database.size(), 2U);
    EXPECT_TRUE(test::vault_fuzz::unframed(overlong).log.empty());
}

TEST(VaultFuzzSeeds, OpenAndScanEveryKindOfVaultTheTestsWrite)
{
    const auto seeds = written();
    EXPECT_EQ(names_of(seeds), seed_names(true));
    for (const auto& [name, image] : seeds) {
        SCOPED_TRACE(name);
        expect_opened(name, image);
        expect_scanned(name, image);
    }
}

TEST(VaultFuzzSeeds, KeepTheCommittedCorpusOpenWithTheFuzzingKeys)
{
    const auto opened = committed(open_corpus);
    const auto scanned = committed(scan_corpus);
    EXPECT_EQ(names_of(opened), seed_names(true));
    EXPECT_EQ(names_of(scanned), seed_names(false));
    for (const auto& [name, image] : opened) {
        SCOPED_TRACE(name);
        expect_opened(name, image);
    }
    for (const auto& [name, image] : scanned) {
        SCOPED_TRACE(name);
        expect_scanned(name, image);
    }
}

TEST(VaultFuzzSeeds, DISABLED_WriteTheCorpus)
{
    for (const auto& [name, image] : written()) {
        write_file(corpus(open_corpus) / name, image);
        if (name != wiped_seed) {
            write_file(corpus(scan_corpus) / name, image);
        }
    }
}

}
}
