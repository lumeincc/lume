// SPDX-FileCopyrightText: 2026 LUME Inc.
// SPDX-License-Identifier: AGPL-3.0-only

#include "lume/vault/vault.hpp"

#include "lume/crypto/bytes.hpp"
#include "lume/wire/structures.hpp"
#include "support/expected.hpp"
#include "support/fake_hardware.hpp"
#include "support/memory_vfs.hpp"
#include "support/store_fixture.hpp"
#include "support/vault_fixture.hpp"
#include "vault/records.hpp"
#include "vault/vault_internal.hpp"

#include <sqlite3.h>

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <ranges>
#include <set>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace lume::vault {
namespace {

using crypto::Bytes;
using test::bytes_of;
using test::error_of;
using test::first_passphrase;
using test::must;
using test::Rig;
using test::second_passphrase;
using test::significant;
using wire::HardwareMode;

constexpr RecordType contacts = 1;
constexpr RecordType sessions = 2;
constexpr std::array<RecordType, 2> record_types{contacts, sessions};
constexpr std::size_t large_records = 9;
constexpr std::size_t few_records = 6;
constexpr std::size_t reclaim_floor = 256;
constexpr std::size_t page_bytes = 4096;
constexpr std::uint64_t broken_search_bound = 64;

class VaultRecordCalls : public ::testing::TestWithParam<HardwareMode> {};

INSTANTIATE_TEST_SUITE_P(Modes, VaultRecordCalls, ::testing::ValuesIn(test::vault_modes),
    [](const ::testing::TestParamInfo<HardwareMode>& instance) { return test::mode_name(instance.param); });

test::Contents seeded_contents()
{
    return {{{contacts, bytes_of("alice")}, test::payload_of(1)}, {{contacts, bytes_of("bob")}, test::payload_of(2, 300)},
        {{sessions, bytes_of("alice")}, test::payload_of(3, 5000)}};
}

void seed(Vault& vault)
{
    for (const auto& [key, payload] : seeded_contents()) {
        must(vault.put(key.first, key.second, payload));
    }
}

void close_seeded(Rig& rig)
{
    auto vault = must(rig.create());
    seed(vault);
    vault.lock();
}

const test::StoredRow& row_of_size(const test::Stored& stored, std::size_t size)
{
    const auto found = std::ranges::find_if(stored.rows, [size](const test::StoredRow& row) { return row.record.size() == size; });
    if (found == stored.rows.end()) {
        throw std::runtime_error("no stored record has the size the test looks for");
    }
    return *found;
}

std::size_t verified_count(Vault& vault, std::size_t& exported)
{
    std::size_t verified = 0;
    const auto salvaged = vault.salvage([&verified](const Salvaged& record) { verified += record.verified ? 1 : 0; });
    exported = salvaged.value_or(0);
    return verified;
}

TEST_P(VaultRecordCalls, PutsGetsAndRemovesRecordsThatOutliveTheSession)
{
    Rig rig(GetParam());
    {
        auto vault = must(rig.create());
        seed(vault);
        EXPECT_EQ(test::contents_of(vault, record_types), seeded_contents());
        EXPECT_TRUE(test::log_is_empty(rig.place()));
        EXPECT_FALSE(vault.erasure_pending());
        EXPECT_TRUE(vault.put(contacts, bytes_of("alice"), test::payload_of(4, 700)).has_value());
        EXPECT_TRUE(vault.remove(contacts, bytes_of("bob")).has_value());
        EXPECT_EQ(test::read(vault, contacts, bytes_of("alice")), std::optional<Bytes>(test::payload_of(4, 700)));
        EXPECT_EQ(test::read(vault, contacts, bytes_of("bob")), std::nullopt);
    }
    EXPECT_EQ(test::stored(rig.place()).rows.size(), 2U);
    auto vault = must(rig.unlock());
    const test::Contents expected{{{contacts, bytes_of("alice")}, test::payload_of(4, 700)},
        {{sessions, bytes_of("alice")}, test::payload_of(3, 5000)}};
    EXPECT_EQ(test::contents_of(vault, record_types), expected);
}

TEST_P(VaultRecordCalls, WritesInsertsRewritesAndRemovalsAsOneChange)
{
    Rig rig(GetParam());
    close_seeded(rig);
    const auto carol = bytes_of("carol");
    const auto alice = bytes_of("alice");
    const auto bob = bytes_of("bob");
    const auto rewritten = test::payload_of(5, 2000);
    const auto added = test::payload_of(6, 10);
    {
        auto vault = must(rig.unlock());
        const std::array changes{Change{.type = contacts, .id = alice, .payload = crypto::ByteView(rewritten)},
            Change{.type = contacts, .id = bob, .payload = std::nullopt},
            Change{.type = contacts, .id = carol, .payload = crypto::ByteView(added)},
            Change{.type = sessions, .id = carol, .payload = std::nullopt}};
        EXPECT_TRUE(vault.write(changes).has_value());
        EXPECT_TRUE(test::log_is_empty(rig.place()));
    }
    auto vault = must(rig.unlock());
    const test::Contents expected{{{contacts, alice}, rewritten}, {{contacts, carol}, added},
        {{sessions, alice}, test::payload_of(3, 5000)}};
    EXPECT_EQ(test::contents_of(vault, record_types), expected);
}

TEST(VaultRecordCalls, ChecksEveryChangeBeforeAnyStorage)
{
    Rig rig(HardwareMode::keystore);
    auto vault = must(rig.create());
    seed(vault);
    const auto id = bytes_of("id");
    const Bytes long_id(record_id_bound + 1, 1);
    const Bytes largest(payload_bound, 3);
    const Bytes too_large(payload_bound + 1, 3);
    std::vector<Bytes> ids;
    for (unsigned index = 0; index <= changes_bound; ++index) {
        ids.push_back(bytes_of("id-" + std::to_string(index)));
    }
    std::vector<Change> many;
    std::vector<Change> heavy;
    for (std::size_t index = 0; index < ids.size(); ++index) {
        many.push_back(Change{.type = contacts, .id = ids.at(index), .payload = crypto::ByteView(id)});
        if (index * payload_bound <= batch_payload_bound) {
            heavy.push_back(Change{.type = contacts, .id = ids.at(index), .payload = crypto::ByteView(largest)});
        }
    }
    const std::array twice{Change{.type = contacts, .id = id, .payload = crypto::ByteView(id)},
        Change{.type = contacts, .id = id, .payload = std::nullopt}};
    const auto operations = test::memory_vfs::operations();
    EXPECT_EQ(error_of(vault.put(0, id, id)), Error::invalid_parameters);
    EXPECT_EQ(error_of(vault.put(contacts, long_id, id)), Error::invalid_parameters);
    EXPECT_EQ(error_of(vault.remove(0, id)), Error::invalid_parameters);
    EXPECT_EQ(error_of(vault.put(contacts, id, too_large)), Error::record_too_large);
    EXPECT_EQ(error_of(vault.write(twice)), Error::invalid_parameters);
    EXPECT_EQ(error_of(vault.write(many)), Error::invalid_parameters);
    EXPECT_EQ(error_of(vault.write(heavy)), Error::invalid_parameters);
    EXPECT_EQ(error_of(vault.get(0, id)), Error::invalid_parameters);
    EXPECT_EQ(error_of(vault.get(contacts, long_id)), Error::invalid_parameters);
    EXPECT_EQ(error_of(vault.list(0)), Error::invalid_parameters);
    EXPECT_EQ(test::memory_vfs::operations(), operations);
    EXPECT_EQ(vault.status(), Status::open);
    many.pop_back();
    EXPECT_TRUE(vault.write(many).has_value());
    EXPECT_TRUE(vault.put(contacts, id, largest).has_value());
    EXPECT_EQ(test::read(vault, contacts, id), std::optional<Bytes>(largest));
}

TEST(VaultRecordCalls, AnswersAnAbsentRecordAndItsRemovalWithoutTheFile)
{
    Rig rig(HardwareMode::keystore);
    auto vault = must(rig.create());
    seed(vault);
    const auto operations = test::memory_vfs::operations();
    test::memory_vfs::inject(test::failing_reads(SQLITE_IOERR_READ));
    EXPECT_EQ(test::read(vault, contacts, bytes_of("nobody")), std::nullopt);
    EXPECT_EQ(test::read(vault, 9, bytes_of("alice")), std::nullopt);
    EXPECT_TRUE(vault.remove(contacts, bytes_of("nobody")).has_value());
    EXPECT_TRUE(vault.write({}).has_value());
    test::heal_storage();
    EXPECT_EQ(test::memory_vfs::operations(), operations);
}

TEST(VaultRecordCalls, ListsTheIdsOfOneTypeInByteOrder)
{
    Rig rig(HardwareMode::software);
    auto vault = must(rig.create());
    const std::vector<Bytes> ids{Bytes{}, Bytes{0x00}, Bytes{0x00, 0x00}, Bytes{0x01}, Bytes(record_id_bound, 0xff), bytes_of("zed")};
    for (const auto& id : std::views::reverse(ids)) {
        must(vault.put(contacts, id, id));
    }
    must(vault.put(sessions, bytes_of("other"), bytes_of("other")));
    const auto listed = must(vault.list(contacts));
    ASSERT_EQ(listed.size(), ids.size());
    std::vector<Bytes> seen;
    seen.reserve(listed.size());
    for (std::size_t index = 0; index < listed.size(); ++index) {
        const auto id = listed.at(index);
        seen.emplace_back(id.begin(), id.end());
    }
    std::vector<Bytes> sorted = ids;
    std::ranges::sort(sorted, test::ByteOrder{});
    EXPECT_EQ(seen, sorted);
    EXPECT_TRUE(listed.at(listed.size()).empty());
    EXPECT_EQ(must(vault.list(3)).size(), 0U);
    EXPECT_EQ(must(vault.list(sessions)).size(), 1U);
}

TEST(VaultRecordCalls, HoldsThirtyTwoLiveTypesAndRefusesAThirtyThird)
{
    Rig rig(HardwareMode::keystore);
    auto vault = must(rig.create());
    const auto id = bytes_of("id");
    for (unsigned type = 1; type <= live_types_bound; ++type) {
        must(vault.put(static_cast<RecordType>(type), id, id));
    }
    EXPECT_EQ(error_of(vault.put(200, id, id)), Error::invalid_parameters);
    EXPECT_EQ(vault.status(), Status::open);
    must(vault.remove(1, id));
    EXPECT_TRUE(vault.put(200, id, id).has_value());
    vault.lock();
    auto reopened = must(rig.unlock());
    EXPECT_EQ(test::read(reopened, 200, id), std::optional<Bytes>(id));
    EXPECT_EQ(test::read(reopened, 1, id), std::nullopt);
}

TEST(VaultRecordCalls, KeepsTheSessionOpenWhenAWriteIsRolledBack)
{
    Rig rig(HardwareMode::keystore);
    close_seeded(rig);
    auto vault = must(rig.unlock());
    test::memory_vfs::inject(test::failing_reads(SQLITE_IOERR_READ));
    EXPECT_EQ(error_of(vault.put(contacts, bytes_of("bob"), test::payload_of(8))), Error::storage);
    test::heal_storage();
    EXPECT_EQ(vault.status(), Status::open);
    EXPECT_EQ(test::contents_of(vault, record_types), seeded_contents());
    EXPECT_TRUE(vault.put(contacts, bytes_of("bob"), test::payload_of(8)).has_value());
    EXPECT_EQ(test::read(vault, contacts, bytes_of("bob")), std::optional<Bytes>(test::payload_of(8)));
}

TEST(VaultRecordCalls, ReportsAReadErrorWithoutChangingTheStatus)
{
    Rig rig(HardwareMode::tpm);
    close_seeded(rig);
    auto vault = must(rig.unlock());
    test::memory_vfs::inject(test::failing_reads(SQLITE_IOERR_READ));
    EXPECT_EQ(error_of(vault.get(contacts, bytes_of("bob"))), Error::storage);
    test::heal_storage();
    EXPECT_EQ(vault.status(), Status::open);
    EXPECT_EQ(test::read(vault, contacts, bytes_of("bob")), std::optional<Bytes>(test::payload_of(2, 300)));
}

void expect_broken(Vault& vault)
{
    EXPECT_EQ(vault.status(), Status::broken);
    EXPECT_EQ(error_of(vault.get(contacts, bytes_of("alice"))), Error::broken);
    EXPECT_EQ(error_of(vault.list(contacts)), Error::broken);
    EXPECT_EQ(error_of(vault.put(contacts, bytes_of("alice"), test::payload_of(1))), Error::broken);
    EXPECT_EQ(error_of(vault.change_passphrase(first_passphrase, second_passphrase)), Error::broken);
    EXPECT_EQ(error_of(vault.salvage([](const Salvaged&) {})), Error::broken);
}

TEST_P(VaultRecordCalls, BreaksTheSessionWhenAWriteOutcomeIsNotKnown)
{
    Rig rig(GetParam());
    close_seeded(rig);
    const auto closed = rig.snapshot();
    const auto rewritten = test::payload_of(7, 100);
    std::uint64_t span = 0;
    {
        auto vault = must(rig.unlock());
        const auto start = test::memory_vfs::operations();
        must(vault.put(contacts, bytes_of("alice"), rewritten));
        span = test::memory_vfs::operations() - start;
    }
    auto after = seeded_contents();
    after.at({contacts, bytes_of("alice")}) = rewritten;
    std::set<std::string> seen;
    for (const auto code : {SQLITE_IOERR_WRITE, SQLITE_FULL}) {
        for (std::uint64_t step = 0; step <= span; ++step) {
            rig.restore(closed);
            auto vault = must(rig.unlock());
            test::memory_vfs::inject(test::failing_writes(code, test::memory_vfs::operations() + step));
            const auto written = vault.put(contacts, bytes_of("alice"), rewritten);
            test::heal_storage();
            if (written) {
                seen.insert(vault.erasure_pending() ? "pending" : "done");
                EXPECT_EQ(test::contents_of(vault, record_types), after) << step;
            } else {
                EXPECT_EQ(written.error(), code == SQLITE_FULL ? Error::storage_full : Error::storage) << step;
                seen.insert(vault.status() == Status::broken ? "broken" : "refused");
                if (vault.status() == Status::broken) {
                    expect_broken(vault);
                }
            }
            vault.lock();
            auto reopened = must(rig.unlock());
            const auto contents = test::contents_of(reopened, record_types);
            EXPECT_TRUE(contents == after || (!written && contents == seeded_contents())) << step;
        }
    }
    EXPECT_TRUE(seen.contains("broken"));
    EXPECT_TRUE(seen.contains("pending"));
    EXPECT_TRUE(seen.contains("done"));
}

std::optional<std::uint64_t> pending_step(Rig& rig, const test::Snapshot& closed)
{
    for (std::uint64_t step = 0; step < 64; ++step) {
        rig.restore(closed);
        auto vault = must(rig.unlock());
        test::memory_vfs::inject(test::failing_writes(SQLITE_IOERR_WRITE, test::memory_vfs::operations() + step));
        const auto written = vault.put(contacts, bytes_of("dave"), test::payload_of(9));
        test::heal_storage();
        if (written && vault.erasure_pending()) {
            return step;
        }
    }
    return std::nullopt;
}

Vault pending_write(Rig& rig, std::uint64_t step)
{
    auto vault = must(rig.unlock());
    test::memory_vfs::inject(test::failing_writes(SQLITE_IOERR_WRITE, test::memory_vfs::operations() + step));
    const auto written = vault.put(contacts, bytes_of("dave"), test::payload_of(9));
    test::heal_storage();
    if (!written || !vault.erasure_pending()) {
        throw std::runtime_error("the fault did not leave a committed write with its checkpoint undone");
    }
    return vault;
}

TEST(VaultRecordCalls, KeepsTheErasurePendingUntilACheckpointSucceeds)
{
    Rig rig(HardwareMode::keystore);
    close_seeded(rig);
    const auto closed = rig.snapshot();
    const auto step = pending_step(rig, closed);
    if (!step) {
        FAIL() << "no fault left a write committed and its checkpoint undone";
    }
    for (const bool writes_again : {true, false}) {
        rig.restore(closed);
        auto vault = must(rig.unlock());
        test::memory_vfs::inject(test::failing_writes(SQLITE_IOERR_WRITE, test::memory_vfs::operations() + *step));
        EXPECT_TRUE(vault.put(contacts, bytes_of("dave"), test::payload_of(9)).has_value());
        test::heal_storage();
        EXPECT_TRUE(vault.erasure_pending());
        EXPECT_FALSE(test::log_is_empty(rig.place()));
        EXPECT_EQ(vault.status(), Status::open);
        if (writes_again) {
            EXPECT_TRUE(vault.put(contacts, bytes_of("erin"), test::payload_of(10)).has_value());
        } else {
            vault.lock();
        }
        EXPECT_FALSE(vault.erasure_pending());
        EXPECT_TRUE(test::log_is_empty(rig.place()));
    }
}

TEST(VaultRecordCalls, RunsThePendingCheckpointWhenTheVaultIsDestroyedOrReplaced)
{
    Rig rig(HardwareMode::keystore);
    close_seeded(rig);
    const auto closed = rig.snapshot();
    const auto step = pending_step(rig, closed);
    if (!step) {
        FAIL() << "no fault left a write committed and its checkpoint undone";
    }
    rig.restore(closed);
    {
        const auto vault = pending_write(rig, *step);
        EXPECT_FALSE(test::log_is_empty(rig.place()));
    }
    EXPECT_TRUE(test::log_is_empty(rig.place()));
    rig.restore(closed);
    test::FakeHardware other(test::FakePlatform::android);
    auto vault = pending_write(rig, *step);
    EXPECT_FALSE(test::log_is_empty(rig.place()));
    vault = must(vault::detail::Flows::create(
        "other.db", other, Platform::android, first_passphrase, Protection::hardware, {}, rig.environment()));
    EXPECT_TRUE(test::log_is_empty(rig.place()));
    EXPECT_EQ(vault.status(), Status::open);
}

TEST(VaultRecordCalls, LocksABrokenSessionWithoutACheckpoint)
{
    Rig rig(HardwareMode::keystore);
    close_seeded(rig);
    const auto closed = rig.snapshot();
    const auto step = pending_step(rig, closed);
    if (!step) {
        FAIL() << "no fault left a write committed and its checkpoint undone";
    }
    for (std::uint64_t second = 0; second < 64; ++second) {
        rig.restore(closed);
        auto vault = pending_write(rig, *step);
        test::memory_vfs::inject(test::failing_writes(SQLITE_IOERR_WRITE, test::memory_vfs::operations() + second));
        [[maybe_unused]] const auto written = vault.put(contacts, bytes_of("erin"), test::payload_of(10));
        test::heal_storage();
        if (vault.status() != Status::broken) {
            continue;
        }
        EXPECT_TRUE(vault.erasure_pending());
        const auto files = significant(test::memory_vfs::files());
        vault.lock();
        EXPECT_EQ(significant(test::memory_vfs::files()), files);
        must(rig.unlock()).lock();
        EXPECT_TRUE(test::log_is_empty(rig.place()));
        return;
    }
    FAIL() << "no fault left the session broken after a pending checkpoint";
}

TEST(VaultRecordCalls, RefusesAWrongPassphraseWithoutTouchingALogThatHoldsFrames)
{
    Rig rig(HardwareMode::keystore);
    close_seeded(rig);
    const auto closed = rig.snapshot();
    const auto step = pending_step(rig, closed);
    if (!step) {
        FAIL() << "no fault left a write committed and its checkpoint undone";
    }
    rig.restore(closed);
    {
        auto vault = pending_write(rig, *step);
        test::memory_vfs::inject(test::failing_writes(SQLITE_IOERR_WRITE, test::memory_vfs::operations()));
        vault.lock();
        test::heal_storage();
        EXPECT_TRUE(vault.erasure_pending());
    }
    EXPECT_FALSE(test::log_is_empty(rig.place()));
    const auto files = significant(test::memory_vfs::files());
    EXPECT_EQ(error_of(rig.unlock(second_passphrase)), Error::wrong_passphrase);
    EXPECT_EQ(significant(test::memory_vfs::files()), files);
    auto vault = must(rig.unlock());
    EXPECT_EQ(test::read(vault, contacts, bytes_of("dave")), std::optional<Bytes>(test::payload_of(9)));
    vault.lock();
    EXPECT_TRUE(test::log_is_empty(rig.place()));
}

void remove_fillers(Vault& vault, RecordType type, std::size_t count)
{
    std::vector<Bytes> ids;
    ids.reserve(count);
    for (std::size_t index = 0; index < count; ++index) {
        ids.push_back(bytes_of("filler-" + std::to_string(index)));
    }
    std::vector<Change> changes;
    changes.reserve(count);
    for (const auto& id : ids) {
        changes.push_back(Change{.type = type, .id = id, .payload = std::nullopt});
    }
    must(vault.write(changes));
}

std::size_t file_size(const Rig& rig)
{
    const auto bytes = test::memory_vfs::content(rig.place().path());
    return bytes ? bytes->size() : 0;
}

void close_large(Rig& rig)
{
    auto vault = must(rig.create());
    test::fill(vault, sessions, large_records, payload_bound);
    must(vault.put(contacts, bytes_of("kept"), test::payload_of(4)));
}

TEST(VaultRecordCalls, GivesBackTheSpaceOfRemovedRecordsWhenItLocks)
{
    Rig rig(HardwareMode::keystore);
    close_large(rig);
    auto vault = must(rig.unlock());
    remove_fillers(vault, sessions, large_records);
    const auto full = file_size(rig);
    vault.lock();
    EXPECT_LE(file_size(rig) + (reclaim_floor * page_bytes), full);
    EXPECT_FALSE(vault.erasure_pending());
    EXPECT_TRUE(test::log_is_empty(rig.place()));
    auto opened = must(rig.unlock());
    EXPECT_EQ(test::contents_of(opened, record_types), (test::Contents{{{contacts, bytes_of("kept")}, test::payload_of(4)}}));
}

TEST(VaultRecordCalls, KeepsTheFileSizeWhileFewPagesAreFree)
{
    Rig rig(HardwareMode::keystore);
    close_large(rig);
    auto vault = must(rig.unlock());
    remove_fillers(vault, sessions, few_records);
    const auto full = file_size(rig);
    vault.lock();
    EXPECT_EQ(file_size(rig), full);
    EXPECT_TRUE(test::log_is_empty(rig.place()));
}

TEST(VaultRecordCalls, LeavesTheFileAsItIsWhenItLocksAfterDamage)
{
    Rig rig(HardwareMode::keystore);
    close_large(rig);
    const auto kept = row_of_size(test::stored(rig.place()), record_minimum);
    auto vault = must(rig.unlock());
    auto changed = kept.record;
    changed.back() ^= 1U;
    test::replace_in_file(rig.place(), kept.record, changed);
    remove_fillers(vault, sessions, large_records);
    EXPECT_EQ(error_of(vault.get(contacts, bytes_of("kept"))), Error::integrity);
    const auto before = test::memory_vfs::files();
    vault.lock();
    EXPECT_EQ(test::memory_vfs::content(rig.place().path()), before.at(rig.place().path()).current);
}

TEST(VaultRecordCalls, LeavesTheVacuumToALaterLockWhileACheckpointIsPending)
{
    Rig rig(HardwareMode::keystore);
    close_large(rig);
    auto vault = must(rig.unlock());
    test::memory_vfs::inject(test::MemoryFaults{
        .read = 0, .write = SQLITE_IOERR_WRITE, .open = 0, .busy_locks = 0, .after = 0, .file = rig.place().path()});
    remove_fillers(vault, sessions, large_records);
    EXPECT_TRUE(vault.erasure_pending());
    const auto full = file_size(rig);
    const auto log = test::memory_vfs::content(rig.place().path("-wal"));
    vault.lock();
    test::heal_storage();
    EXPECT_TRUE(vault.erasure_pending());
    EXPECT_EQ(file_size(rig), full);
    EXPECT_EQ(test::memory_vfs::content(rig.place().path("-wal")), log);
    must(rig.unlock()).lock();
    EXPECT_LE(file_size(rig) + (reclaim_floor * page_bytes), full);
    EXPECT_TRUE(test::log_is_empty(rig.place()));
}

TEST(VaultRecordCalls, LocksABrokenSessionWithoutAVacuum)
{
    Rig rig(HardwareMode::keystore);
    close_large(rig);
    const auto closed = rig.snapshot();
    for (std::uint64_t step = 0; step < broken_search_bound; ++step) {
        rig.restore(closed);
        auto vault = must(rig.unlock());
        remove_fillers(vault, sessions, large_records);
        test::memory_vfs::inject(test::failing_writes(SQLITE_IOERR_WRITE, test::memory_vfs::operations() + step));
        [[maybe_unused]] const auto written = vault.put(contacts, bytes_of("erin"), test::payload_of(10));
        test::heal_storage();
        if (vault.status() != Status::broken || vault.erasure_pending()) {
            continue;
        }
        const auto files = significant(test::memory_vfs::files());
        vault.lock();
        EXPECT_EQ(significant(test::memory_vfs::files()), files);
        must(rig.unlock()).lock();
        EXPECT_TRUE(test::log_is_empty(rig.place()));
        return;
    }
    FAIL() << "no fault left the session broken with its checkpoints done";
}

TEST(VaultRecordCalls, WipesWithoutGivingBackTheSpaceFirst)
{
    Rig rig(HardwareMode::keystore);
    close_large(rig);
    auto vault = must(rig.unlock());
    remove_fillers(vault, sessions, large_records);
    const auto full = file_size(rig);
    const auto path = rig.place().path();
    std::set<std::size_t> sizes;
    test::memory_vfs::observe([&sizes, &path](const test::MemoryFiles& files) {
        if (const auto found = files.find(path); found != files.end()) {
            sizes.insert(found->second.current.size());
        }
    });
    const auto wiped = vault.lock_and_wipe();
    test::memory_vfs::observe({});
    EXPECT_TRUE(wiped.has_value());
    EXPECT_EQ(sizes, std::set<std::size_t>{full});
    EXPECT_FALSE(test::vault_files_exist(rig.place()));
}

TEST_P(VaultRecordCalls, StopsAtABodyChangedWhileTheVaultIsOpen)
{
    Rig rig(GetParam());
    close_seeded(rig);
    const auto alice = row_of_size(test::stored(rig.place()), record_minimum);
    auto vault = must(rig.unlock());
    auto changed = alice.record;
    changed.back() ^= 1U;
    test::replace_in_file(rig.place(), alice.record, changed);
    EXPECT_EQ(test::read(vault, contacts, bytes_of("bob")), std::optional<Bytes>(test::payload_of(2, 300)));
    EXPECT_EQ(error_of(vault.get(contacts, bytes_of("alice"))), Error::integrity);
    EXPECT_EQ(vault.status(), Status::integrity);
    EXPECT_EQ(error_of(vault.get(contacts, bytes_of("bob"))), Error::integrity);
    EXPECT_EQ(error_of(vault.list(contacts)), Error::integrity);
    EXPECT_EQ(error_of(vault.put(contacts, bytes_of("bob"), test::payload_of(1))), Error::integrity);
    EXPECT_EQ(error_of(vault.change_passphrase(first_passphrase, second_passphrase)), Error::integrity);
    std::size_t exported = 0;
    EXPECT_EQ(verified_count(vault, exported), 2U);
    EXPECT_EQ(exported, 2U);
    EXPECT_EQ(error_of(vault.salvage(SalvageSink{})), Error::invalid_parameters);
}

TEST_P(VaultRecordCalls, CatchesAnOlderBodyWhenItWritesOverIt)
{
    Rig rig(GetParam());
    close_seeded(rig);
    const auto older = row_of_size(test::stored(rig.place()), record_minimum);
    {
        auto vault = must(rig.unlock());
        must(vault.put(contacts, bytes_of("alice"), test::payload_of(11)));
    }
    const auto current = row_of_size(test::stored(rig.place()), record_minimum);
    ASSERT_EQ(current.slot, older.slot);
    auto vault = must(rig.unlock());
    test::replace_in_file(rig.place(), current.record, older.record);
    const auto before = test::memory_vfs::files();
    EXPECT_EQ(error_of(vault.put(contacts, bytes_of("alice"), test::payload_of(12))), Error::integrity);
    EXPECT_EQ(vault.status(), Status::integrity);
    EXPECT_EQ(error_of(vault.put(contacts, bytes_of("bob"), test::payload_of(12))), Error::integrity);
    std::size_t exported = 0;
    EXPECT_EQ(verified_count(vault, exported), 2U);
    EXPECT_EQ(exported, 2U);
    vault.lock();
    EXPECT_EQ(test::memory_vfs::content(rig.place().path()), before.at(rig.place().path()).current);
}

TEST_P(VaultRecordCalls, CallsABodyMissingFromTheFileDamage)
{
    Rig rig(GetParam());
    close_seeded(rig);
    {
        const test::Side side(rig.place());
        side.run("DELETE FROM body WHERE length(record) = 296");
    }
    auto vault = must(rig.unlock());
    EXPECT_EQ(vault.status(), Status::open);
    EXPECT_EQ(error_of(vault.get(contacts, bytes_of("alice"))), Error::integrity);
    EXPECT_EQ(vault.status(), Status::integrity);
    std::size_t exported = 0;
    EXPECT_EQ(verified_count(vault, exported), 2U);
    EXPECT_EQ(exported, 2U);
}

TEST(VaultRecordCalls, SalvagesOnlyAfterAnIntegrityFailure)
{
    Rig rig(HardwareMode::keystore);
    auto vault = must(rig.create());
    seed(vault);
    EXPECT_EQ(error_of(vault.salvage([](const Salvaged&) {})), Error::invalid_parameters);
    EXPECT_EQ(vault.status(), Status::open);
}

}
}
