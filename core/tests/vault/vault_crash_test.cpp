// SPDX-FileCopyrightText: 2026 LUME Inc.
// SPDX-License-Identifier: AGPL-3.0-only

#include "lume/vault/vault.hpp"

#include "lume/crypto/bytes.hpp"
#include "lume/crypto/encoding.hpp"
#include "lume/crypto/hash.hpp"
#include "lume/crypto/random.hpp"
#include "lume/vault/hardware.hpp"
#include "lume/wire/structures.hpp"
#include "support/expected.hpp"
#include "support/fake_hardware.hpp"
#include "support/memory_vfs.hpp"
#include "support/random_stream.hpp"
#include "support/store_fixture.hpp"
#include "support/vault_fixture.hpp"
#include "vault/keys.hpp"
#include "vault/vault_internal.hpp"

#include <sqlite3.h>

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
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
constexpr std::string_view stranger = "a passphrase that opens no vault here";
constexpr std::size_t sector_size = 512;
constexpr std::uint64_t torn_variants = 2;
constexpr std::uint64_t later_epoch = 3;
constexpr std::uint64_t stale_epoch = 7;
constexpr std::uint64_t pending_search_bound = 128;
constexpr std::size_t large_batch = changes_bound;
constexpr std::size_t spacious_records = 9;
constexpr std::size_t reclaim_floor = 256;
constexpr std::size_t page_bytes = 4096;
constexpr int crash_levels = LUME_VAULT_CRASH_LEVELS;
constexpr std::array<std::uint8_t, 8> journal_magic{0xd9, 0xd5, 0x05, 0xf9, 0x20, 0xa1, 0x63, 0xd7};

enum class Kind : std::uint8_t {
    create = 1,
    unlock = 2,
    write = 3,
    change = 4,
    lock = 5,
    wipe = 6,
};

enum class Crash : std::uint8_t {
    kill = 1,
    power = 2,
    torn = 3,
};

struct Entry {
    std::function<Result<Found>()> inspect;
    std::function<Result<Vault>(std::string_view)> unlock;
    std::function<Result<Vault>(std::string_view, std::span<const Change>)> create;
    std::function<Result<void>()> wipe;
};

using Arm = std::function<void()>;
using Run = std::function<void(const Entry&, const Arm&)>;

struct Scenario {
    std::string name;
    Kind kind = Kind::unlock;
    std::uint64_t epoch = 0;
    test::Contents before;
    test::Contents after;
    std::string_view passphrase = first_passphrase;
    std::string_view next = first_passphrase;
    std::string_view refused = stranger;
    Run run;
    std::vector<Crash> crashes{Crash::kill, Crash::power};
    std::uint64_t tears = torn_variants;
    std::function<void()> settled = nullptr;
};

using Recover = std::function<void(const test::Snapshot&, const Scenario&)>;

struct Edit {
    RecordType type = 0;
    Bytes id;
    std::optional<Bytes> payload;
};

using Edits = std::vector<Edit>;
using Fingerprint = crypto::ByteArray<crypto::sha256_size>;

std::string error_name(Error error)
{
    return "error " + std::to_string(static_cast<int>(error));
}

std::string crash_name(Crash crash)
{
    switch (crash) {
    case Crash::kill:
        return "kill";
    case Crash::power:
        return "power loss";
    case Crash::torn:
        break;
    }
    return "torn writes";
}

Entry flows_of(Rig& rig)
{
    return Entry{
        .inspect = [&rig] { return rig.inspect(); },
        .unlock = [&rig](std::string_view passphrase) { return rig.unlock(passphrase); },
        .create = [&rig](std::string_view passphrase, std::span<const Change> initial) { return rig.create(initial, passphrase); },
        .wipe = [&rig] { return rig.wipe(); },
    };
}

Entry public_api_of(Rig& rig)
{
    return Entry{
        .inspect = [&rig] { return Vault::inspect(rig.place().path(), rig.hardware(), rig.platform()); },
        .unlock =
            [&rig](std::string_view passphrase) {
                return Vault::unlock(rig.place().path(), rig.hardware(), rig.platform(), passphrase);
            },
        .create =
            [&rig](std::string_view passphrase, std::span<const Change> initial) {
                return Vault::create(rig.place().path(), rig.hardware(), rig.platform(), passphrase,
                    test::setup_of(rig.mode()).protection, initial);
            },
        .wipe = [&rig] { return Vault::wipe(rig.place().path(), rig.hardware()); },
    };
}

test::Contents seeded()
{
    return {{{contacts, bytes_of("alice")}, test::payload_of(1)}, {{contacts, bytes_of("bob")}, test::payload_of(2, 300)},
        {{sessions, bytes_of("alice")}, test::payload_of(3, 5000)}};
}

Edits puts_of(const test::Contents& contents)
{
    Edits edits;
    edits.reserve(contents.size());
    for (const auto& [key, payload] : contents) {
        edits.push_back(Edit{.type = key.first, .id = key.second, .payload = payload});
    }
    return edits;
}

std::vector<Change> changes_of(const Edits& edits)
{
    std::vector<Change> changes;
    changes.reserve(edits.size());
    for (const auto& edit : edits) {
        changes.push_back(Change{.type = edit.type,
            .id = edit.id,
            .payload = edit.payload ? std::optional<crypto::ByteView>(*edit.payload) : std::nullopt});
    }
    return changes;
}

test::Contents applied(test::Contents contents, const Edits& edits)
{
    for (const auto& edit : edits) {
        const std::pair key(edit.type, edit.id);
        if (edit.payload) {
            contents.insert_or_assign(key, *edit.payload);
        } else {
            contents.erase(key);
        }
    }
    return contents;
}

bool moves(Kind kind) noexcept
{
    return kind == Kind::create || kind == Kind::unlock || kind == Kind::change;
}

int final_phase(Kind kind) noexcept
{
    switch (kind) {
    case Kind::lock:
        return 0;
    case Kind::wipe:
        return 2;
    case Kind::create:
    case Kind::unlock:
    case Kind::write:
    case Kind::change:
        break;
    }
    return 1;
}

bool coin(test::RandomStream& random)
{
    std::array<std::uint8_t, 1> drawn{};
    random(drawn);
    return (drawn.front() & 1U) != 0;
}

Bytes torn(const test::MemoryFile& file, test::RandomStream& random)
{
    if (file.current == file.durable) {
        return file.current;
    }
    const auto length = coin(random) ? file.current.size() : file.durable.size();
    Bytes older(length, 0);
    std::ranges::copy(crypto::ByteView(file.durable).first(std::min(length, file.durable.size())), older.begin());
    Bytes newer = older;
    std::ranges::copy(crypto::ByteView(file.current).first(std::min(length, file.current.size())), newer.begin());
    Bytes result = older;
    for (std::size_t start = 0; start < length; start += sector_size) {
        const auto count = std::min(sector_size, length - start);
        if (coin(random)) {
            std::ranges::copy(crypto::ByteView(newer).subspan(start, count), std::span(result).subspan(start).begin());
        }
    }
    return result;
}

test::Snapshot crashed(const test::Snapshot& state, Crash crash, const std::string& seed)
{
    auto result = state;
    test::RandomStream random(seed);
    for (auto& [name, file] : result.files) {
        switch (crash) {
        case Crash::kill:
            file.durable = file.current;
            break;
        case Crash::power:
            file.current = file.durable;
            break;
        case Crash::torn:
            file.current = torn(file, random);
            file.durable = file.current;
            break;
        }
    }
    return result;
}

Fingerprint fingerprint_of(const test::Snapshot& state)
{
    crypto::Encoder encoder;
    for (const auto& [name, file] : significant(state.files)) {
        encoder.prefixed(bytes_of(name)).prefixed(file.current);
    }
    for (const auto& key : state.device.keys) {
        encoder.u8(static_cast<std::uint8_t>(key.name.mode)).u64(key.name.epoch);
        encoder.prefixed(key.name.point ? crypto::ByteView(*key.name.point) : crypto::ByteView{});
        encoder.prefixed(key.secret).prefixed(key.authorisation);
    }
    encoder.u32(state.device.tpm.failures).u8(state.device.locked ? 1 : 0);
    return crypto::sha256(encoder.view());
}

class Observing {
public:
    Observing() = default;
    Observing(const Observing&) = delete;
    Observing& operator=(const Observing&) = delete;
    Observing(Observing&&) = delete;
    Observing& operator=(Observing&&) = delete;

    ~Observing()
    {
        try {
            test::memory_vfs::observe({});
        } catch (...) {
            static_cast<void>(std::fputs("the memory VFS kept its observer\n", stderr));
        }
    }
};

class Enumeration {
public:
    Enumeration(Rig& rig, Entry entry, const Scenario& scenario, Recover recover)
        : rig_(&rig)
        , entry_(std::move(entry))
        , scenario_(&scenario)
        , recover_(std::move(recover))
        , start_(rig.snapshot())
    {
    }

    void run()
    {
        rig_->restore(start_);
        std::vector<test::Snapshot> states;
        const Observing observing;
        const Arm arm = [this, &states] {
            armed_keys_ = rig_->hardware().names();
            test::memory_vfs::observe([this, &states](const test::MemoryFiles& files) {
                states.push_back(test::Snapshot{.files = files, .device = rig_->hardware().device()});
            });
        };
        scenario_->run(entry_, arm);
        test::memory_vfs::observe({});
        states.push_back(rig_->snapshot());
        for (std::size_t step = 0; step < states.size(); ++step) {
            check(states.at(step), step);
        }
        finish(states.size() - 1);
    }

private:
    void check(const test::Snapshot& state, std::size_t step)
    {
        for (const auto crash : scenario_->crashes) {
            const auto phase = outcome(crashed(state, crash, {}), crash, step);
            seen_[crash].insert(phase);
            auto& reached = reached_[crash];
            EXPECT_GE(phase, reached) << scenario_->name << ": the outcome went back at step " << step << " after "
                                      << crash_name(crash);
            reached = std::max(reached, phase);
        }
        for (std::uint64_t variant = 0; variant < scenario_->tears; ++variant) {
            const auto seed = scenario_->name + " " + std::to_string(step) + " " + std::to_string(variant);
            seen_[Crash::torn].insert(outcome(crashed(state, Crash::torn, seed), Crash::torn, step));
        }
    }

    void finish(std::size_t steps)
    {
        for (const auto crash : scenario_->crashes) {
            for (int phase = 0; phase <= final_phase(scenario_->kind); ++phase) {
                EXPECT_TRUE(seen_[crash].contains(phase))
                    << scenario_->name << ": " << crash_name(crash) << " never reached outcome " << phase;
            }
            EXPECT_EQ(reached_[crash], final_phase(scenario_->kind)) << scenario_->name << " " << crash_name(crash);
        }
        EXPECT_FALSE(seen_[Crash::torn].contains(-1)) << scenario_->name;
        EXPECT_GT(steps, 0U) << scenario_->name << " performed no operation";
    }

    [[nodiscard]] int outcome(const test::Snapshot& state, Crash crash, std::size_t step)
    {
        const auto fingerprint = fingerprint_of(state);
        if (const auto known = outcomes_.find(fingerprint); known != outcomes_.end()) {
            return known->second;
        }
        const ::testing::ScopedTrace trace(
            __FILE__, __LINE__, scenario_->name + ", " + crash_name(crash) + " at step " + std::to_string(step));
        const auto phase = phase_of(state);
        outcomes_.emplace(fingerprint, phase);
        return phase;
    }

    [[nodiscard]] int phase_of(const test::Snapshot& state)
    {
        rig_->restore(state);
        const auto found = entry_.inspect();
        if (!leaves_a_journal(state)) {
            EXPECT_EQ(significant(test::memory_vfs::files()), significant(state.files)) << "inspect wrote to the file";
        }
        EXPECT_EQ(rig_->hardware().device().keys, state.device.keys) << "inspect changed a key";
        return found ? present(state, *found) : absent(state, found.error());
    }

    [[nodiscard]] bool leaves_a_journal(const test::Snapshot& state) const
    {
        const auto journal = state.files.find(rig_->place().path("-journal"));
        if (journal == state.files.end() || journal->second.current.size() < journal_magic.size()) {
            return false;
        }
        const auto database = state.files.find(rig_->place().path());
        const bool empty = database == state.files.end() || database->second.current.empty();
        return empty || std::ranges::mismatch(journal_magic, journal->second.current).in1 == journal_magic.end();
    }

    [[nodiscard]] int present(const test::Snapshot& state, const Found& found)
    {
        EXPECT_EQ(found.mode, rig_->mode());
        const bool moved = found.epoch == scenario_->epoch + 1;
        if (found.epoch != scenario_->epoch && !(moved && moves(scenario_->kind))) {
            ADD_FAILURE() << "inspect found epoch " << found.epoch << " where " << scenario_->epoch << " was durable";
            return -1;
        }
        expect_keys(state, found.epoch);
        const bool renewed = scenario_->kind == Kind::change && moved;
        const auto opener = renewed ? scenario_->next : scenario_->passphrase;
        std::string_view other = scenario_->refused;
        if (scenario_->kind == Kind::change) {
            other = renewed ? scenario_->passphrase : scenario_->next;
        }
        rig_->restore(state);
        const auto refused = entry_.unlock(other);
        if (refused) {
            ADD_FAILURE() << "two passphrases open one vault";
        } else {
            EXPECT_EQ(refused.error(), Error::wrong_passphrase) << error_name(refused.error());
            if (!leaves_a_journal(state)) {
                EXPECT_EQ(significant(test::memory_vfs::files()), significant(state.files)) << "a refused unlock wrote to the file";
            }
            EXPECT_EQ(rig_->hardware().device().keys, state.device.keys) << "a refused unlock changed a key";
        }
        const auto contents = opened(state, opener, found.epoch);
        if (!contents) {
            return -1;
        }
        if (recover_) {
            recover_(state, recovery_of(found.epoch, *contents, opener, other));
        }
        if (scenario_->kind == Kind::create) {
            expect_exists(state);
        }
        return phase_from(*contents, moved);
    }

    [[nodiscard]] Scenario recovery_of(
        std::uint64_t epoch, const test::Contents& contents, std::string_view opener, std::string_view other) const
    {
        return Scenario{.name = scenario_->name + ", then the recovery unlock",
            .kind = Kind::unlock,
            .epoch = epoch,
            .before = contents,
            .after = contents,
            .passphrase = opener,
            .next = opener,
            .refused = other,
            .run =
                [opener](const Entry& flows, const Arm& arm) {
                    arm();
                    [[maybe_unused]] const auto unlocked = flows.unlock(opener);
                },
            .crashes = scenario_->crashes,
            .tears = scenario_->tears,
            .settled = scenario_->settled};
    }

    [[nodiscard]] int phase_from(const test::Contents& contents, bool moved) const
    {
        switch (scenario_->kind) {
        case Kind::create:
            EXPECT_EQ(contents, scenario_->after);
            return 1;
        case Kind::unlock:
        case Kind::change:
            EXPECT_EQ(contents, scenario_->before);
            return moved ? 1 : 0;
        case Kind::write:
            if (contents == scenario_->after) {
                return 1;
            }
            EXPECT_EQ(contents, scenario_->before) << "the content is neither the one before the write nor the one after";
            return contents == scenario_->before ? 0 : -1;
        case Kind::lock:
            EXPECT_EQ(contents, scenario_->after);
            return 0;
        case Kind::wipe:
            break;
        }
        EXPECT_EQ(contents, scenario_->before);
        return 0;
    }

    [[nodiscard]] int absent(const test::Snapshot& state, Error error)
    {
        if (scenario_->kind == Kind::create && error == Error::no_vault) {
            rig_->restore(state);
            EXPECT_EQ(error_of(entry_.unlock(scenario_->passphrase)), Error::no_vault);
            recreate(state);
            return 0;
        }
        if (scenario_->kind == Kind::wipe && (error == Error::wiped || error == Error::no_vault)) {
            for (const auto& key : state.device.keys) {
                EXPECT_TRUE(std::ranges::find(armed_keys_, key.name) != armed_keys_.end()) << "a wipe made a key";
            }
            rig_->restore(state);
            EXPECT_EQ(error_of(entry_.unlock(scenario_->passphrase)), error);
            rewipe(state);
            return error == Error::wiped ? 1 : 2;
        }
        ADD_FAILURE() << "the crash left no vault to open: " << error_name(error);
        return -1;
    }

    [[nodiscard]] bool allowed(const KeyName& key) const
    {
        if (std::ranges::find(armed_keys_, key) != armed_keys_.end()) {
            return true;
        }
        const bool creates = scenario_->kind == Kind::create || scenario_->kind == Kind::change
            || (scenario_->kind == Kind::unlock && rotates(rig_->mode()));
        return creates && key.mode == rig_->mode() && key.epoch == scenario_->epoch + 1;
    }

    void expect_keys(const test::Snapshot& state, std::uint64_t epoch)
    {
        rig_->restore(state);
        const auto header = test::stored_header(rig_->place());
        EXPECT_EQ(header.epoch, epoch);
        const auto keys = rig_->hardware().names();
        EXPECT_TRUE(std::ranges::any_of(keys, [&header](const KeyName& key) { return names(header, key); }))
            << "the key the header names is gone";
        for (const auto& key : keys) {
            EXPECT_TRUE(allowed(key)) << "a key of epoch " << key.epoch << " that the flow did not make";
        }
        if (scenario_->kind == Kind::create) {
            EXPECT_EQ(keys.size(), 1U);
        }
        if (scenario_->kind == Kind::write || scenario_->kind == Kind::lock || scenario_->kind == Kind::wipe) {
            EXPECT_EQ(keys, armed_keys_);
        }
    }

    [[nodiscard]] std::optional<test::Contents> opened(const test::Snapshot& state, std::string_view passphrase, std::uint64_t epoch)
    {
        rig_->restore(state);
        auto vault = entry_.unlock(passphrase);
        if (!vault) {
            ADD_FAILURE() << "neither passphrase opens the vault: " << error_name(vault.error());
            return std::nullopt;
        }
        if (vault->status() != Status::open) {
            ADD_FAILURE() << "the vault opened only for salvage";
            return std::nullopt;
        }
        EXPECT_EQ(vault->epoch(), epoch + 1);
        EXPECT_FALSE(vault->erasure_pending());
        auto contents = test::contents_of(*vault, record_types);
        vault->lock();
        expect_settled(epoch + 1);
        if (scenario_->settled) {
            scenario_->settled();
        }
        return contents;
    }

    void expect_settled(std::uint64_t epoch) const
    {
        const auto header = test::stored_header(rig_->place());
        EXPECT_EQ(header.epoch, epoch);
        const auto keys = rig_->hardware().names();
        EXPECT_EQ(keys.size(), 1U) << "the next unlock left more than one key";
        EXPECT_TRUE(!keys.empty() && names(header, keys.front()));
        EXPECT_TRUE(test::log_is_empty(rig_->place())) << "the next unlock left the log";
    }

    void expect_exists(const test::Snapshot& state)
    {
        rig_->restore(state);
        const auto edits = puts_of(scenario_->after);
        const auto initial = changes_of(edits);
        EXPECT_EQ(error_of(entry_.create(scenario_->passphrase, initial)), Error::vault_exists);
        EXPECT_EQ(significant(test::memory_vfs::files()), significant(state.files));
        EXPECT_EQ(rig_->hardware().device().keys, state.device.keys);
    }

    void recreate(const test::Snapshot& state)
    {
        rig_->restore(state);
        const auto edits = puts_of(scenario_->after);
        const auto initial = changes_of(edits);
        auto vault = entry_.create(scenario_->passphrase, initial);
        if (!vault) {
            ADD_FAILURE() << "create did not run again: " << error_name(vault.error());
            return;
        }
        EXPECT_EQ(test::contents_of(*vault, record_types), scenario_->after);
        vault->lock();
        expect_settled(first_epoch);
    }

    void rewipe(const test::Snapshot& state)
    {
        rig_->restore(state);
        EXPECT_TRUE(entry_.wipe().has_value()) << "the wipe did not run again";
        EXPECT_FALSE(test::vault_files_exist(rig_->place()));
        EXPECT_TRUE(rig_->hardware().names().empty());
        EXPECT_EQ(error_of(entry_.inspect()), Error::no_vault);
    }

    Rig* rig_;
    Entry entry_;
    const Scenario* scenario_;
    Recover recover_;
    test::Snapshot start_;
    std::vector<KeyName> armed_keys_;
    std::map<Fingerprint, int> outcomes_;
    std::map<Crash, int> reached_;
    std::map<Crash, std::set<int>> seen_;
};

void enumerate(Rig& rig, const Entry& entry, const Scenario& scenario)
{
    Recover recover;
    if constexpr (crash_levels > 1) {
        recover = [&rig, &entry](const test::Snapshot& state, const Scenario& recovery) {
            rig.restore(state);
            Enumeration nested(rig, entry, recovery, {});
            nested.run();
        };
    }
    Enumeration enumeration(rig, entry, scenario, std::move(recover));
    enumeration.run();
}

void close_seeded(const Entry& entry)
{
    const auto edits = puts_of(seeded());
    const auto initial = changes_of(edits);
    auto vault = must(entry.create(first_passphrase, initial));
    vault.lock();
    auto opened = must(entry.unlock(first_passphrase));
    opened.lock();
}

KeyName plant(test::FakeHardware& hardware, HardwareMode mode, std::uint64_t epoch)
{
    Bytes secret;
    if (mode != HardwareMode::keystore) {
        secret.resize(hardware_secret_size);
        crypto::random_fill(secret);
    }
    return must(hardware.create(KeyName{.mode = mode, .epoch = epoch, .point = std::nullopt}, secret));
}

Scenario unlocked_then(std::string name, Kind kind, test::Contents after, std::function<void(Vault&, const Arm&)> act)
{
    return Scenario{.name = std::move(name),
        .kind = kind,
        .epoch = later_epoch,
        .before = seeded(),
        .after = std::move(after),
        .passphrase = first_passphrase,
        .next = kind == Kind::change ? second_passphrase : first_passphrase,
        .run =
            [act = std::move(act)](const Entry& entry, const Arm& arm) {
                auto vault = must(entry.unlock(first_passphrase));
                act(vault, arm);
            }};
}

Scenario writing(std::string name, const Edits& edits)
{
    const auto shared = std::make_shared<const Edits>(edits);
    return unlocked_then(std::move(name), Kind::write, applied(seeded(), edits), [shared](Vault& vault, const Arm& arm) {
        const auto changes = changes_of(*shared);
        arm();
        [[maybe_unused]] const auto written = vault.write(changes);
    });
}

Edits large_edits()
{
    Edits edits;
    edits.reserve(large_batch);
    edits.push_back(Edit{.type = contacts, .id = bytes_of("alice"), .payload = test::payload_of(9, 700)});
    edits.push_back(Edit{.type = contacts, .id = bytes_of("bob"), .payload = std::nullopt});
    for (std::size_t index = edits.size(); index < large_batch; ++index) {
        const auto type = index % 2 == 0 ? contacts : sessions;
        edits.push_back(Edit{.type = type,
            .id = bytes_of("peer-" + std::to_string(index)),
            .payload = test::payload_of(static_cast<std::uint8_t>(index), 20 + index)});
    }
    return edits;
}

std::uint64_t pending_step(Rig& rig, const Entry& entry, const Edit& edit)
{
    const auto start = rig.snapshot();
    const Edits edits{edit};
    const auto changes = changes_of(edits);
    for (std::uint64_t step = 0; step < pending_search_bound; ++step) {
        rig.restore(start);
        auto vault = must(entry.unlock(first_passphrase));
        test::memory_vfs::inject(test::failing_writes(SQLITE_IOERR_WRITE, test::memory_vfs::operations() + step));
        const auto written = vault.write(changes);
        test::heal_storage();
        if (written && vault.erasure_pending()) {
            vault.lock();
            rig.restore(start);
            return step;
        }
    }
    rig.restore(start);
    throw std::runtime_error("no fault left a write committed and its checkpoint undone");
}

class VaultCrash : public ::testing::TestWithParam<HardwareMode> {};

INSTANTIATE_TEST_SUITE_P(Modes, VaultCrash, ::testing::ValuesIn(test::vault_modes),
    [](const ::testing::TestParamInfo<HardwareMode>& instance) { return test::mode_name(instance.param); });

TEST_P(VaultCrash, CreatesAVaultOrNoneAtEveryCrash)
{
    for (const bool initial : {false, true}) {
        Rig rig(GetParam());
        const auto entry = flows_of(rig);
        if (initial) {
            plant(rig.hardware(), HardwareMode::software, stale_epoch);
            plant(rig.hardware(), GetParam(), later_epoch);
        }
        const auto contents = std::make_shared<const test::Contents>(initial ? seeded() : test::Contents{});
        enumerate(rig, entry,
            Scenario{.name = initial ? "create with records over stale keys" : "create",
                .kind = Kind::create,
                .epoch = 0,
                .before = {},
                .after = *contents,
                .passphrase = first_passphrase,
                .next = first_passphrase,
                .run =
                    [contents](const Entry& flows, const Arm& arm) {
                        const auto edits = puts_of(*contents);
                        const auto changes = changes_of(edits);
                        arm();
                        [[maybe_unused]] const auto created = flows.create(first_passphrase, changes);
                    }});
    }
}

TEST_P(VaultCrash, OpensTheVaultAtOneEpochOrTheNextAfterEveryCrashInAnUnlock)
{
    Rig rig(GetParam());
    const auto entry = flows_of(rig);
    close_seeded(entry);
    enumerate(rig, entry,
        Scenario{.name = "unlock",
            .kind = Kind::unlock,
            .epoch = later_epoch - 1,
            .before = seeded(),
            .after = seeded(),
            .passphrase = first_passphrase,
            .next = first_passphrase,
            .run =
                [](const Entry& flows, const Arm& arm) {
                    arm();
                    [[maybe_unused]] const auto opened = flows.unlock(first_passphrase);
                }});
}

TEST_P(VaultCrash, OpensWithExactlyOneOfTheTwoPassphrasesAfterEveryCrashInAChange)
{
    Rig rig(GetParam());
    const auto entry = flows_of(rig);
    close_seeded(entry);
    enumerate(rig, entry, unlocked_then("change passphrase", Kind::change, seeded(), [](Vault& vault, const Arm& arm) {
        arm();
        [[maybe_unused]] const auto changed = vault.change_passphrase(first_passphrase, second_passphrase);
    }));
}

TEST_P(VaultCrash, LeavesTheVaultWholeWipedOrGoneAfterEveryCrashInAWipe)
{
    Rig rig(GetParam());
    const auto entry = flows_of(rig);
    close_seeded(entry);
    plant(rig.hardware(), HardwareMode::software, first_epoch);
    enumerate(rig, entry,
        Scenario{.name = "wipe",
            .kind = Kind::wipe,
            .epoch = later_epoch - 1,
            .before = seeded(),
            .after = {},
            .passphrase = first_passphrase,
            .next = first_passphrase,
            .run =
                [](const Entry& flows, const Arm& arm) {
                    arm();
                    [[maybe_unused]] const auto wiped = flows.wipe();
                }});
}

TEST(VaultCrashRecords, KeepsTheContentBeforeOrAfterEveryWrite)
{
    const std::vector<std::pair<std::string, Edits>> writes{
        {"insert", {Edit{.type = contacts, .id = bytes_of("carol"), .payload = test::payload_of(4, 90)}}},
        {"replace", {Edit{.type = sessions, .id = bytes_of("alice"), .payload = test::payload_of(5, 9000)}}},
        {"remove", {Edit{.type = contacts, .id = bytes_of("bob"), .payload = std::nullopt}}},
        {"mixed",
            {Edit{.type = contacts, .id = bytes_of("alice"), .payload = test::payload_of(6, 600)},
                Edit{.type = contacts, .id = bytes_of("bob"), .payload = std::nullopt},
                Edit{.type = sessions, .id = bytes_of("dave"), .payload = test::payload_of(7, 70)},
                Edit{.type = sessions, .id = bytes_of("nobody"), .payload = std::nullopt}}},
        {"128 changes", large_edits()},
    };
    for (const auto& [name, edits] : writes) {
        Rig rig(HardwareMode::keystore);
        const auto entry = flows_of(rig);
        close_seeded(entry);
        enumerate(rig, entry, writing(name, edits));
    }
}

TEST(VaultCrashRecords, FinishesAPendingCheckpointOrLeavesItToTheNextUnlock)
{
    Rig rig(HardwareMode::keystore);
    const auto entry = flows_of(rig);
    close_seeded(entry);
    const Edit edit{.type = contacts, .id = bytes_of("alice"), .payload = test::payload_of(8)};
    const auto step = pending_step(rig, entry, edit);
    const auto edits = std::make_shared<const Edits>(Edits{edit});
    enumerate(rig, entry,
        unlocked_then("lock with a pending checkpoint", Kind::lock, applied(seeded(), *edits), [edits, step](Vault& vault, const Arm& arm) {
            test::memory_vfs::inject(test::failing_writes(SQLITE_IOERR_WRITE, test::memory_vfs::operations() + step));
            const auto written = vault.write(changes_of(*edits));
            test::heal_storage();
            EXPECT_TRUE(written.has_value() && vault.erasure_pending());
            arm();
            vault.lock();
        }));
}

TEST(VaultCrashRecords, GivesBackTheSpaceOrLeavesItToTheNextLockAtEveryCrash)
{
    Rig rig(HardwareMode::keystore);
    const auto entry = flows_of(rig);
    close_seeded(entry);
    const auto path = rig.place().path();
    const auto full = std::make_shared<std::size_t>(0);
    const auto given_back = [path, full] {
        EXPECT_LE(test::memory_vfs::content(path).value_or(Bytes{}).size() + (reclaim_floor * page_bytes), *full);
    };
    auto scenario = unlocked_then("lock with a vacuum", Kind::lock, seeded(), [path, full, given_back](Vault& vault, const Arm& arm) {
        test::fill(vault, sessions, spacious_records, payload_bound);
        Edits removals;
        removals.reserve(spacious_records);
        for (std::size_t index = 0; index < spacious_records; ++index) {
            removals.push_back(Edit{.type = sessions, .id = bytes_of("filler-" + std::to_string(index)), .payload = std::nullopt});
        }
        must(vault.write(changes_of(removals)));
        *full = test::memory_vfs::content(path).value_or(Bytes{}).size();
        arm();
        vault.lock();
        given_back();
    });
    scenario.settled = given_back;
    enumerate(rig, entry, scenario);
}

TEST(VaultCrashRecords, LocksAndWipesOrLeavesTheVaultWholeAtEveryCrash)
{
    Rig rig(HardwareMode::software);
    const auto entry = flows_of(rig);
    close_seeded(entry);
    auto scenario = unlocked_then("lock and wipe", Kind::wipe, {}, [](Vault& vault, const Arm& arm) {
        arm();
        [[maybe_unused]] const auto wiped = vault.lock_and_wipe();
    });
    scenario.before = seeded();
    enumerate(rig, entry, scenario);
}

class DefaultMemoryVfs {
public:
    DefaultMemoryVfs()
    {
        test::memory_vfs::make_default(true);
    }

    DefaultMemoryVfs(const DefaultMemoryVfs&) = delete;
    DefaultMemoryVfs& operator=(const DefaultMemoryVfs&) = delete;
    DefaultMemoryVfs(DefaultMemoryVfs&&) = delete;
    DefaultMemoryVfs& operator=(DefaultMemoryVfs&&) = delete;

    ~DefaultMemoryVfs()
    {
        try {
            test::memory_vfs::make_default(false);
        } catch (...) {
            static_cast<void>(std::fputs("the system VFS could not be made the default again\n", stderr));
        }
    }
};

Result<PassphraseKey> derive_at_floor(std::string_view passphrase, const Salt& salt, [[maybe_unused]] Cost cost, Platform platform)
{
    return derive_passphrase_key(passphrase, salt, cost_floor, platform);
}

void close_at_floor(Rig& rig)
{
    const detail::Environment environment{.vfs = test::memory_vfs::name(), .derive = derive_at_floor};
    const auto edits = puts_of(seeded());
    const auto initial = changes_of(edits);
    auto vault = must(detail::Flows::create(
        rig.place().path(), rig.hardware(), rig.platform(), first_passphrase, Protection::hardware, initial, environment));
    vault.lock();
    must(detail::Flows::unlock(rig.place().path(), rig.hardware(), rig.platform(), first_passphrase, environment)).lock();
}

TEST(VaultCrashArgon2id, RecoversFromEveryCrashThroughThePublicCalls)
{
    const DefaultMemoryVfs memory;
    Rig rig(HardwareMode::keystore);
    const auto entry = public_api_of(rig);
    close_at_floor(rig);
    EXPECT_EQ(test::stored_header(rig.place()).ops, cost_floor.ops);
    const auto start = rig.snapshot();
    enumerate(rig, entry,
        Scenario{.name = "unlock with Argon2id",
            .kind = Kind::unlock,
            .epoch = later_epoch - 1,
            .before = seeded(),
            .after = seeded(),
            .passphrase = first_passphrase,
            .next = first_passphrase,
            .run =
                [](const Entry& flows, const Arm& arm) {
                    arm();
                    [[maybe_unused]] const auto opened = flows.unlock(first_passphrase);
                },
            .crashes = {Crash::kill, Crash::power},
            .tears = 0});
    rig.restore(start);
    auto change = unlocked_then("change passphrase with Argon2id", Kind::change, seeded(), [](Vault& vault, const Arm& arm) {
        arm();
        [[maybe_unused]] const auto changed = vault.change_passphrase(first_passphrase, second_passphrase);
    });
    change.crashes = {Crash::power};
    change.tears = 0;
    enumerate(rig, entry, change);
}

}
}
