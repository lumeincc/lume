// SPDX-FileCopyrightText: 2026 LUME Inc.
// SPDX-License-Identifier: AGPL-3.0-only

#include "lume/vault/vault.hpp"

#include "crypto/wiping_allocator.hpp"
#include "lume/crypto/bytes.hpp"
#include "lume/crypto/random.hpp"
#include "lume/vault/hardware.hpp"
#include "lume/wire/structures.hpp"
#include "support/expected.hpp"
#include "support/fake_hardware.hpp"
#include "support/memory_vfs.hpp"
#include "support/store_fixture.hpp"
#include "support/vault_fixture.hpp"
#include "vault/keys.hpp"
#include "vault/vault_internal.hpp"

#include <sqlite3.h>

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace lume::vault {
namespace {

using crypto::Bytes;
using test::bytes_of;
using test::error_of;
using test::FakeCall;
using test::FakeHardware;
using test::FakePlatform;
using test::Fault;
using test::first_passphrase;
using test::Lie;
using test::must;
using test::Rig;
using test::second_passphrase;
using test::significant;
using wire::HardwareMode;

constexpr RecordType contacts = 1;
constexpr RecordType sessions = 2;
constexpr RecordType fillers = 3;
constexpr std::array<RecordType, 2> record_types{contacts, sessions};
constexpr std::size_t filler_count = 64;
constexpr std::size_t filler_size = 1500;
constexpr std::uint64_t fault_sweep_bound = 256;

class VaultFlows : public ::testing::TestWithParam<HardwareMode> {};

INSTANTIATE_TEST_SUITE_P(Modes, VaultFlows, ::testing::ValuesIn(test::vault_modes),
    [](const ::testing::TestParamInfo<HardwareMode>& instance) { return test::mode_name(instance.param); });

struct Seed {
    RecordType type = 0;
    Bytes id;
    Bytes payload;
};

std::vector<Seed> seeds()
{
    return {Seed{.type = contacts, .id = bytes_of("alice"), .payload = test::payload_of(1)},
        Seed{.type = contacts, .id = bytes_of("bob"), .payload = test::payload_of(2, 300)},
        Seed{.type = sessions, .id = bytes_of("alice"), .payload = test::payload_of(3, 5000)}};
}

std::vector<Change> changes_of(const std::vector<Seed>& seeded)
{
    std::vector<Change> changes;
    changes.reserve(seeded.size());
    for (const auto& seed : seeded) {
        changes.push_back(Change{.type = seed.type, .id = seed.id, .payload = crypto::ByteView(seed.payload)});
    }
    return changes;
}

test::Contents contents_of(const std::vector<Seed>& seeded)
{
    test::Contents contents;
    for (const auto& seed : seeded) {
        contents.emplace(std::pair(seed.type, seed.id), seed.payload);
    }
    return contents;
}

Vault created(Rig& rig)
{
    const auto seeded = seeds();
    const auto changes = changes_of(seeded);
    return must(rig.create(changes));
}

void close_created(Rig& rig)
{
    auto vault = created(rig);
    vault.lock();
}

void close_filled(Rig& rig)
{
    auto vault = created(rig);
    test::fill(vault, fillers, filler_count, filler_size);
    vault.lock();
}

class FailingReadsAfterCreate final : public Hardware {
public:
    explicit FailingReadsAfterCreate(FakeHardware& inner) noexcept
        : inner_(&inner)
    {
    }

    [[nodiscard]] HardwareMode offered() noexcept override
    {
        return inner_->offered();
    }

    [[nodiscard]] HardwareResult<std::size_t> keys(std::span<KeyName, key_inventory_bound> out) noexcept override
    {
        return inner_->keys(out);
    }

    [[nodiscard]] HardwareResult<KeyName> create(const KeyName& requested, crypto::ByteView secret) noexcept override
    {
        auto created = inner_->create(requested, secret);
        try {
            test::memory_vfs::inject(test::failing_reads(SQLITE_IOERR_READ));
        } catch (...) {
            return std::unexpected(HardwareError::failure);
        }
        return created;
    }

    [[nodiscard]] HardwareResult<std::size_t> evaluate(
        const KeyName& key, crypto::ByteView input, std::span<std::uint8_t, hardware_secret_size> output) noexcept override
    {
        return inner_->evaluate(key, input, output);
    }

    [[nodiscard]] HardwareResult<void> erase(const KeyName& key) noexcept override
    {
        return inner_->erase(key);
    }

private:
    FakeHardware* inner_;
};

Bytes random_bytes(std::size_t size)
{
    Bytes bytes(size);
    crypto::random_fill(bytes);
    return bytes;
}

KeyName rotating(HardwareMode mode, std::uint64_t epoch)
{
    return KeyName{.mode = mode, .epoch = epoch, .point = std::nullopt};
}

KeyName plant(FakeHardware& hardware, HardwareMode mode, std::uint64_t epoch)
{
    const auto secret = mode == HardwareMode::keystore ? Bytes{} : random_bytes(hardware_secret_size);
    return must(hardware.create(rotating(mode, epoch), secret));
}

bool names_only(const FakeHardware& hardware, const wire::VaultHeader& header)
{
    const auto keys = test::keys_of(hardware);
    return keys.size() == 1 && names(header, keys.front());
}

void expect_untouched(FakeHardware& hardware, const test::Snapshot& before)
{
    EXPECT_EQ(significant(test::memory_vfs::files()), significant(before.files));
    EXPECT_EQ(hardware.device().keys, before.device.keys);
}

std::string error_name(Error error)
{
    return std::to_string(static_cast<int>(error));
}

TEST_P(VaultFlows, CreatesAVaultAtTheFirstEpochThatOnlyItsPassphraseOpens)
{
    Rig rig(GetParam());
    {
        auto vault = must(rig.create());
        EXPECT_EQ(vault.status(), Status::open);
        EXPECT_EQ(vault.mode(), GetParam());
        EXPECT_EQ(vault.epoch(), first_epoch);
        EXPECT_FALSE(vault.erasure_pending());
        EXPECT_TRUE(test::log_is_empty(rig.place()));
    }
    const auto header = test::stored_header(rig.place());
    EXPECT_EQ(header.hw_mode, GetParam());
    EXPECT_EQ(header.epoch, first_epoch);
    EXPECT_TRUE(names_only(rig.hardware(), header));
    EXPECT_EQ(must(rig.inspect()), (Found{.mode = GetParam(), .epoch = first_epoch}));
    EXPECT_EQ(error_of(rig.unlock(second_passphrase)), Error::wrong_passphrase);
    const auto vault = must(rig.unlock());
    EXPECT_EQ(vault.status(), Status::open);
    EXPECT_EQ(vault.epoch(), first_epoch + 1);
}

TEST_P(VaultFlows, MovesTheEpochAndTheKeyOnEveryUnlockAndKeepsOneKey)
{
    Rig rig(GetParam());
    close_created(rig);
    const auto first_key = test::keys_of(rig.hardware());
    for (std::uint64_t epoch = 2; epoch <= 5; ++epoch) {
        auto vault = must(rig.unlock());
        EXPECT_EQ(vault.epoch(), epoch);
        EXPECT_FALSE(vault.erasure_pending());
        vault.lock();
        const auto header = test::stored_header(rig.place());
        EXPECT_EQ(header.epoch, epoch);
        EXPECT_TRUE(names_only(rig.hardware(), header));
        EXPECT_TRUE(test::log_is_empty(rig.place()));
        EXPECT_EQ(must(rig.inspect()).epoch, epoch);
    }
    const auto last_key = test::keys_of(rig.hardware());
    EXPECT_EQ(first_key == last_key, GetParam() == HardwareMode::tpm);
}

TEST_P(VaultFlows, CommitsTheInitialRecordsWithTheVault)
{
    Rig rig(GetParam());
    const auto seeded = seeds();
    {
        auto vault = created(rig);
        EXPECT_EQ(test::contents_of(vault, record_types), contents_of(seeded));
    }
    EXPECT_EQ(test::stored(rig.place()).rows.size(), seeded.size());
    auto vault = must(rig.unlock());
    EXPECT_EQ(test::contents_of(vault, record_types), contents_of(seeded));
}

TEST_P(VaultFlows, ErasesEveryListedKeyBeforeItMakesItsOwn)
{
    Rig rig(GetParam());
    for (const auto mode : {HardwareMode::keystore, HardwareMode::tpm, HardwareMode::software}) {
        for (const std::uint64_t epoch : {std::uint64_t{1}, std::uint64_t{4}, std::uint64_t{9}}) {
            const auto secret = mode == HardwareMode::keystore ? Bytes{} : random_bytes(hardware_secret_size);
            [[maybe_unused]] const auto planted = rig.hardware().create(rotating(mode, epoch), secret);
        }
    }
    EXPECT_GE(test::keys_of(rig.hardware()).size(), 3U);
    static_cast<void>(must(rig.create()));
    EXPECT_TRUE(names_only(rig.hardware(), test::stored_header(rig.place())));
}

TEST_P(VaultFlows, RefusesToCreateOverAVaultOrAWipedVault)
{
    Rig rig(GetParam());
    close_created(rig);
    const auto before = rig.snapshot();
    EXPECT_EQ(error_of(rig.create()), Error::vault_exists);
    expect_untouched(rig.hardware(), before);
    {
        const test::Side side(rig.place());
        side.run("UPDATE vault SET header = zeroblob(length(header)), manifest = zeroblob(length(manifest)) WHERE id = 1");
    }
    EXPECT_EQ(error_of(rig.create()), Error::vault_exists);
    EXPECT_EQ(error_of(rig.inspect()), Error::wiped);
    EXPECT_EQ(error_of(rig.unlock()), Error::wiped);
    EXPECT_EQ(rig.hardware().calls(FakeCall::erase), 0U);
}

TEST_P(VaultFlows, CallsAForeignFileDamagedAndTouchesNoKey)
{
    Rig rig(GetParam());
    const auto foreign = random_bytes(8192);
    test::memory_vfs::put(rig.place().path(), foreign);
    EXPECT_EQ(error_of(rig.create()), Error::integrity);
    EXPECT_EQ(error_of(rig.inspect()), Error::integrity);
    EXPECT_EQ(error_of(rig.unlock()), Error::integrity);
    EXPECT_EQ(rig.hardware().calls(), 0U);
    EXPECT_EQ(rig.derivations(), 0U);
    EXPECT_EQ(test::memory_vfs::content(rig.place().path()), std::optional<Bytes>(foreign));
}

TEST_P(VaultFlows, PassesTheRefusalsOfTheStoreThroughAndTouchesNoKey)
{
    Rig rig(GetParam());
    EXPECT_EQ(error_of(rig.unlock()), Error::no_vault);
    close_created(rig);
    const auto keys = rig.hardware().device().keys;
    const auto unknown = std::bit_cast<Platform>(std::uint8_t{0});
    EXPECT_EQ(error_of(vault::detail::Flows::inspect(rig.place().path(), rig.hardware(), unknown, rig.environment())),
        Error::invalid_parameters);
    EXPECT_EQ(error_of(vault::detail::Flows::unlock(rig.place().path(), rig.hardware(), unknown, first_passphrase, rig.environment())),
        Error::invalid_parameters);
    test::memory_vfs::inject(test::MemoryFaults{.read = 0, .write = 0, .open = SQLITE_CANTOPEN, .busy_locks = 0, .after = 0});
    EXPECT_EQ(error_of(rig.inspect()), Error::storage);
    EXPECT_EQ(error_of(rig.unlock()), Error::storage);
    EXPECT_EQ(error_of(rig.create()), Error::storage);
    test::heal_storage();
    {
        const test::Side side(rig.place());
        side.run("PRAGMA user_version = 2");
    }
    EXPECT_EQ(error_of(rig.inspect()), Error::unsupported_version);
    EXPECT_EQ(error_of(rig.unlock()), Error::unsupported_version);
    EXPECT_EQ(error_of(rig.create()), Error::unsupported_version);
    EXPECT_EQ(rig.hardware().device().keys, keys);
    EXPECT_EQ(rig.derivations(), 1U);
    EXPECT_TRUE(rig.wipe().has_value());
    EXPECT_FALSE(test::vault_files_exist(rig.place()));
}

TEST(VaultCreate, ChecksEveryArgumentBeforeAnyStorageOrKey)
{
    const Bytes big(payload_bound, 7);
    const Bytes too_big(payload_bound + 1, 7);
    const auto id = bytes_of("id");
    const Bytes long_id(record_id_bound + 1, 1);
    const std::array duplicate{Change{.type = 1, .id = id, .payload = crypto::ByteView(big)},
        Change{.type = 1, .id = id, .payload = std::nullopt}};
    const std::array zero_type{Change{.type = 0, .id = id, .payload = crypto::ByteView(big)}};
    const std::array long_ids{Change{.type = 1, .id = long_id, .payload = crypto::ByteView(big)}};
    const std::array oversized{Change{.type = 1, .id = id, .payload = crypto::ByteView(too_big)}};
    std::vector<Bytes> names;
    for (unsigned index = 0; index <= changes_bound; ++index) {
        names.push_back(bytes_of("id-" + std::to_string(index)));
    }
    std::vector<Change> many;
    std::vector<Change> heavy;
    std::vector<Change> spread;
    for (std::size_t index = 0; index < names.size(); ++index) {
        many.push_back(Change{.type = 1, .id = names.at(index), .payload = std::nullopt});
        if (index * payload_bound <= batch_payload_bound) {
            heavy.push_back(Change{.type = 1, .id = names.at(index), .payload = crypto::ByteView(big)});
        }
        if (index <= live_types_bound) {
            spread.push_back(Change{.type = static_cast<RecordType>(index + 1), .id = id, .payload = crypto::ByteView(id)});
        }
    }
    const std::vector<std::pair<std::span<const Change>, Error>> batches{{duplicate, Error::invalid_parameters},
        {zero_type, Error::invalid_parameters}, {long_ids, Error::invalid_parameters}, {oversized, Error::record_too_large},
        {many, Error::invalid_parameters}, {heavy, Error::invalid_parameters}, {spread, Error::invalid_parameters}};
    for (const auto& [batch, error] : batches) {
        Rig rig(HardwareMode::keystore);
        EXPECT_EQ(error_of(rig.create(batch)), error) << batch.size();
        EXPECT_FALSE(test::vault_files_exist(rig.place()));
        EXPECT_EQ(rig.hardware().calls(), 0U);
    }
    const std::vector<std::pair<std::string, Error>> passphrases{{"nine char", Error::passphrase_too_short},
        {std::string(passphrase_bound + 1, 'a'), Error::invalid_passphrase}, {"ten chars\xff!", Error::invalid_passphrase},
        {std::string("ten chars\0!", 11), Error::invalid_passphrase},
        {"\xd0\xb6\xd0\xb6\xd0\xb6\xd0\xb6\xd0\xb6\xd0\xb6\xd0\xb6\xd0\xb6\xd0\xb6", Error::passphrase_too_short}};
    for (const auto& [passphrase, error] : passphrases) {
        Rig rig(HardwareMode::keystore);
        EXPECT_EQ(error_of(rig.create({}, passphrase)), error) << passphrase.size();
        EXPECT_FALSE(test::vault_files_exist(rig.place()));
        EXPECT_EQ(rig.hardware().calls(), 0U);
        EXPECT_EQ(rig.derivations(), 0U);
    }
}

TEST(VaultCreate, AcceptsExactlyFourMebibytesOfPayloadAndThirtyTwoTypes)
{
    const Bytes big(payload_bound, 7);
    const Bytes rest(batch_payload_bound % payload_bound, 8);
    const Bytes over(rest.size() + 1, 8);
    std::vector<Bytes> ids;
    for (std::size_t index = 0; index <= batch_payload_bound / payload_bound; ++index) {
        ids.push_back(bytes_of("full-" + std::to_string(index)));
    }
    const auto batch = [&ids, &big](const Bytes& last) {
        std::vector<Change> changes;
        for (std::size_t index = 0; index + 1 < ids.size(); ++index) {
            changes.push_back(Change{.type = contacts, .id = ids.at(index), .payload = crypto::ByteView(big)});
        }
        changes.push_back(Change{.type = contacts, .id = ids.back(), .payload = crypto::ByteView(last)});
        return changes;
    };
    const auto exact = batch(rest);
    const auto excess = batch(over);
    {
        Rig rig(HardwareMode::keystore);
        EXPECT_EQ(error_of(rig.create(excess)), Error::invalid_parameters);
        EXPECT_FALSE(test::vault_files_exist(rig.place()));
        EXPECT_EQ(rig.hardware().calls(), 0U);
        auto vault = must(rig.create(exact));
        EXPECT_EQ(test::read(vault, contacts, ids.back()), std::optional<Bytes>(rest));
        EXPECT_EQ(error_of(vault.write(excess)), Error::invalid_parameters);
        EXPECT_TRUE(vault.write(exact).has_value());
    }
    std::vector<Change> spread;
    for (std::size_t type = 1; type <= live_types_bound + 1; ++type) {
        spread.push_back(Change{.type = static_cast<RecordType>(type), .id = ids.front(), .payload = crypto::ByteView(rest)});
    }
    Rig rig(HardwareMode::keystore);
    EXPECT_EQ(error_of(rig.create(spread)), Error::invalid_parameters);
    EXPECT_FALSE(test::vault_files_exist(rig.place()));
    EXPECT_EQ(rig.hardware().calls(), 0U);
    spread.pop_back();
    auto vault = must(rig.create(spread));
    for (std::size_t type = 1; type <= live_types_bound; ++type) {
        EXPECT_EQ(must(vault.list(static_cast<RecordType>(type))).size(), 1U) << type;
    }
}

TEST(VaultCreate, NeedsFourteenCodePointsWithoutHardwareAndTenWithIt)
{
    {
        Rig rig(HardwareMode::software);
        EXPECT_EQ(error_of(rig.create({}, "thirteen char")), Error::passphrase_too_short);
        EXPECT_TRUE(rig.create({}, "fourteen chars").has_value());
    }
    {
        Rig rig(HardwareMode::keystore);
        EXPECT_TRUE(rig.create({}, "\xd0\xb6\xd0\xb6\xd0\xb6\xd0\xb6\xd0\xb6\xd0\xb6\xd0\xb6\xd0\xb6\xd0\xb6\xd0\xb6").has_value());
    }
}

TEST(VaultCreate, RefusesAPlatformOrProtectionItDoesNotKnow)
{
    Rig rig(HardwareMode::keystore);
    EXPECT_EQ(error_of(vault::detail::Flows::create(rig.place().path(), rig.hardware(), std::bit_cast<Platform>(std::uint8_t{3}),
                  first_passphrase, Protection::hardware, {}, rig.environment())),
        Error::invalid_parameters);
    EXPECT_EQ(error_of(rig.create_with(std::bit_cast<Protection>(std::uint8_t{3}), first_passphrase)), Error::invalid_parameters);
    EXPECT_EQ(error_of(rig.create_with(std::bit_cast<Protection>(std::uint8_t{0}), first_passphrase)), Error::invalid_parameters);
    EXPECT_FALSE(test::vault_files_exist(rig.place()));
    EXPECT_EQ(rig.hardware().calls(), 0U);
}

TEST(VaultCreate, CreatesInSoftwareOnlyWhenTheCallerConfirmedIt)
{
    {
        Rig rig(HardwareMode::software);
        EXPECT_EQ(error_of(rig.create_with(Protection::hardware, first_passphrase)), Error::hardware_unsupported);
        EXPECT_FALSE(test::vault_files_exist(rig.place()));
        EXPECT_EQ(rig.hardware().calls(), 0U);
    }
    Rig rig(HardwareMode::keystore);
    const auto vault = must(rig.create_with(Protection::software_confirmed, first_passphrase));
    EXPECT_EQ(vault.mode(), HardwareMode::software);
    const auto keys = test::keys_of(rig.hardware());
    ASSERT_EQ(keys.size(), 1U);
    EXPECT_EQ(keys.front().mode, HardwareMode::software);
}

TEST_P(VaultFlows, CallsAKeyStoreThatCannotMakeAHardwareKeyUnsupported)
{
    Rig rig(GetParam());
    if (GetParam() == HardwareMode::software) {
        GTEST_SKIP() << "software keys are always supported";
    }
    rig.hardware().inject(Fault{.call = 1, .error = HardwareError::unsupported, .only = FakeCall::create, .dead = false});
    EXPECT_EQ(error_of(rig.create()), Error::hardware_unsupported);
    EXPECT_TRUE(test::keys_of(rig.hardware()).empty());
    EXPECT_EQ(error_of(rig.inspect()), Error::no_vault);
    rig.hardware().heal();
    EXPECT_TRUE(rig.create().has_value());
}

struct KeyStoreFailure {
    std::string name;
    std::optional<Fault> fault;
    std::optional<Lie> lie;
    Error error = Error::hardware_failure;
    bool plants = false;
};

void arm(FakeHardware& hardware, const KeyStoreFailure& failure)
{
    if (failure.fault) {
        auto fault = *failure.fault;
        if (fault.only) {
            fault.call += hardware.calls(*fault.only);
        }
        hardware.inject(fault);
    }
    if (failure.lie) {
        hardware.lie(*failure.lie);
    }
}

bool leaves_its_key(HardwareMode mode, const KeyStoreFailure& failure)
{
    return mode == HardwareMode::tpm && (failure.lie == Lie::other_name || failure.lie == Lie::point_prefix);
}

std::vector<KeyStoreFailure> creation_failures(HardwareMode mode)
{
    std::vector<KeyStoreFailure> failures{
        {.name = "list unavailable",
            .fault = Fault{.call = 1, .error = HardwareError::unavailable, .only = FakeCall::keys, .dead = false},
            .lie = std::nullopt,
            .error = Error::hardware_unavailable,
            .plants = false},
        {.name = "list failure",
            .fault = Fault{.call = 1, .error = HardwareError::failure, .only = FakeCall::keys, .dead = false},
            .lie = std::nullopt,
            .error = Error::hardware_failure,
            .plants = false},
        {.name = "second list failure",
            .fault = Fault{.call = 2, .error = HardwareError::unavailable, .only = FakeCall::keys, .dead = false},
            .lie = std::nullopt,
            .error = Error::hardware_unavailable,
            .plants = false},
        {.name = "key kept on erase", .fault = std::nullopt, .lie = Lie::kept_on_erase, .error = Error::hardware_failure, .plants = true},
        {.name = "create unavailable",
            .fault = Fault{.call = 1, .error = HardwareError::unavailable, .only = FakeCall::create, .dead = false},
            .lie = std::nullopt,
            .error = Error::hardware_unavailable,
            .plants = false},
        {.name = "create exists",
            .fault = Fault{.call = 1, .error = HardwareError::exists, .only = FakeCall::create, .dead = false},
            .lie = std::nullopt,
            .error = Error::hardware_failure,
            .plants = false},
        {.name = "evaluate unavailable",
            .fault = Fault{.call = 2, .error = HardwareError::unavailable, .only = FakeCall::evaluate, .dead = false},
            .lie = std::nullopt,
            .error = Error::hardware_unavailable,
            .plants = false},
        {.name = "evaluate key missing",
            .fault = Fault{.call = 1, .error = HardwareError::key_missing, .only = FakeCall::evaluate, .dead = false},
            .lie = std::nullopt,
            .error = Error::hardware_failure,
            .plants = false},
        {.name = "unstable", .fault = std::nullopt, .lie = Lie::unstable_output, .error = Error::hardware_failure, .plants = false},
        {.name = "zeros", .fault = std::nullopt, .lie = Lie::zero_output, .error = Error::hardware_failure, .plants = false},
        {.name = "short", .fault = std::nullopt, .lie = Lie::short_output, .error = Error::hardware_failure, .plants = false},
        {.name = "other name", .fault = std::nullopt, .lie = Lie::other_name, .error = Error::hardware_failure, .plants = false},
    };
    if (mode == HardwareMode::software) {
        failures.push_back({.name = "other secret", .fault = std::nullopt, .lie = Lie::other_secret, .error = Error::hardware_failure, .plants = false});
    }
    if (mode == HardwareMode::tpm) {
        failures.push_back({.name = "point prefix", .fault = std::nullopt, .lie = Lie::point_prefix, .error = Error::hardware_failure, .plants = false});
        failures.push_back({.name = "create lockout",
            .fault = Fault{.call = 1, .error = HardwareError::lockout, .only = FakeCall::create, .dead = false},
            .lie = std::nullopt,
            .error = Error::hardware_lockout,
            .plants = false});
    }
    return failures;
}

TEST_P(VaultFlows, MapsEveryFailureOfTheKeyStoreAtCreateAndLeavesNoNewKey)
{
    for (const auto& failure : creation_failures(GetParam())) {
        Rig rig(GetParam());
        if (failure.plants) {
            plant(rig.hardware(), HardwareMode::software, 3);
        }
        arm(rig.hardware(), failure);
        EXPECT_EQ(error_of(rig.create()), failure.error) << failure.name;
        rig.hardware().heal();
        const auto left = test::keys_of(rig.hardware());
        const bool fresh_key_left = std::ranges::any_of(left, [](const KeyName& key) { return key.epoch == first_epoch; });
        EXPECT_EQ(fresh_key_left, leaves_its_key(GetParam(), failure)) << failure.name;
        EXPECT_EQ(error_of(rig.inspect()), Error::no_vault) << failure.name;
        EXPECT_TRUE(rig.create().has_value()) << failure.name;
    }
}

TEST_P(VaultFlows, KeepsTheKeyOnlyForACommitWhoseOutcomeIsNotKnownAtCreate)
{
    std::uint64_t operations = 0;
    {
        Rig probe(GetParam());
        close_created(probe);
        operations = test::memory_vfs::operations();
    }
    std::set<std::string> seen;
    for (const auto code : {SQLITE_IOERR_WRITE, SQLITE_FULL}) {
        for (std::uint64_t after = 0; after <= operations; ++after) {
            Rig rig(GetParam());
            test::memory_vfs::inject(test::failing_writes(code, after));
            auto result = rig.create();
            test::heal_storage();
            if (result) {
                seen.insert(result->erasure_pending() ? "pending" : "done");
                result->lock();
            } else {
                const auto expected = code == SQLITE_FULL ? Error::storage_full : Error::storage;
                EXPECT_EQ(result.error(), expected) << after;
                seen.insert("refused");
            }
            const auto found = rig.inspect();
            if (found) {
                EXPECT_EQ(*found, (Found{.mode = GetParam(), .epoch = first_epoch})) << after;
                EXPECT_TRUE(rig.unlock().has_value()) << after;
                continue;
            }
            EXPECT_EQ(found.error(), Error::no_vault) << after;
            EXPECT_LE(test::keys_of(rig.hardware()).size(), 1U) << after;
            EXPECT_TRUE(rig.create().has_value()) << after;
        }
    }
    EXPECT_TRUE(seen.contains("pending"));
    EXPECT_TRUE(seen.contains("refused"));
    EXPECT_TRUE(seen.contains("done"));
}

TEST_P(VaultFlows, ErasesTheNewKeyWhenTheFirstCommitIsRolledBack)
{
    const Bytes payload(payload_bound, 5);
    std::vector<Bytes> ids;
    for (std::size_t index = 0; (index + 1) * payload_bound <= batch_payload_bound; ++index) {
        ids.push_back(bytes_of("large-" + std::to_string(index)));
    }
    std::vector<Change> initial;
    initial.reserve(ids.size());
    for (const auto& id : ids) {
        initial.push_back(Change{.type = contacts, .id = id, .payload = crypto::ByteView(payload)});
    }
    bool rolled_back = false;
    for (std::uint64_t after = 0; after < fault_sweep_bound && !rolled_back; ++after) {
        Rig rig(GetParam());
        test::memory_vfs::inject(test::failing_writes(SQLITE_IOERR_WRITE, after));
        auto result = rig.create(initial);
        test::heal_storage();
        if (result) {
            break;
        }
        EXPECT_EQ(result.error(), Error::storage) << after;
        if (rig.hardware().calls(FakeCall::create) == 0 || !test::keys_of(rig.hardware()).empty()) {
            continue;
        }
        EXPECT_EQ(error_of(rig.inspect()), Error::no_vault) << after;
        rolled_back = true;
    }
    EXPECT_TRUE(rolled_back) << "no write fault rolled the first commit back after the key was made";
}

TEST_P(VaultFlows, ErasesTheNewKeyWhenTheUnlockCommitIsRolledBack)
{
    if (GetParam() == HardwareMode::tpm) {
        GTEST_SKIP() << "an unlock makes no TPM key";
    }
    Rig rig(GetParam());
    close_filled(rig);
    const auto before = rig.snapshot();
    FailingReadsAfterCreate hardware(rig.hardware());
    auto environment = rig.environment();
    std::optional<test::HeapLimit> limit;
    environment.derive = [&limit, derive = rig.environment().derive](
                             std::string_view passphrase, const Salt& salt, Cost cost, Platform platform) {
        limit.emplace(1);
        return derive(passphrase, salt, cost, platform);
    };
    const auto unlocked = vault::detail::Flows::unlock(rig.place().path(), hardware, rig.platform(), first_passphrase, environment);
    limit.reset();
    test::heal_storage();
    EXPECT_EQ(error_of(unlocked), Error::storage);
    EXPECT_EQ(rig.hardware().device().keys, before.device.keys);
    EXPECT_EQ(significant(test::memory_vfs::files()), significant(before.files));
    if (unlocked) {
        return;
    }
    auto vault = must(rig.unlock());
    EXPECT_EQ(vault.epoch(), first_epoch + 1);
    EXPECT_EQ(test::contents_of(vault, record_types), contents_of(seeds()));
}

TEST(VaultUnlock, ReportsAReadErrorDuringVerificationAsStorage)
{
    Rig rig(HardwareMode::keystore);
    close_filled(rig);
    const auto before = rig.snapshot();
    auto environment = rig.environment();
    environment.derive = [derive = rig.environment().derive](
                             std::string_view passphrase, const Salt& salt, Cost cost, Platform platform) {
        auto key = derive(passphrase, salt, cost, platform);
        test::memory_vfs::inject(test::failing_reads(SQLITE_IOERR_READ));
        return key;
    };
    const auto unlocked = vault::detail::Flows::unlock(rig.place().path(), rig.hardware(), rig.platform(), first_passphrase, environment);
    test::heal_storage();
    EXPECT_EQ(error_of(unlocked), Error::storage);
    expect_untouched(rig.hardware(), before);
    if (unlocked) {
        return;
    }
    auto vault = must(rig.unlock());
    EXPECT_EQ(vault.status(), Status::open);
    EXPECT_EQ(test::contents_of(vault, record_types), contents_of(seeds()));
}

TEST_P(VaultFlows, InspectsWithoutWritingOrTouchingAKey)
{
    Rig rig(GetParam());
    EXPECT_EQ(error_of(rig.inspect()), Error::no_vault);
    close_created(rig);
    const auto before = rig.snapshot();
    const auto operations = test::memory_vfs::operations();
    const auto changes = rig.hardware().calls(FakeCall::create) + rig.hardware().calls(FakeCall::erase);
    EXPECT_EQ(must(rig.inspect()), (Found{.mode = GetParam(), .epoch = first_epoch}));
    expect_untouched(rig.hardware(), before);
    EXPECT_EQ(test::memory_vfs::operations(), operations);
    EXPECT_EQ(rig.hardware().calls(FakeCall::create) + rig.hardware().calls(FakeCall::erase), changes);
    EXPECT_EQ(rig.derivations(), 1U);
}

struct Listing {
    std::string name;
    std::vector<KeyName> keys;
    Error error = Error::integrity;
};

std::vector<Listing> refused_listings(const wire::VaultHeader& header, const KeyName& named)
{
    const auto other_mode = header.hw_mode == HardwareMode::keystore ? HardwareMode::software : HardwareMode::keystore;
    TpmPoint other_point{};
    other_point.fill(9);
    other_point.front() = wire::tpm_point_uncompressed;
    auto ahead = named;
    ahead.epoch = header.epoch + 2;
    return {
        {.name = "none", .keys = {}, .error = Error::hardware_key_missing},
        {.name = "two ahead beside the named key", .keys = {named, rotating(other_mode, header.epoch + 2)}, .error = Error::rollback},
        {.name = "one ahead without the named key", .keys = {rotating(other_mode, header.epoch + 1)}, .error = Error::rollback},
        {.name = "another mode", .keys = {rotating(other_mode, header.epoch)}, .error = Error::integrity},
        {.name = "another point", .keys = {KeyName{.mode = HardwareMode::tpm, .epoch = 1, .point = other_point}}, .error = Error::integrity},
        {.name = "named key two ahead", .keys = {ahead}, .error = Error::rollback},
    };
}

TEST_P(VaultFlows, ClassifiesTheListedKeysBeforeItDerivesAnything)
{
    Rig rig(GetParam());
    close_created(rig);
    const auto header = test::stored_header(rig.place());
    const auto named = test::keys_of(rig.hardware()).front();
    const auto before = rig.snapshot();
    for (const auto& listing : refused_listings(header, named)) {
        rig.hardware().list_instead(listing.keys);
        EXPECT_EQ(error_of(rig.inspect()), listing.error) << listing.name;
        EXPECT_EQ(error_of(rig.unlock()), listing.error) << listing.name;
        rig.hardware().heal();
    }
    for (const auto& [fault, error] : {std::pair{HardwareError::unavailable, Error::hardware_unavailable},
             std::pair{HardwareError::failure, Error::hardware_failure}, std::pair{HardwareError::key_missing, Error::hardware_failure}}) {
        rig.hardware().inject(Fault{.call = 1, .error = fault, .only = FakeCall::keys, .dead = true});
        EXPECT_EQ(error_of(rig.inspect()), error);
        EXPECT_EQ(error_of(rig.unlock()), error);
        rig.hardware().heal();
    }
    rig.hardware().lie(Lie::too_many_keys);
    EXPECT_EQ(error_of(rig.unlock()), Error::hardware_failure);
    rig.hardware().heal();
    EXPECT_EQ(rig.derivations(), 1U);
    EXPECT_EQ(rig.hardware().calls(FakeCall::evaluate), 2U);
    expect_untouched(rig.hardware(), before);
    EXPECT_TRUE(rig.unlock().has_value());
}

TEST_P(VaultFlows, CallsAMissingDeviceKeyMissingAndACopyBehindTheKeysRollback)
{
    Rig rig(GetParam());
    close_created(rig);
    const auto copy = rig.snapshot();
    static_cast<void>(must(rig.unlock()));
    const auto after_one = rig.snapshot();
    static_cast<void>(must(rig.unlock()));
    test::memory_vfs::restore(copy.files);
    if (GetParam() == HardwareMode::tpm) {
        EXPECT_TRUE(rig.unlock().has_value());
    } else {
        EXPECT_EQ(error_of(rig.inspect()), Error::rollback);
        EXPECT_EQ(error_of(rig.unlock()), Error::rollback);
        test::memory_vfs::restore(after_one.files);
        EXPECT_EQ(error_of(rig.unlock()), Error::rollback);
    }
    rig.hardware().restore(test::FakeDevice{});
    EXPECT_EQ(error_of(rig.inspect()), Error::hardware_key_missing);
    EXPECT_EQ(error_of(rig.unlock()), Error::hardware_key_missing);
}

TEST_P(VaultFlows, AcceptsTheCopyLeftByACrashBetweenTheCommitAndThePrune)
{
    Rig rig(GetParam());
    close_created(rig);
    const auto copy = rig.snapshot();
    static_cast<void>(must(rig.unlock()));
    auto device = rig.hardware().device();
    for (const auto& key : copy.device.keys) {
        if (std::ranges::find(device.keys, key) == device.keys.end()) {
            device.keys.push_back(key);
        }
    }
    test::memory_vfs::restore(copy.files);
    rig.hardware().restore(device);
    EXPECT_EQ(must(rig.unlock()).epoch(), first_epoch + 1);
    EXPECT_TRUE(names_only(rig.hardware(), test::stored_header(rig.place())));
}

TEST_P(VaultFlows, RefusesAHeaderCostAboveThePlatformCeilingBeforeItDerives)
{
    Rig rig(GetParam());
    close_created(rig);
    auto header = test::stored_header(rig.place());
    const auto original = header;
    header.ops = android_limits.ceiling.ops + 1;
    test::store_header(rig.place(), header);
    EXPECT_EQ(error_of(rig.unlock_on(Platform::android)), Error::integrity);
    EXPECT_EQ(rig.derivations(), 1U);
    EXPECT_EQ(error_of(rig.unlock_on(Platform::desktop)), Error::wrong_passphrase);
    EXPECT_EQ(rig.derivations(), 2U);
    header = original;
    header.mem = android_limits.ceiling.mem * 2;
    test::store_header(rig.place(), header);
    EXPECT_EQ(error_of(rig.unlock_on(Platform::android)), Error::integrity);
    header.mem = cost_ceiling.mem * 2;
    test::store_header(rig.place(), header);
    EXPECT_EQ(error_of(rig.unlock_on(Platform::desktop)), Error::integrity);
    EXPECT_EQ(error_of(rig.inspect()), Error::integrity);
    EXPECT_EQ(rig.derivations(), 2U);
    test::store_header(rig.place(), original);
    EXPECT_TRUE(rig.unlock().has_value());
}

TEST_P(VaultFlows, CallsAnyEditOfTheKeyFieldsAWrongPassphrase)
{
    Rig rig(GetParam());
    close_created(rig);
    const auto original = test::stored_header(rig.place());
    auto salted = original;
    salted.salt.front() ^= 1U;
    auto wrapped = original;
    wrapped.wrapped_data_key.back() ^= 1U;
    for (const auto& edited : {salted, wrapped}) {
        test::store_header(rig.place(), edited);
        EXPECT_EQ(error_of(rig.unlock()), Error::wrong_passphrase);
        EXPECT_TRUE(names_only(rig.hardware(), original));
    }
    test::store_header(rig.place(), original);
    EXPECT_TRUE(rig.unlock().has_value());
}

Error evaluation_error(HardwareMode mode, HardwareError error)
{
    const bool tpm = mode == HardwareMode::tpm;
    switch (error) {
    case HardwareError::key_missing:
        return Error::hardware_key_missing;
    case HardwareError::authorisation_failed:
        return tpm ? Error::wrong_passphrase : Error::hardware_failure;
    case HardwareError::lockout:
        return tpm ? Error::hardware_lockout : Error::hardware_failure;
    case HardwareError::unavailable:
        return Error::hardware_unavailable;
    case HardwareError::mismatch:
        return tpm ? Error::integrity : Error::hardware_failure;
    case HardwareError::unsupported:
    case HardwareError::exists:
    case HardwareError::failure:
        break;
    }
    return Error::hardware_failure;
}

TEST_P(VaultFlows, MapsEveryErrorOfTheEvaluationAndWritesNothing)
{
    Rig rig(GetParam());
    close_created(rig);
    const auto before = rig.snapshot();
    for (std::uint8_t value = 1; value <= 8; ++value) {
        const auto error = static_cast<HardwareError>(value);
        rig.hardware().inject(Fault{.call = 1, .error = error, .only = FakeCall::evaluate, .dead = true});
        EXPECT_EQ(error_of(rig.unlock()), evaluation_error(GetParam(), error)) << static_cast<int>(value);
        rig.hardware().heal();
    }
    for (const auto lie : {Lie::short_output, Lie::zero_output}) {
        rig.hardware().lie(lie);
        EXPECT_EQ(error_of(rig.unlock()), Error::hardware_failure);
        rig.hardware().heal();
    }
    EXPECT_EQ(rig.hardware().calls(FakeCall::create), 1U);
    expect_untouched(rig.hardware(), before);
    EXPECT_TRUE(rig.unlock().has_value());
}

TEST(VaultUnlock, CallsALockedPhoneUnavailable)
{
    Rig rig(HardwareMode::keystore);
    close_created(rig);
    rig.hardware().device().locked = true;
    EXPECT_EQ(error_of(rig.unlock()), Error::hardware_unavailable);
    rig.hardware().device().locked = false;
    EXPECT_TRUE(rig.unlock().has_value());
}

TEST(VaultUnlock, CountsEveryWrongPassphraseTowardsTheTpmLockout)
{
    Rig rig(HardwareMode::tpm);
    close_created(rig);
    rig.hardware().device().tpm.lockout_after = 2;
    EXPECT_EQ(error_of(rig.unlock(second_passphrase)), Error::wrong_passphrase);
    EXPECT_EQ(error_of(rig.unlock(second_passphrase)), Error::wrong_passphrase);
    EXPECT_EQ(rig.hardware().device().tpm.failures, 2U);
    EXPECT_EQ(error_of(rig.unlock()), Error::hardware_lockout);
    rig.hardware().device().tpm.failures = 0;
    EXPECT_TRUE(rig.unlock().has_value());
}

void expect_salvage_only(Vault& vault, std::size_t records, bool verified)
{
    EXPECT_EQ(vault.status(), Status::integrity);
    EXPECT_FALSE(vault::detail::Flows::holds_passphrase_key(vault));
    EXPECT_EQ(error_of(vault.get(contacts, bytes_of("alice"))), Error::integrity);
    EXPECT_EQ(error_of(vault.list(contacts)), Error::integrity);
    EXPECT_EQ(error_of(vault.put(contacts, bytes_of("carol"), test::payload_of(9))), Error::integrity);
    EXPECT_EQ(error_of(vault.change_passphrase(first_passphrase, second_passphrase)), Error::integrity);
    std::size_t marked = 0;
    const auto seeded = contents_of(seeds());
    const auto salvaged = vault.salvage([&](const Salvaged& record) {
        const auto found = seeded.find(std::pair(record.type, Bytes(record.id.begin(), record.id.end())));
        ASSERT_NE(found, seeded.end());
        EXPECT_EQ(Bytes(record.payload.begin(), record.payload.end()), found->second);
        marked += record.verified ? 1 : 0;
    });
    ASSERT_TRUE(salvaged.has_value());
    EXPECT_EQ(*salvaged, records);
    EXPECT_EQ(marked, verified ? records : 0);
}

TEST_P(VaultFlows, OpensAHeaderWhoseCheckFailsWhileItsKeyUnwrapsOnlyForSalvage)
{
    Rig rig(GetParam());
    close_created(rig);
    auto header = test::stored_header(rig.place());
    header.check.front() ^= 1U;
    test::store_header(rig.place(), header);
    const auto before = rig.snapshot();
    {
        auto vault = must(rig.unlock());
        EXPECT_EQ(vault.epoch(), first_epoch);
        expect_salvage_only(vault, seeds().size(), false);
    }
    expect_untouched(rig.hardware(), before);
}

TEST_P(VaultFlows, OpensAVaultWithAManifestOfAnotherEpochOnlyForSalvage)
{
    Rig rig(GetParam());
    close_created(rig);
    const auto older = test::stored(rig.place()).manifest;
    static_cast<void>(must(rig.unlock()));
    test::store_manifest(rig.place(), older);
    const auto before = rig.snapshot();
    {
        auto vault = must(rig.unlock());
        expect_salvage_only(vault, seeds().size(), false);
    }
    expect_untouched(rig.hardware(), before);
}

TEST_P(VaultFlows, OpensAVaultWithAMissingOrMovedRowOnlyForSalvage)
{
    for (const std::string_view edit : {"DELETE FROM record WHERE slot = (SELECT min(slot) FROM record)",
             "UPDATE record SET slot = slot + 1 WHERE slot = (SELECT min(slot) FROM record)",
             "INSERT INTO record SELECT slot + 1, address FROM record WHERE slot = (SELECT max(slot) FROM record)"}) {
        Rig rig(GetParam());
        close_created(rig);
        {
            const test::Side side(rig.place());
            side.run(edit);
        }
        const auto before = rig.snapshot();
        {
            auto vault = must(rig.unlock());
            expect_salvage_only(vault, edit.starts_with("INSERT") ? seeds().size() : seeds().size() - 1, false);
        }
        expect_untouched(rig.hardware(), before);
    }
}

TEST_P(VaultFlows, SkipsAMalformedRowWhereverItIsAndSalvagesEveryOtherRecord)
{
    for (const std::string_view slot : {"1", "9223372036854775807"}) {
        Rig rig(GetParam());
        close_created(rig);
        {
            const test::Side side(rig.place());
            side.run("PRAGMA ignore_check_constraints = ON");
            side.run("INSERT INTO record (slot, address) VALUES (" + std::string(slot) + ", zeroblob(10))");
        }
        auto vault = must(rig.unlock());
        SCOPED_TRACE(slot);
        expect_salvage_only(vault, seeds().size(), false);
    }
}

TEST_P(VaultFlows, ReportsAnExportThatCannotReadEveryRecord)
{
    Rig rig(GetParam());
    close_filled(rig);
    {
        const test::Side side(rig.place());
        side.run("DELETE FROM record WHERE slot = (SELECT min(slot) FROM record)");
    }
    const auto left = seeds().size() + filler_count - 1;
    auto vault = must(rig.unlock());
    EXPECT_EQ(vault.status(), Status::integrity);
    std::size_t delivered = 0;
    const auto partial = vault.salvage([&delivered](const Salvaged&) {
        if (++delivered == 1) {
            test::memory_vfs::inject(test::failing_reads(SQLITE_IOERR_READ));
        }
    });
    test::heal_storage();
    EXPECT_EQ(error_of(partial), Error::storage);
    EXPECT_GE(delivered, 1U);
    EXPECT_LT(delivered, left);
    EXPECT_EQ(vault.salvage([](const Salvaged&) {}), Result<std::size_t>(left));
}

TEST_P(VaultFlows, StopsTheScanOneRowAfterTheCountOfTheManifest)
{
    Rig rig(GetParam());
    const test::Snapshot early = [&rig] {
        auto vault = created(rig);
        const auto taken = rig.snapshot();
        test::fill(vault, fillers, filler_count, filler_size);
        return taken;
    }();
    const auto late = rig.snapshot();
    rig.restore(early);
    const auto counted = test::stored(rig.place()).manifest;
    const auto& ledger = crypto::detail::wiping_ledger();
    auto start = ledger.made;
    {
        const auto vault = must(rig.unlock());
        EXPECT_EQ(vault.status(), Status::open);
    }
    const auto verified = ledger.made - start;
    rig.restore(late);
    test::store_manifest(rig.place(), counted);
    start = ledger.made;
    auto vault = must(rig.unlock());
    EXPECT_EQ(ledger.made - start, verified);
    EXPECT_EQ(vault.status(), Status::integrity);
    EXPECT_EQ(vault.salvage([](const Salvaged&) {}), Result<std::size_t>(seeds().size() + filler_count));
}

TEST_P(VaultFlows, ErasesAnOrphanOfTheNextEpochBeforeItMakesThatKeyAgain)
{
    if (GetParam() == HardwareMode::tpm) {
        GTEST_SKIP() << "a TPM key changes only with the passphrase";
    }
    Rig rig(GetParam());
    close_created(rig);
    const auto orphan = plant(rig.hardware(), GetParam(), first_epoch + 1);
    const auto planted = rig.hardware().device().keys.back();
    EXPECT_EQ(planted.name, orphan);
    const auto vault = must(rig.unlock());
    EXPECT_EQ(vault.epoch(), first_epoch + 1);
    const auto& keys = rig.hardware().device().keys;
    ASSERT_EQ(keys.size(), 1U);
    EXPECT_EQ(keys.front().name, orphan);
    EXPECT_NE(keys.front().secret, planted.secret);
}

TEST_P(VaultFlows, FailsTheUnlockWhenTheEpochCannotMoveAndKeepsTheVaultAsItWas)
{
    const std::vector<std::pair<KeyStoreFailure, bool>> failures{
        {{.name = "create unavailable",
             .fault = Fault{.call = 1, .error = HardwareError::unavailable, .only = FakeCall::create, .dead = false},
             .lie = std::nullopt,
             .error = Error::hardware_unavailable,
             .plants = false},
            false},
        {{.name = "create failure",
             .fault = Fault{.call = 1, .error = HardwareError::failure, .only = FakeCall::create, .dead = false},
             .lie = std::nullopt,
             .error = Error::hardware_failure,
             .plants = false},
            false},
        {{.name = "create unsupported",
             .fault = Fault{.call = 1, .error = HardwareError::unsupported, .only = FakeCall::create, .dead = false},
             .lie = std::nullopt,
             .error = Error::hardware_failure,
             .plants = false},
            false},
        {{.name = "second evaluation unavailable",
             .fault = Fault{.call = 3, .error = HardwareError::unavailable, .only = FakeCall::evaluate, .dead = false},
             .lie = std::nullopt,
             .error = Error::hardware_unavailable,
             .plants = false},
            false},
        {{.name = "orphan kept", .fault = std::nullopt, .lie = Lie::kept_on_erase, .error = Error::hardware_failure, .plants = true},
            true},
        {{.name = "orphan erase fails",
             .fault = Fault{.call = 1, .error = HardwareError::failure, .only = FakeCall::erase, .dead = false},
             .lie = std::nullopt,
             .error = Error::hardware_failure,
             .plants = true},
            true},
        {{.name = "orphan erase unavailable",
             .fault = Fault{.call = 1, .error = HardwareError::unavailable, .only = FakeCall::erase, .dead = false},
             .lie = std::nullopt,
             .error = Error::hardware_unavailable,
             .plants = true},
            true},
    };
    if (GetParam() == HardwareMode::tpm) {
        GTEST_SKIP() << "an unlock makes no TPM key";
    }
    for (const auto& [failure, orphan] : failures) {
        Rig rig(GetParam());
        close_created(rig);
        if (failure.plants) {
            plant(rig.hardware(), GetParam(), first_epoch + 1);
        }
        const auto before = rig.snapshot();
        arm(rig.hardware(), failure);
        EXPECT_EQ(error_of(rig.unlock()), failure.error) << failure.name;
        rig.hardware().heal();
        EXPECT_EQ(significant(test::memory_vfs::files()), significant(before.files)) << failure.name;
        const auto keys = test::keys_of(rig.hardware());
        EXPECT_EQ(keys.size(), orphan ? 2U : 1U) << failure.name;
        EXPECT_TRUE(std::ranges::find(keys, rotating(GetParam(), first_epoch)) != keys.end()) << failure.name;
        EXPECT_EQ(must(rig.unlock()).epoch(), first_epoch + 1) << failure.name;
        EXPECT_TRUE(names_only(rig.hardware(), test::stored_header(rig.place()))) << failure.name;
    }
}

TEST_P(VaultFlows, MakesNoKeyAtATpmUnlockAndNoneBeforeItVerifies)
{
    Rig rig(GetParam());
    close_created(rig);
    const auto creates = rig.hardware().calls(FakeCall::create);
    const auto erases = rig.hardware().calls(FakeCall::erase);
    EXPECT_EQ(error_of(rig.unlock(second_passphrase)), Error::wrong_passphrase);
    EXPECT_EQ(rig.hardware().calls(FakeCall::create), creates);
    EXPECT_EQ(rig.hardware().calls(FakeCall::erase), erases);
    static_cast<void>(must(rig.unlock()));
    const bool rotating_mode = GetParam() != HardwareMode::tpm;
    EXPECT_EQ(rig.hardware().calls(FakeCall::create), creates + (rotating_mode ? 1 : 0));
    EXPECT_EQ(rig.hardware().calls(FakeCall::erase), erases + (rotating_mode ? 1 : 0));
}

TEST_P(VaultFlows, KeepsBothKeysAfterAnUnlockCommitWhoseOutcomeIsNotKnown)
{
    Rig rig(GetParam());
    close_created(rig);
    const auto closed = rig.snapshot();
    const auto start = test::memory_vfs::operations();
    static_cast<void>(must(rig.unlock()));
    const auto span = test::memory_vfs::operations() - start;
    std::set<std::string> seen;
    for (std::uint64_t step = 0; step <= span; ++step) {
        rig.restore(closed);
        test::memory_vfs::inject(test::failing_writes(SQLITE_IOERR_WRITE, test::memory_vfs::operations() + step));
        auto result = rig.unlock();
        test::heal_storage();
        if (result) {
            seen.insert(result->erasure_pending() ? "pending" : "done");
            EXPECT_EQ(result->epoch(), first_epoch + 1);
            result->lock();
        } else {
            EXPECT_EQ(result.error(), Error::storage) << step;
            seen.insert("refused");
            const auto keys = test::keys_of(rig.hardware());
            EXPECT_TRUE(std::ranges::find(keys, closed.device.keys.front().name) != keys.end()) << step;
            EXPECT_EQ(keys.size(), GetParam() == HardwareMode::tpm ? 1U : 2U) << step;
        }
        auto again = rig.unlock();
        ASSERT_TRUE(again.has_value()) << step << " " << error_name(again.error());
        EXPECT_EQ(test::contents_of(*again, record_types), contents_of(seeds())) << step;
        again->lock();
        EXPECT_TRUE(names_only(rig.hardware(), test::stored_header(rig.place()))) << step;
    }
    EXPECT_TRUE(seen.contains("pending"));
    EXPECT_TRUE(seen.contains("refused"));
    EXPECT_TRUE(seen.contains("done"));
}

TEST(VaultUnlock, RefusesASecondConnectionWhileTheVaultIsOpen)
{
    Rig rig(HardwareMode::keystore);
    auto vault = created(rig);
    EXPECT_EQ(error_of(rig.unlock()), Error::busy);
    EXPECT_EQ(error_of(rig.inspect()), Error::busy);
    EXPECT_EQ(error_of(rig.wipe()), Error::busy);
    EXPECT_EQ(error_of(rig.create()), Error::busy);
    EXPECT_EQ(vault.status(), Status::open);
    vault.lock();
    EXPECT_TRUE(rig.unlock().has_value());
}

TEST_P(VaultFlows, LocksIntoAStateThatRefusesEveryCall)
{
    Rig rig(GetParam());
    auto vault = created(rig);
    vault.lock();
    vault.lock();
    EXPECT_EQ(vault.status(), Status::locked);
    EXPECT_EQ(error_of(vault.get(contacts, bytes_of("alice"))), Error::locked);
    EXPECT_EQ(error_of(vault.list(contacts)), Error::locked);
    EXPECT_EQ(error_of(vault.put(contacts, bytes_of("carol"), test::payload_of(9))), Error::locked);
    EXPECT_EQ(error_of(vault.remove(contacts, bytes_of("alice"))), Error::locked);
    EXPECT_EQ(error_of(vault.change_passphrase(first_passphrase, second_passphrase)), Error::locked);
    EXPECT_EQ(error_of(vault.salvage([](const Salvaged&) {})), Error::locked);
    auto opened = must(rig.unlock());
    auto target = std::move(opened);
    EXPECT_EQ(target.status(), Status::open);
    EXPECT_EQ(target.epoch(), first_epoch + 1);
    EXPECT_EQ(test::read(target, contacts, bytes_of("alice")), std::optional<Bytes>(test::payload_of(1)));
    target = std::move(vault);
    EXPECT_EQ(target.status(), Status::locked);
    EXPECT_EQ(must(rig.unlock()).epoch(), first_epoch + 2);
}

TEST_P(VaultFlows, WipesTheFileAndEveryKeyOfAClosedVault)
{
    Rig rig(GetParam());
    close_created(rig);
    plant(rig.hardware(), HardwareMode::software, 7);
    EXPECT_TRUE(rig.wipe().has_value());
    EXPECT_FALSE(test::vault_files_exist(rig.place()));
    EXPECT_TRUE(test::keys_of(rig.hardware()).empty());
    EXPECT_EQ(error_of(rig.inspect()), Error::no_vault);
    EXPECT_EQ(error_of(rig.unlock()), Error::no_vault);
    EXPECT_TRUE(rig.wipe().has_value());
    EXPECT_TRUE(rig.create().has_value());
}

TEST_P(VaultFlows, ZeroesTheStoredHeaderInTheFileBeforeItErasesAKey)
{
    Rig rig(GetParam());
    close_created(rig);
    const auto header = test::stored(rig.place()).header;
    const auto erases = rig.hardware().calls(FakeCall::erase);
    std::optional<test::MemoryFiles> at_erase;
    test::memory_vfs::observe([&](const test::MemoryFiles& files) {
        if (!at_erase && rig.hardware().calls(FakeCall::erase) > erases) {
            at_erase = files;
        }
    });
    const auto wiped = rig.wipe();
    test::memory_vfs::observe({});
    EXPECT_TRUE(wiped.has_value());
    if (!at_erase) {
        FAIL() << "the wipe erased no key";
    }
    const auto file = at_erase->find(rig.place().path());
    if (file == at_erase->end()) {
        FAIL() << "the vault file was gone before the first key was erased";
    }
    EXPECT_FALSE(test::contains(file->second.durable, header));
    EXPECT_FALSE(test::contains(file->second.current, header));
    const auto log = at_erase->find(rig.place().path("-wal"));
    EXPECT_TRUE(log == at_erase->end() || log->second.current.empty());
}

TEST_P(VaultFlows, LocksAndWipesAnOpenVault)
{
    Rig rig(GetParam());
    auto vault = created(rig);
    EXPECT_TRUE(vault.lock_and_wipe().has_value());
    EXPECT_EQ(vault.status(), Status::locked);
    EXPECT_FALSE(test::vault_files_exist(rig.place()));
    EXPECT_TRUE(test::keys_of(rig.hardware()).empty());
    EXPECT_EQ(error_of(rig.inspect()), Error::no_vault);
}

TEST_P(VaultFlows, FinishesAWipeThatStoppedHalfWay)
{
    Rig rig(GetParam());
    close_created(rig);
    {
        const test::Side side(rig.place());
        side.run("UPDATE vault SET header = zeroblob(length(header)), manifest = zeroblob(length(manifest)) WHERE id = 1");
    }
    EXPECT_EQ(error_of(rig.inspect()), Error::wiped);
    EXPECT_TRUE(rig.wipe().has_value());
    EXPECT_EQ(error_of(rig.inspect()), Error::no_vault);
    EXPECT_TRUE(test::keys_of(rig.hardware()).empty());
}

TEST(VaultWipe, RemovesAForeignFileAndAnyKeyWithoutAVault)
{
    Rig rig(HardwareMode::keystore);
    plant(rig.hardware(), HardwareMode::keystore, 3);
    EXPECT_TRUE(rig.wipe().has_value());
    EXPECT_TRUE(test::keys_of(rig.hardware()).empty());
    test::memory_vfs::put(rig.place().path(), random_bytes(4096));
    EXPECT_TRUE(rig.wipe().has_value());
    EXPECT_FALSE(test::vault_files_exist(rig.place()));
}

TEST(VaultWipe, ReportsAKeyOrAFileThatSurvives)
{
    {
        Rig rig(HardwareMode::keystore);
        close_created(rig);
        rig.hardware().lie(Lie::kept_on_erase);
        EXPECT_EQ(error_of(rig.wipe()), Error::hardware_failure);
        EXPECT_FALSE(test::vault_files_exist(rig.place()));
        rig.hardware().heal();
        EXPECT_TRUE(rig.wipe().has_value());
        EXPECT_TRUE(test::keys_of(rig.hardware()).empty());
    }
    {
        Rig rig(HardwareMode::keystore);
        close_created(rig);
        rig.hardware().inject(Fault{.call = 1, .error = HardwareError::unavailable, .only = FakeCall::keys, .dead = true});
        EXPECT_EQ(error_of(rig.wipe()), Error::hardware_unavailable);
        EXPECT_FALSE(test::vault_files_exist(rig.place()));
        rig.hardware().heal();
        EXPECT_TRUE(rig.wipe().has_value());
        EXPECT_TRUE(test::keys_of(rig.hardware()).empty());
    }
    Rig rig(HardwareMode::keystore);
    close_created(rig);
    test::memory_vfs::inject(test::failing_writes(SQLITE_IOERR_DELETE, 0));
    EXPECT_EQ(error_of(rig.wipe()), Error::storage);
    test::heal_storage();
    EXPECT_TRUE(test::keys_of(rig.hardware()).empty());
    EXPECT_TRUE(rig.wipe().has_value());
    EXPECT_FALSE(test::vault_files_exist(rig.place()));
}

TEST(VaultPublic, RunsEveryFlowWithArgon2idOnTheFileSystem)
{
    const test::Place place(test::Backing::os);
    FakeHardware hardware(FakePlatform::android);
    const auto seeded = seeds();
    const auto changes = changes_of(seeded);
    {
        auto vault = must(Vault::create(place.path(), hardware, Platform::android, first_passphrase, Protection::hardware, changes));
        EXPECT_EQ(vault.mode(), HardwareMode::keystore);
        EXPECT_EQ(test::contents_of(vault, record_types), contents_of(seeded));
    }
    EXPECT_EQ(must(Vault::inspect(place.path(), hardware, Platform::android)), (Found{.mode = HardwareMode::keystore, .epoch = 1}));
    EXPECT_EQ(error_of(Vault::unlock(place.path(), hardware, Platform::android, second_passphrase)), Error::wrong_passphrase);
    {
        auto vault = must(Vault::unlock(place.path(), hardware, Platform::android, first_passphrase));
        EXPECT_EQ(vault.epoch(), 2U);
        EXPECT_EQ(test::contents_of(vault, record_types), contents_of(seeded));
        EXPECT_TRUE(vault.remove(contacts, bytes_of("bob")).has_value());
    }
    const auto header = test::stored_header(place);
    EXPECT_EQ(header.ops, android_limits.cost.ops);
    EXPECT_EQ(header.mem, android_limits.cost.mem);
    EXPECT_TRUE(Vault::wipe(place.path(), hardware).has_value());
    EXPECT_FALSE(std::filesystem::exists(std::filesystem::path(place.path())));
    EXPECT_TRUE(hardware.names().empty());
    EXPECT_EQ(error_of(Vault::inspect(place.path(), hardware, Platform::android)), Error::no_vault);
}

}
}
