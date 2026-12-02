// SPDX-FileCopyrightText: 2026 LUME Inc.
// SPDX-License-Identifier: AGPL-3.0-only

#include "lume/vault/vault.hpp"

#include "lume/crypto/bytes.hpp"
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
#include <cstddef>
#include <cstdint>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace lume::vault {
namespace {

using test::bytes_of;
using test::error_of;
using test::FakeCall;
using test::Fault;
using test::first_passphrase;
using test::Lie;
using test::must;
using test::Rig;
using test::second_passphrase;
using test::significant;
using wire::HardwareMode;

constexpr RecordType contacts = 1;
constexpr RecordType fillers = 3;
constexpr std::array<RecordType, 1> record_types{contacts};
constexpr std::size_t filler_count = 64;
constexpr std::size_t filler_size = 1500;

class VaultChange : public ::testing::TestWithParam<HardwareMode> {};

INSTANTIATE_TEST_SUITE_P(Modes, VaultChange, ::testing::ValuesIn(test::vault_modes),
    [](const ::testing::TestParamInfo<HardwareMode>& instance) { return test::mode_name(instance.param); });

test::Contents seeded_contents()
{
    return {{{contacts, bytes_of("alice")}, test::payload_of(1)}, {{contacts, bytes_of("bob")}, test::payload_of(2, 900)}};
}

void close_seeded(Rig& rig)
{
    auto vault = must(rig.create());
    for (const auto& [key, payload] : seeded_contents()) {
        must(vault.put(key.first, key.second, payload));
    }
    vault.lock();
}

bool names_only(const test::FakeHardware& hardware, const wire::VaultHeader& header)
{
    const auto keys = test::keys_of(hardware);
    return keys.size() == 1 && names(header, keys.front());
}

TEST_P(VaultChange, ChangesThePassphraseUnderANewSaltAndKey)
{
    Rig rig(GetParam());
    close_seeded(rig);
    const auto before = test::stored_header(rig.place());
    const auto old_keys = test::keys_of(rig.hardware());
    {
        auto vault = must(rig.unlock());
        EXPECT_TRUE(vault.change_passphrase(first_passphrase, second_passphrase).has_value());
        EXPECT_EQ(vault.status(), Status::open);
        EXPECT_EQ(vault.epoch(), first_epoch + 2);
        EXPECT_FALSE(vault.erasure_pending());
        EXPECT_EQ(test::contents_of(vault, record_types), seeded_contents());
        EXPECT_TRUE(vault.put(contacts, bytes_of("carol"), test::payload_of(3)).has_value());
        EXPECT_TRUE(test::log_is_empty(rig.place()));
    }
    const auto after = test::stored_header(rig.place());
    EXPECT_NE(after.salt, before.salt);
    EXPECT_EQ(after.epoch, first_epoch + 2);
    EXPECT_EQ(after.hw_mode, GetParam());
    EXPECT_TRUE(names_only(rig.hardware(), after));
    EXPECT_NE(test::keys_of(rig.hardware()), old_keys);
    if (GetParam() == HardwareMode::tpm) {
        EXPECT_NE(after.tpm_point, before.tpm_point);
    }
    EXPECT_EQ(error_of(rig.unlock(first_passphrase)), Error::wrong_passphrase);
    auto vault = must(rig.unlock(second_passphrase));
    EXPECT_EQ(vault.epoch(), first_epoch + 3);
    auto expected = seeded_contents();
    expected.emplace(std::pair(contacts, bytes_of("carol")), test::payload_of(3));
    EXPECT_EQ(test::contents_of(vault, record_types), expected);
    EXPECT_TRUE(vault.change_passphrase(second_passphrase, first_passphrase).has_value());
}

TEST_P(VaultChange, RefusesAWrongCurrentPassphraseAndKeepsTheSession)
{
    Rig rig(GetParam());
    close_seeded(rig);
    auto vault = must(rig.unlock());
    const auto files = test::memory_vfs::files();
    const auto keys = rig.hardware().device().keys;
    const auto creates = rig.hardware().calls(FakeCall::create);
    EXPECT_EQ(error_of(vault.change_passphrase("not the passphrase at all", second_passphrase)), Error::wrong_passphrase);
    EXPECT_EQ(vault.status(), Status::open);
    EXPECT_EQ(test::memory_vfs::files(), files);
    EXPECT_EQ(rig.hardware().device().keys, keys);
    EXPECT_EQ(rig.hardware().calls(FakeCall::create), creates);
    EXPECT_EQ(rig.hardware().device().tpm.failures, GetParam() == HardwareMode::tpm ? 1U : 0U);
    EXPECT_EQ(test::contents_of(vault, record_types), seeded_contents());
    EXPECT_TRUE(vault.change_passphrase(first_passphrase, second_passphrase).has_value());
}

TEST(VaultChange, ChecksTheNewPassphraseBeforeItDerivesAnything)
{
    for (const auto mode : test::vault_modes) {
        Rig rig(mode);
        auto vault = must(rig.create());
        const auto derivations = rig.derivations();
        EXPECT_EQ(error_of(vault.change_passphrase(first_passphrase, "nine char")), Error::passphrase_too_short);
        EXPECT_EQ(error_of(vault.change_passphrase(first_passphrase, std::string(passphrase_bound + 1, 'a'))), Error::invalid_passphrase);
        EXPECT_EQ(error_of(vault.change_passphrase(first_passphrase, "fourteen chars\xff!")), Error::invalid_passphrase);
        const auto thirteen = vault.change_passphrase(first_passphrase, "thirteen char");
        if (mode == HardwareMode::software) {
            EXPECT_EQ(error_of(thirteen), Error::passphrase_too_short);
        } else {
            EXPECT_TRUE(thirteen.has_value());
        }
        EXPECT_EQ(rig.derivations(), derivations + (mode == HardwareMode::software ? 0 : 2));
        EXPECT_EQ(vault.status(), Status::open);
    }
}

struct ChangeFailure {
    std::string name;
    Fault fault;
    Error error = Error::hardware_failure;
};

TEST_P(VaultChange, MapsEveryFailureOfTheKeyStoreAndLeavesNoNewKey)
{
    const bool tpm = GetParam() == HardwareMode::tpm;
    const std::vector<ChangeFailure> failures{
        {.name = "evaluate unavailable",
            .fault = Fault{.call = 1, .error = HardwareError::unavailable, .only = FakeCall::evaluate, .dead = false},
            .error = Error::hardware_unavailable},
        {.name = "evaluate key missing",
            .fault = Fault{.call = 1, .error = HardwareError::key_missing, .only = FakeCall::evaluate, .dead = false},
            .error = Error::hardware_key_missing},
        {.name = "list unavailable",
            .fault = Fault{.call = 1, .error = HardwareError::unavailable, .only = FakeCall::keys, .dead = false},
            .error = Error::hardware_unavailable},
        {.name = "create failure",
            .fault = Fault{.call = 1, .error = HardwareError::failure, .only = FakeCall::create, .dead = false},
            .error = Error::hardware_failure},
        {.name = "create unsupported",
            .fault = Fault{.call = 1, .error = HardwareError::unsupported, .only = FakeCall::create, .dead = false},
            .error = Error::hardware_failure},
        {.name = "confirming evaluation lost",
            .fault = Fault{.call = 3, .error = HardwareError::key_missing, .only = FakeCall::evaluate, .dead = false},
            .error = Error::hardware_failure},
        {.name = "confirming evaluation locked out",
            .fault = Fault{.call = 2, .error = HardwareError::lockout, .only = FakeCall::evaluate, .dead = false},
            .error = tpm ? Error::hardware_lockout : Error::hardware_failure},
    };
    Rig rig(GetParam());
    close_seeded(rig);
    for (const auto& failure : failures) {
        auto vault = must(rig.unlock());
        const auto files = test::memory_vfs::files();
        const auto keys = rig.hardware().device().keys;
        auto fault = failure.fault;
        if (fault.only) {
            fault.call += rig.hardware().calls(*fault.only);
        }
        rig.hardware().inject(fault);
        EXPECT_EQ(error_of(vault.change_passphrase(first_passphrase, second_passphrase)), failure.error) << failure.name;
        rig.hardware().heal();
        EXPECT_EQ(vault.status(), Status::open) << failure.name;
        EXPECT_EQ(test::memory_vfs::files(), files) << failure.name;
        EXPECT_EQ(rig.hardware().device().keys, keys) << failure.name;
    }
    for (const auto& [lie, error] : {std::pair{Lie::unstable_output, Error::wrong_passphrase},
             std::pair{Lie::zero_output, Error::hardware_failure}, std::pair{Lie::short_output, Error::hardware_failure}}) {
        auto vault = must(rig.unlock());
        const auto keys = rig.hardware().device().keys;
        rig.hardware().lie(lie);
        EXPECT_EQ(error_of(vault.change_passphrase(first_passphrase, second_passphrase)), error);
        rig.hardware().heal();
        EXPECT_EQ(rig.hardware().device().keys, keys);
        EXPECT_EQ(vault.status(), Status::open);
    }
    auto vault = must(rig.unlock());
    EXPECT_TRUE(vault.change_passphrase(first_passphrase, second_passphrase).has_value());
}

TEST(VaultChange, ErasesAnOrphanOfTheNextEpochBeforeItMakesThatKey)
{
    Rig rig(HardwareMode::keystore);
    close_seeded(rig);
    auto vault = must(rig.unlock());
    const KeyName orphan{.mode = HardwareMode::keystore, .epoch = vault.epoch() + 1, .point = std::nullopt};
    static_cast<void>(must(rig.hardware().create(orphan, {})));
    const auto planted = rig.hardware().device().keys.back();
    EXPECT_TRUE(vault.change_passphrase(first_passphrase, second_passphrase).has_value());
    const auto& keys = rig.hardware().device().keys;
    ASSERT_EQ(keys.size(), 1U);
    EXPECT_EQ(keys.front().name, orphan);
    EXPECT_NE(keys.front().secret, planted.secret);
}

TEST(VaultChange, KeepsEveryKeyWhenTheOrphanOfTheNextEpochCannotBeErased)
{
    Rig rig(HardwareMode::keystore);
    close_seeded(rig);
    auto vault = must(rig.unlock());
    const KeyName orphan{.mode = HardwareMode::keystore, .epoch = vault.epoch() + 1, .point = std::nullopt};
    static_cast<void>(must(rig.hardware().create(orphan, {})));
    const auto keys = rig.hardware().device().keys;
    const auto files = test::memory_vfs::files();
    rig.hardware().inject(
        Fault{.call = rig.hardware().calls(FakeCall::erase) + 1, .error = HardwareError::unavailable, .only = FakeCall::erase, .dead = false});
    EXPECT_EQ(error_of(vault.change_passphrase(first_passphrase, second_passphrase)), Error::hardware_unavailable);
    rig.hardware().heal();
    EXPECT_EQ(vault.status(), Status::open);
    EXPECT_EQ(rig.hardware().device().keys, keys);
    EXPECT_EQ(test::memory_vfs::files(), files);
    EXPECT_TRUE(vault.change_passphrase(first_passphrase, second_passphrase).has_value());
}

TEST(VaultChange, RefusesANewTpmKeyThatReusesThePointOfTheCurrentOne)
{
    Rig rig(HardwareMode::tpm);
    close_seeded(rig);
    auto vault = must(rig.unlock());
    const auto current = rig.hardware().device().keys;
    if (current.size() != 1) {
        FAIL() << "the open vault does not hold exactly one key";
    }
    const auto failures = rig.hardware().device().tpm.failures;
    const auto files = test::memory_vfs::files();
    rig.hardware().lie(Lie::duplicate_point);
    EXPECT_EQ(error_of(vault.change_passphrase(first_passphrase, second_passphrase)), Error::hardware_failure);
    rig.hardware().heal();
    EXPECT_EQ(vault.status(), Status::open);
    EXPECT_EQ(rig.hardware().device().tpm.failures, failures);
    const auto& left = rig.hardware().device().keys;
    EXPECT_TRUE(std::ranges::find(left, current.front()) != left.end());
    EXPECT_EQ(test::memory_vfs::files(), files);
    rig.hardware().device().keys = current;
    EXPECT_TRUE(vault.change_passphrase(first_passphrase, second_passphrase).has_value());
}

TEST_P(VaultChange, ErasesTheNewKeyWhenTheCommitIsRolledBack)
{
    Rig rig(GetParam());
    {
        auto vault = must(rig.create());
        test::fill(vault, fillers, filler_count, filler_size);
    }
    std::uint64_t derivations = 0;
    auto environment = rig.environment();
    environment.derive = [&derivations, derive = rig.environment().derive](
                             std::string_view passphrase, const Salt& salt, Cost cost, Platform platform) {
        auto key = derive(passphrase, salt, cost, platform);
        if (++derivations == 2) {
            test::memory_vfs::inject(test::failing_reads(SQLITE_IOERR_READ));
        }
        return key;
    };
    auto vault = must(vault::detail::Flows::unlock(rig.place().path(), rig.hardware(), rig.platform(), first_passphrase, environment));
    const auto keys = rig.hardware().device().keys;
    const auto files = significant(test::memory_vfs::files());
    test::evict(vault, fillers);
    derivations = 0;
    EXPECT_EQ(error_of(vault.change_passphrase(first_passphrase, second_passphrase)), Error::storage);
    test::heal_storage();
    EXPECT_EQ(derivations, 2U);
    EXPECT_EQ(vault.status(), Status::open);
    EXPECT_EQ(rig.hardware().device().keys, keys);
    EXPECT_EQ(significant(test::memory_vfs::files()), files);
    EXPECT_TRUE(vault.change_passphrase(first_passphrase, second_passphrase).has_value());
    vault.lock();
    EXPECT_TRUE(rig.unlock(second_passphrase).has_value());
}

TEST_P(VaultChange, ErasesTheNewKeyWhenTheHeaderWasReplacedWhileOpen)
{
    Rig rig(GetParam());
    {
        auto vault = must(rig.create());
        test::fill(vault, fillers, filler_count, filler_size);
    }
    const auto older = test::stored(rig.place()).header;
    const auto offset = test::offset_of(rig.place(), older);
    auto vault = must(rig.unlock());
    const auto current = test::bytes_at(rig.place(), offset, older.size());
    ASSERT_NE(current, older);
    test::replace_in_file(rig.place(), current, older);
    test::evict(vault, fillers);
    ASSERT_EQ(vault.status(), Status::open);
    const auto keys = rig.hardware().device().keys;
    const auto files = significant(test::memory_vfs::files());
    const auto creates = rig.hardware().calls(FakeCall::create);
    const auto erases = rig.hardware().calls(FakeCall::erase);
    EXPECT_EQ(error_of(vault.change_passphrase(first_passphrase, second_passphrase)), Error::integrity);
    EXPECT_EQ(vault.status(), Status::integrity);
    EXPECT_EQ(rig.hardware().calls(FakeCall::create), creates + 1);
    EXPECT_EQ(rig.hardware().calls(FakeCall::erase), erases + 1);
    EXPECT_EQ(rig.hardware().device().keys, keys);
    EXPECT_EQ(significant(test::memory_vfs::files()), files);
}

TEST_P(VaultChange, BreaksTheSessionWhenTheCommitOutcomeIsNotKnownAndOneOfThePassphrasesOpens)
{
    Rig rig(GetParam());
    close_seeded(rig);
    const auto closed = rig.snapshot();
    std::uint64_t span = 0;
    {
        auto vault = must(rig.unlock());
        const auto start = test::memory_vfs::operations();
        must(vault.change_passphrase(first_passphrase, second_passphrase));
        span = test::memory_vfs::operations() - start;
    }
    std::set<std::string> seen;
    for (std::uint64_t step = 0; step <= span; ++step) {
        rig.restore(closed);
        auto vault = must(rig.unlock());
        const auto keys_before = rig.hardware().device().keys.size();
        test::memory_vfs::inject(test::failing_writes(SQLITE_IOERR_WRITE, test::memory_vfs::operations() + step));
        const auto changed = vault.change_passphrase(first_passphrase, second_passphrase);
        test::heal_storage();
        if (changed) {
            seen.insert(vault.erasure_pending() ? "pending" : "done");
        } else {
            EXPECT_EQ(changed.error(), Error::storage) << step;
            EXPECT_EQ(vault.status(), Status::broken) << step;
            EXPECT_EQ(rig.hardware().device().keys.size(), keys_before + 1) << step;
            seen.insert("broken");
        }
        vault.lock();
        auto old_opens = rig.unlock(first_passphrase);
        const bool opened_with_old = old_opens.has_value();
        if (!opened_with_old) {
            EXPECT_EQ(old_opens.error(), Error::wrong_passphrase) << step;
        }
        auto opened = opened_with_old ? std::move(*old_opens) : must(rig.unlock(second_passphrase));
        EXPECT_TRUE(!changed.has_value() || !opened_with_old) << step;
        EXPECT_EQ(test::contents_of(opened, record_types), seeded_contents()) << step;
        opened.lock();
        EXPECT_TRUE(names_only(rig.hardware(), test::stored_header(rig.place()))) << step;
        EXPECT_EQ(error_of(rig.unlock(opened_with_old ? second_passphrase : first_passphrase)), Error::wrong_passphrase) << step;
    }
    EXPECT_TRUE(seen.contains("broken"));
    EXPECT_TRUE(seen.contains("pending"));
    EXPECT_TRUE(seen.contains("done"));
}

TEST_P(VaultChange, RefusesACopyTakenBeforeTheChangeAsRollback)
{
    Rig rig(GetParam());
    close_seeded(rig);
    const auto oldest = test::memory_vfs::files();
    test::MemoryFiles latest;
    {
        auto vault = must(rig.unlock());
        latest = test::memory_vfs::files();
        must(vault.change_passphrase(first_passphrase, second_passphrase));
    }
    for (const auto& copy : {oldest, latest}) {
        test::memory_vfs::restore(copy);
        EXPECT_EQ(error_of(rig.inspect()), Error::rollback);
        EXPECT_EQ(error_of(rig.unlock(first_passphrase)), Error::rollback);
        EXPECT_EQ(error_of(rig.unlock(second_passphrase)), Error::rollback);
    }
}

TEST(VaultChange, MovesTheCostToThePlatformDefault)
{
    Rig rig(HardwareMode::keystore, Platform::desktop);
    close_seeded(rig);
    EXPECT_EQ(test::stored_header(rig.place()).mem, desktop_limits.cost.mem);
    {
        auto vault = must(rig.unlock_on(Platform::android));
        EXPECT_TRUE(vault.change_passphrase(first_passphrase, second_passphrase).has_value());
    }
    const auto header = test::stored_header(rig.place());
    EXPECT_EQ(header.ops, android_limits.cost.ops);
    EXPECT_EQ(header.mem, android_limits.cost.mem);
    EXPECT_TRUE(rig.unlock_on(Platform::android, second_passphrase).has_value());
}

TEST(VaultChange, RefusesAVaultThatIsNotOpen)
{
    Rig rig(HardwareMode::software);
    close_seeded(rig);
    auto header = test::stored_header(rig.place());
    header.check.back() ^= 1U;
    test::store_header(rig.place(), header);
    auto vault = must(rig.unlock());
    EXPECT_EQ(vault.status(), Status::integrity);
    EXPECT_EQ(error_of(vault.change_passphrase(first_passphrase, second_passphrase)), Error::integrity);
    vault.lock();
    EXPECT_EQ(error_of(vault.change_passphrase(first_passphrase, second_passphrase)), Error::locked);
}

}
}
