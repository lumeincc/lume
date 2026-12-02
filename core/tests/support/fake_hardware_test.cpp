// SPDX-FileCopyrightText: 2026 LUME Inc.
// SPDX-License-Identifier: AGPL-3.0-only

#include "support/fake_hardware.hpp"

#include "lume/crypto/bytes.hpp"
#include "lume/crypto/random.hpp"
#include "lume/vault/hardware.hpp"
#include "lume/wire/structures.hpp"
#include "support/expected.hpp"
#include "support/memory_vfs.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <stdexcept>
#include <vector>

namespace lume::test {
namespace {

using crypto::Bytes;
using vault::HardwareError;
using vault::KeyName;
using wire::HardwareMode;

using Output = std::array<std::uint8_t, vault::hardware_secret_size>;
using Listing = std::array<KeyName, vault::key_inventory_bound>;

constexpr std::uint8_t compressed_prefix = 0x02;

bool same(crypto::ByteView first, crypto::ByteView second)
{
    return first.size() == second.size() && std::ranges::mismatch(first, second).in1 == first.end();
}

Bytes random_bytes(std::size_t size)
{
    Bytes bytes(size);
    crypto::random_fill(bytes);
    return bytes;
}

KeyName named(HardwareMode mode, std::uint64_t epoch)
{
    return KeyName{.mode = mode, .epoch = epoch, .point = std::nullopt};
}

KeyName made(FakeHardware& hardware, HardwareMode mode, std::uint64_t epoch, const Bytes& secret = {})
{
    const auto created = hardware.create(named(mode, epoch), secret);
    if (!created) {
        throw std::runtime_error("the fake hardware refused to create a key");
    }
    return *created;
}

std::optional<Output> output_of(FakeHardware& hardware, const KeyName& key, crypto::ByteView input)
{
    Output output{};
    const auto written = hardware.evaluate(key, input, output);
    if (!written || *written != output.size()) {
        return std::nullopt;
    }
    return output;
}

std::size_t listed(FakeHardware& hardware, Listing& listing)
{
    const auto count = hardware.keys(listing);
    if (!count) {
        throw std::runtime_error("the fake hardware refused to list its keys");
    }
    return *count;
}

TEST(FakeHardware, OffersAndImplementsWhatItsPlatformHas)
{
    FakeHardware android(FakePlatform::android);
    FakeHardware windows(FakePlatform::windows);
    FakeHardware plain(FakePlatform::plain);
    EXPECT_EQ(android.offered(), HardwareMode::keystore);
    EXPECT_EQ(windows.offered(), HardwareMode::tpm);
    EXPECT_EQ(plain.offered(), HardwareMode::software);
    const auto secret = random_bytes(vault::hardware_secret_size);
    EXPECT_EQ(error_of(android.create(named(HardwareMode::tpm, 1), secret)), HardwareError::unsupported);
    EXPECT_EQ(error_of(windows.create(named(HardwareMode::keystore, 1), {})), HardwareError::unsupported);
    EXPECT_EQ(error_of(plain.create(named(HardwareMode::keystore, 1), {})), HardwareError::unsupported);
    EXPECT_TRUE(android.create(named(HardwareMode::software, 1), secret).has_value());
    EXPECT_TRUE(windows.create(named(HardwareMode::software, 1), secret).has_value());
}

TEST(FakeHardware, KeepsItsDeviceAsAValueThatCanBeCopiedAndRestored)
{
    FakeHardware hardware(FakePlatform::android);
    const auto first = made(hardware, HardwareMode::keystore, 1);
    const auto input = random_bytes(vault::hardware_secret_size);
    const auto answer = output_of(hardware, first, input);
    const FakeDevice snapshot = hardware.device();
    static_cast<void>(made(hardware, HardwareMode::keystore, 2));
    EXPECT_TRUE(hardware.erase(first).has_value());
    EXPECT_NE(hardware.device(), snapshot);
    hardware.restore(snapshot);
    EXPECT_EQ(hardware.device(), snapshot);
    EXPECT_EQ(hardware.names(), std::vector<KeyName>{first});
    EXPECT_EQ(output_of(hardware, first, input), answer);

    FakeHardware rebooted(FakePlatform::android, snapshot);
    EXPECT_EQ(output_of(rebooted, first, input), answer);
}

TEST(FakeHardware, CountsEveryCreationAndErasureInTheSharedOperationCounter)
{
    memory_vfs::clear();
    FakeHardware hardware(FakePlatform::android);
    const auto key = made(hardware, HardwareMode::keystore, 1);
    EXPECT_EQ(memory_vfs::operations(), 1U);
    Listing listing;
    static_cast<void>(listed(hardware, listing));
    static_cast<void>(output_of(hardware, key, random_bytes(vault::hardware_secret_size)));
    EXPECT_EQ(memory_vfs::operations(), 1U);
    EXPECT_TRUE(hardware.erase(key).has_value());
    EXPECT_EQ(memory_vfs::operations(), 2U);
    EXPECT_EQ(error_of(hardware.erase(key)), HardwareError::key_missing);
    EXPECT_EQ(memory_vfs::operations(), 3U);
    hardware.inject(Fault{.call = 1, .error = HardwareError::failure, .only = FakeCall::create, .dead = true});
    EXPECT_FALSE(hardware.create(named(HardwareMode::keystore, 2), {}).has_value());
    EXPECT_EQ(memory_vfs::operations(), 4U);
    EXPECT_EQ(hardware.calls(), 6U);
    EXPECT_EQ(hardware.calls(FakeCall::create), 2U);
    EXPECT_EQ(hardware.calls(FakeCall::erase), 2U);
    EXPECT_EQ(hardware.calls(FakeCall::keys), 1U);
    EXPECT_EQ(hardware.calls(FakeCall::evaluate), 1U);
    memory_vfs::clear();
}

TEST(FakeHardware, FailsTheChosenCallWithTheChosenErrorAndChangesNothing)
{
    FakeHardware hardware(FakePlatform::android);
    hardware.inject(Fault{.call = 2, .error = HardwareError::unavailable, .only = std::nullopt, .dead = false});
    const auto first = made(hardware, HardwareMode::keystore, 1);
    const auto device = hardware.device();
    EXPECT_EQ(error_of(hardware.create(named(HardwareMode::keystore, 2), {})), HardwareError::unavailable);
    EXPECT_EQ(hardware.device(), device);
    static_cast<void>(made(hardware, HardwareMode::keystore, 2));

    hardware.inject(Fault{.call = 2, .error = HardwareError::lockout, .only = FakeCall::evaluate, .dead = false});
    const auto input = random_bytes(vault::hardware_secret_size);
    EXPECT_TRUE(output_of(hardware, first, input).has_value());
    static_cast<void>(made(hardware, HardwareMode::keystore, 3));
    Output output{};
    EXPECT_EQ(error_of(hardware.evaluate(first, input, output)), HardwareError::lockout);
    EXPECT_TRUE(output_of(hardware, first, input).has_value());
}

TEST(FakeHardware, StaysDeadFromTheChosenCall)
{
    FakeHardware hardware(FakePlatform::android);
    hardware.inject(Fault{.call = 2, .error = HardwareError::failure, .only = std::nullopt, .dead = true});
    const auto first = made(hardware, HardwareMode::keystore, 1);
    const auto device = hardware.device();
    EXPECT_FALSE(hardware.create(named(HardwareMode::keystore, 2), {}).has_value());
    EXPECT_FALSE(hardware.erase(first).has_value());
    Listing listing;
    EXPECT_FALSE(hardware.keys(listing).has_value());
    Output output{};
    EXPECT_FALSE(hardware.evaluate(first, random_bytes(vault::hardware_secret_size), output).has_value());
    EXPECT_EQ(hardware.device(), device);
    hardware.heal();
    EXPECT_TRUE(hardware.erase(first).has_value());
}

TEST(FakeHardware, HaltsOnceTheSharedCounterReachesTheChosenOperation)
{
    memory_vfs::clear();
    FakeHardware hardware(FakePlatform::android);
    hardware.halt_after(1);
    const auto first = made(hardware, HardwareMode::keystore, 1);
    const auto device = hardware.device();
    EXPECT_FALSE(hardware.create(named(HardwareMode::keystore, 2), {}).has_value());
    EXPECT_FALSE(hardware.erase(first).has_value());
    Listing listing;
    EXPECT_FALSE(hardware.keys(listing).has_value());
    Output output{};
    EXPECT_FALSE(hardware.evaluate(first, random_bytes(vault::hardware_secret_size), output).has_value());
    EXPECT_EQ(hardware.device(), device);
    EXPECT_EQ(memory_vfs::operations(), 1U);
    hardware.heal();
    EXPECT_TRUE(hardware.erase(first).has_value());
    memory_vfs::clear();
}

TEST(FakeHardware, ModelsATpmWithAnAuthorisationAndALockout)
{
    FakeHardware hardware(FakePlatform::windows);
    const auto authorisation = random_bytes(vault::hardware_secret_size);
    const auto key = made(hardware, HardwareMode::tpm, 1, authorisation);
    if (!key.point) {
        FAIL() << "a TPM key came back without its point";
    }
    EXPECT_EQ(key.point->front(), wire::tpm_point_uncompressed);
    hardware.device().tpm.lockout_after = 2;
    const auto answer = output_of(hardware, key, authorisation);
    EXPECT_TRUE(answer.has_value());
    auto other_epoch = key;
    other_epoch.epoch = 7;
    EXPECT_EQ(output_of(hardware, other_epoch, authorisation), answer);
    Output output{};
    const auto wrong = random_bytes(vault::hardware_secret_size);
    EXPECT_EQ(error_of(hardware.evaluate(key, wrong, output)), HardwareError::authorisation_failed);
    EXPECT_EQ(error_of(hardware.evaluate(key, wrong, output)), HardwareError::authorisation_failed);
    EXPECT_EQ(error_of(hardware.evaluate(key, authorisation, output)), HardwareError::lockout);
    EXPECT_EQ(hardware.device().tpm.failures, 2U);
    EXPECT_EQ(hardware.device().tpm.attempts, 5U);
    hardware.device().tpm.failures = 0;
    EXPECT_EQ(output_of(hardware, key, authorisation), answer);
}

TEST(FakeHardware, TellsEachLieItIsAskedTo)
{
    const auto input = random_bytes(vault::hardware_secret_size);
    const auto secret = random_bytes(vault::hardware_secret_size);
    Output output{};
    {
        FakeHardware hardware(FakePlatform::android);
        const auto key = made(hardware, HardwareMode::keystore, 1);
        hardware.lie(Lie::short_output);
        EXPECT_EQ(hardware.evaluate(key, input, output).value_or(0), vault::hardware_secret_size - 1);
    }
    {
        FakeHardware hardware(FakePlatform::android);
        const auto key = made(hardware, HardwareMode::keystore, 1);
        hardware.lie(Lie::zero_output);
        EXPECT_EQ(output_of(hardware, key, input), Output{});
    }
    {
        FakeHardware hardware(FakePlatform::android);
        const auto key = made(hardware, HardwareMode::keystore, 1);
        hardware.lie(Lie::unstable_output);
        const auto once = output_of(hardware, key, input);
        EXPECT_NE(output_of(hardware, key, input), once);
    }
    {
        FakeHardware hardware(FakePlatform::windows);
        hardware.lie(Lie::point_prefix);
        const auto key = made(hardware, HardwareMode::tpm, 1, secret);
        EXPECT_EQ(key.point.value_or(vault::TpmPoint{}).front(), compressed_prefix);
    }
    {
        FakeHardware hardware(FakePlatform::windows);
        const auto first = made(hardware, HardwareMode::tpm, 1, secret);
        hardware.lie(Lie::duplicate_point);
        EXPECT_EQ(made(hardware, HardwareMode::tpm, 2, secret).point, first.point);
    }
    {
        FakeHardware hardware(FakePlatform::plain);
        const auto key = made(hardware, HardwareMode::software, 1, secret);
        hardware.lie(Lie::overwrite);
        const auto replacement = random_bytes(vault::hardware_secret_size);
        EXPECT_TRUE(hardware.create(key, replacement).has_value());
        const auto answer = output_of(hardware, key, {});
        EXPECT_TRUE(answer.has_value() && same(*answer, replacement));
    }
    {
        FakeHardware hardware(FakePlatform::android);
        static_cast<void>(made(hardware, HardwareMode::keystore, 1));
        hardware.lie(Lie::too_many_keys);
        Listing listing;
        EXPECT_EQ(listed(hardware, listing), vault::key_inventory_bound + 1);
    }
    {
        FakeHardware hardware(FakePlatform::android);
        hardware.lie(Lie::malformed_name);
        EXPECT_EQ(made(hardware, HardwareMode::keystore, 1).epoch, 0U);
        Listing listing;
        EXPECT_EQ(listed(hardware, listing), 1U);
        EXPECT_EQ(listing.front().epoch, 0U);
    }
    {
        FakeHardware hardware(FakePlatform::android);
        hardware.lie(Lie::other_name);
        EXPECT_EQ(made(hardware, HardwareMode::keystore, 1).epoch, 2U);
        EXPECT_EQ(hardware.names(), std::vector<KeyName>{named(HardwareMode::keystore, 1)});
    }
    {
        FakeHardware hardware(FakePlatform::plain);
        hardware.lie(Lie::other_secret);
        const auto key = made(hardware, HardwareMode::software, 1, secret);
        const auto answer = output_of(hardware, key, {});
        EXPECT_TRUE(answer.has_value() && !same(*answer, secret));
    }
    {
        FakeHardware hardware(FakePlatform::android);
        const auto key = made(hardware, HardwareMode::keystore, 1);
        hardware.lie(Lie::kept_on_erase);
        EXPECT_TRUE(hardware.erase(key).has_value());
        EXPECT_TRUE(hardware.holds(key));
    }
}

TEST(FakeHardware, ListsWhatItIsToldToInsteadOfWhatItHolds)
{
    FakeHardware hardware(FakePlatform::android);
    static_cast<void>(made(hardware, HardwareMode::keystore, 1));
    const std::vector<KeyName> told(vault::key_inventory_bound + 2, named(HardwareMode::keystore, 0));
    hardware.list_instead(told);
    Listing listing;
    EXPECT_EQ(listed(hardware, listing), told.size());
    EXPECT_TRUE(std::ranges::all_of(listing, [](const KeyName& name) { return name.epoch == 0; }));
    hardware.heal();
    EXPECT_EQ(listed(hardware, listing), 1U);
}

}
}
