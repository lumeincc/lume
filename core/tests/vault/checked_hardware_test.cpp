// SPDX-FileCopyrightText: 2026 LUME Inc.
// SPDX-License-Identifier: AGPL-3.0-only

#include "vault/checked_hardware.hpp"

#include "lume/crypto/bytes.hpp"
#include "lume/crypto/random.hpp"
#include "lume/vault/hardware.hpp"
#include "lume/vault/vault.hpp"
#include "lume/wire/structures.hpp"
#include "support/expected.hpp"
#include "support/fake_hardware.hpp"
#include "support/store_fixture.hpp"
#include "vault/keys.hpp"

#include <gtest/gtest.h>

#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <optional>
#include <string>
#include <tuple>
#include <type_traits>
#include <vector>

namespace lume::vault {
namespace {

using crypto::Bytes;
using test::error_of;
using test::FakeCall;
using test::FakeHardware;
using test::FakePlatform;
using test::Fault;
using test::Lie;
using test::must;
using wire::HardwareMode;

constexpr std::array<HardwareMode, 3> modes{HardwareMode::keystore, HardwareMode::tpm, HardwareMode::software};
constexpr std::array<HardwareCall, 4> calls{HardwareCall::keys, HardwareCall::create, HardwareCall::evaluate, HardwareCall::erase};
constexpr std::uint64_t next_epoch = 2;
constexpr std::uint8_t compressed_prefix = 0x02;
constexpr std::uint32_t short_lockout = 3;

template <typename Enum>
Enum outside_of(std::underlying_type_t<Enum> value)
{
    return std::bit_cast<Enum>(value);
}

std::string mode_name(HardwareMode mode)
{
    switch (mode) {
    case HardwareMode::keystore:
        return "Keystore";
    case HardwareMode::tpm:
        return "Tpm";
    case HardwareMode::software:
        return "Software";
    }
    return "Unknown";
}

FakePlatform platform_of(HardwareMode mode)
{
    switch (mode) {
    case HardwareMode::keystore:
        return FakePlatform::android;
    case HardwareMode::tpm:
        return FakePlatform::windows;
    case HardwareMode::software:
        return FakePlatform::plain;
    }
    return FakePlatform::plain;
}

Bytes random_bytes(std::size_t size)
{
    Bytes bytes(size);
    crypto::random_fill(bytes);
    return bytes;
}

KeyName requested(HardwareMode mode, std::uint64_t epoch)
{
    return KeyName{.mode = mode, .epoch = epoch, .point = std::nullopt};
}

TpmPoint point_of(std::uint8_t seed, std::uint8_t prefix = wire::tpm_point_uncompressed)
{
    TpmPoint point{};
    point.fill(seed);
    point.front() = prefix;
    return point;
}

KeyName tpm_name(std::uint64_t epoch, const TpmPoint& point)
{
    return KeyName{.mode = HardwareMode::tpm, .epoch = epoch, .point = point};
}

struct Request {
    KeyName name;
    Bytes secret;
    Bytes input;
};

Request request_for(HardwareMode mode, std::uint64_t epoch)
{
    auto drawn = random_bytes(hardware_secret_size);
    switch (mode) {
    case HardwareMode::keystore:
        return Request{.name = requested(mode, epoch), .secret = {}, .input = std::move(drawn)};
    case HardwareMode::tpm:
        return Request{.name = requested(mode, epoch), .secret = drawn, .input = drawn};
    case HardwareMode::software:
        return Request{.name = requested(mode, epoch), .secret = std::move(drawn), .input = {}};
    }
    return Request{};
}

KeyName created(FakeHardware& hardware, const Request& request)
{
    return must(create_key(hardware, request.name, request.secret, must(list_keys(hardware))));
}

std::vector<KeyName> listed(const Inventory& inventory)
{
    const auto keys = inventory.keys();
    return {keys.begin(), keys.end()};
}

Error listing_error(std::initializer_list<KeyName> names)
{
    FakeHardware hardware(FakePlatform::android);
    hardware.list_instead(names);
    return error_of(list_keys(hardware));
}

class VaultCheckedHardware : public ::testing::TestWithParam<HardwareMode> {};

INSTANTIATE_TEST_SUITE_P(Modes, VaultCheckedHardware, ::testing::ValuesIn(modes),
    [](const ::testing::TestParamInfo<HardwareMode>& instance) { return mode_name(instance.param); });

std::vector<std::tuple<HardwareCall, HardwareMode, HardwareError, Error>> allowed_errors()
{
    std::vector<std::tuple<HardwareCall, HardwareMode, HardwareError, Error>> allowed;
    for (const auto mode : modes) {
        allowed.emplace_back(HardwareCall::keys, mode, HardwareError::unavailable, Error::hardware_unavailable);
        for (const auto call : {HardwareCall::create, HardwareCall::evaluate, HardwareCall::erase}) {
            allowed.emplace_back(call, mode, HardwareError::key_missing, Error::hardware_key_missing);
            allowed.emplace_back(call, mode, HardwareError::unavailable, Error::hardware_unavailable);
        }
        allowed.emplace_back(HardwareCall::create, mode, HardwareError::unsupported, Error::hardware_unsupported);
    }
    for (const auto call : {HardwareCall::create, HardwareCall::evaluate, HardwareCall::erase}) {
        allowed.emplace_back(call, HardwareMode::tpm, HardwareError::lockout, Error::hardware_lockout);
    }
    allowed.emplace_back(HardwareCall::evaluate, HardwareMode::tpm, HardwareError::authorisation_failed, Error::wrong_passphrase);
    allowed.emplace_back(HardwareCall::evaluate, HardwareMode::tpm, HardwareError::mismatch, Error::integrity);
    return allowed;
}

Error expected_error(HardwareCall call, HardwareMode mode, HardwareError error)
{
    for (const auto& [allowed_call, allowed_mode, allowed_error, mapped] : allowed_errors()) {
        if (allowed_call == call && allowed_mode == mode && allowed_error == error) {
            return mapped;
        }
    }
    return Error::hardware_failure;
}

TEST(VaultHardwareErrors, MapEachPlatformErrorOnlyFromTheCallsThatMayReportIt)
{
    constexpr unsigned values = 256;
    for (const auto call : calls) {
        for (const auto mode : modes) {
            for (unsigned value = 0; value < values; ++value) {
                const auto error = outside_of<HardwareError>(static_cast<std::uint8_t>(value));
                EXPECT_EQ(hardware_error(call, mode, error), expected_error(call, mode, error))
                    << "call " << static_cast<int>(call) << ", mode " << mode_name(mode) << ", error " << value;
            }
        }
    }
}

TEST(VaultHardwareErrors, CallARefusedAuthorisationAWrongPassphraseOnlyFromATpmEvaluation)
{
    FakeHardware tpm(FakePlatform::windows);
    const auto request = request_for(HardwareMode::tpm, 1);
    const auto name = created(tpm, request);
    EXPECT_EQ(error_of(evaluate_key(tpm, name, random_bytes(hardware_secret_size))), Error::wrong_passphrase);

    FakeHardware android(FakePlatform::android);
    const auto keystore = created(android, request_for(HardwareMode::keystore, 1));
    android.inject(Fault{.call = 1, .error = HardwareError::authorisation_failed, .only = FakeCall::evaluate, .dead = true});
    EXPECT_EQ(error_of(evaluate_key(android, keystore, random_bytes(hardware_secret_size))), Error::hardware_failure);
    android.inject(Fault{.call = 1, .error = HardwareError::authorisation_failed, .only = FakeCall::create, .dead = true});
    EXPECT_EQ(error_of(create_key(android, requested(HardwareMode::keystore, next_epoch), {}, must(list_keys(android)))),
        Error::hardware_failure);
}

TEST(VaultCheckedHardware, OffersOnlyAKeystoreOrATpmAsHardware)
{
    FakeHardware hardware(FakePlatform::android);
    EXPECT_EQ(must(offered_hardware(hardware)), HardwareMode::keystore);
    hardware.offer(HardwareMode::tpm);
    EXPECT_EQ(must(offered_hardware(hardware)), HardwareMode::tpm);
    for (const auto mode : {HardwareMode::software, outside_of<HardwareMode>(0), outside_of<HardwareMode>(4),
             outside_of<HardwareMode>(255)}) {
        hardware.offer(mode);
        EXPECT_EQ(error_of(offered_hardware(hardware)), Error::hardware_unsupported);
    }
}

TEST(VaultCheckedHardware, ListsTheKeysOfEveryModeThePlatformHolds)
{
    FakeHardware hardware(FakePlatform::android);
    EXPECT_TRUE(must(list_keys(hardware)).empty());
    const auto keystore = created(hardware, request_for(HardwareMode::keystore, 3));
    const auto software = created(hardware, request_for(HardwareMode::software, 3));
    const auto inventory = must(list_keys(hardware));
    EXPECT_EQ(listed(inventory), (std::vector<KeyName>{keystore, software}));
    EXPECT_TRUE(inventory.lists(keystore));
    EXPECT_FALSE(inventory.lists(requested(HardwareMode::keystore, 4)));
    EXPECT_EQ(listed(inventory.without(keystore)), std::vector<KeyName>{software});
    EXPECT_EQ(listed(inventory.without(requested(HardwareMode::keystore, 4))), listed(inventory));

    wire::VaultHeader header{};
    header.hw_mode = HardwareMode::software;
    header.epoch = 3;
    EXPECT_EQ(inventory.named_by(header), software);
    header.epoch = 4;
    EXPECT_EQ(inventory.named_by(header), std::nullopt);
}

TEST(VaultCheckedHardware, FindsATpmKeyByItsPoint)
{
    FakeHardware hardware(FakePlatform::windows);
    const auto key = created(hardware, request_for(HardwareMode::tpm, 1));
    if (!key.point) {
        FAIL() << "a TPM key came back without its point";
    }
    const auto inventory = must(list_keys(hardware));
    EXPECT_TRUE(inventory.holds(*key.point));
    EXPECT_FALSE(inventory.holds(point_of(1)));
    wire::VaultHeader header{};
    header.hw_mode = HardwareMode::tpm;
    header.tpm_point = key.point;
    header.epoch = 9;
    EXPECT_EQ(inventory.named_by(header), key);
}

TEST(VaultCheckedHardware, ListsSixteenKeysAndRefusesSeventeen)
{
    FakeHardware hardware(FakePlatform::android);
    for (std::uint64_t epoch = 1; epoch <= key_inventory_bound; ++epoch) {
        static_cast<void>(created(hardware, request_for(HardwareMode::keystore, epoch)));
    }
    EXPECT_EQ(must(list_keys(hardware)).keys().size(), key_inventory_bound);
    hardware.lie(Lie::too_many_keys);
    EXPECT_EQ(error_of(list_keys(hardware)), Error::hardware_failure);
    hardware.heal();
    const auto seventeenth = requested(HardwareMode::keystore, key_inventory_bound + 1);
    EXPECT_TRUE(create_key(hardware, seventeenth, {}, Inventory{}).has_value());
    EXPECT_EQ(error_of(list_keys(hardware)), Error::hardware_failure);

    FakeHardware single(FakePlatform::android);
    static_cast<void>(created(single, request_for(HardwareMode::keystore, 1)));
    single.lie(Lie::too_many_keys);
    EXPECT_EQ(error_of(list_keys(single)), Error::hardware_failure);
}

TEST(VaultCheckedHardware, RefusesAListingWithAMalformedName)
{
    const auto point = point_of(1);
    EXPECT_EQ(listing_error({KeyName{.mode = outside_of<HardwareMode>(0), .epoch = 1, .point = std::nullopt}}),
        Error::hardware_failure);
    EXPECT_EQ(listing_error({KeyName{.mode = outside_of<HardwareMode>(4), .epoch = 1, .point = std::nullopt}}),
        Error::hardware_failure);
    EXPECT_EQ(listing_error({requested(HardwareMode::keystore, 0)}), Error::hardware_failure);
    EXPECT_EQ(listing_error({requested(HardwareMode::tpm, 1)}), Error::hardware_failure);
    EXPECT_EQ(listing_error({KeyName{.mode = HardwareMode::keystore, .epoch = 1, .point = point}}), Error::hardware_failure);
    EXPECT_EQ(listing_error({KeyName{.mode = HardwareMode::software, .epoch = 1, .point = point}}), Error::hardware_failure);
    EXPECT_EQ(listing_error({tpm_name(1, point_of(1, compressed_prefix))}), Error::hardware_failure);
    EXPECT_EQ(listing_error({tpm_name(1, point_of(1, 0))}), Error::hardware_failure);
    EXPECT_EQ(listing_error({tpm_name(0, point)}), Error::hardware_failure);
    EXPECT_EQ(listing_error({requested(HardwareMode::keystore, 1), requested(HardwareMode::keystore, 0)}),
        Error::hardware_failure);
    FakeHardware truthful(FakePlatform::android);
    EXPECT_TRUE(must(list_keys(truthful)).empty());
}

TEST(VaultCheckedHardware, RefusesAListingThatNamesOneKeyTwice)
{
    const auto point = point_of(1);
    EXPECT_EQ(listing_error({requested(HardwareMode::keystore, 3), requested(HardwareMode::keystore, 3)}),
        Error::hardware_failure);
    EXPECT_EQ(listing_error({requested(HardwareMode::software, 3), requested(HardwareMode::keystore, 4),
                  requested(HardwareMode::software, 3)}),
        Error::hardware_failure);
    EXPECT_EQ(listing_error({tpm_name(1, point), tpm_name(2, point)}), Error::hardware_failure);
    EXPECT_EQ(listing_error({tpm_name(1, point), tpm_name(1, point)}), Error::hardware_failure);

    FakeHardware hardware(FakePlatform::android);
    const std::vector<KeyName> distinct{requested(HardwareMode::keystore, 3), requested(HardwareMode::software, 3),
        tpm_name(3, point), tpm_name(3, point_of(2)), tpm_name(4, point_of(3))};
    hardware.list_instead(distinct);
    EXPECT_EQ(listed(must(list_keys(hardware))), distinct);
}

TEST(VaultCheckedHardware, RefusesNamesThePlatformDistorts)
{
    for (const auto lie : {Lie::malformed_name, Lie::point_prefix}) {
        FakeHardware hardware(FakePlatform::windows);
        static_cast<void>(created(hardware, request_for(HardwareMode::tpm, 1)));
        static_cast<void>(created(hardware, request_for(HardwareMode::software, 1)));
        hardware.lie(lie);
        EXPECT_EQ(error_of(list_keys(hardware)), Error::hardware_failure) << static_cast<int>(lie);
    }
}

TEST(VaultCheckedHardware, RefusesATpmKeyThatSharesAnotherKeysPoint)
{
    FakeHardware hardware(FakePlatform::windows);
    const auto first = created(hardware, request_for(HardwareMode::tpm, 1));
    hardware.lie(Lie::duplicate_point);
    const auto request = request_for(HardwareMode::tpm, next_epoch);
    EXPECT_EQ(error_of(create_key(hardware, request.name, request.secret, must(list_keys(hardware)))), Error::hardware_failure);
    EXPECT_EQ(error_of(list_keys(hardware)), Error::hardware_failure);
    EXPECT_TRUE(hardware.holds(first));
}

TEST(VaultCheckedHardware, MapsAFailedListing)
{
    for (const auto error : {HardwareError::key_missing, HardwareError::authorisation_failed, HardwareError::lockout,
             HardwareError::unavailable, HardwareError::unsupported, HardwareError::mismatch, HardwareError::exists,
             HardwareError::failure, outside_of<HardwareError>(0), outside_of<HardwareError>(9)}) {
        FakeHardware hardware(FakePlatform::windows);
        hardware.inject(Fault{.call = 1, .error = error, .only = FakeCall::keys, .dead = false});
        const auto expected = error == HardwareError::unavailable ? Error::hardware_unavailable : Error::hardware_failure;
        EXPECT_EQ(error_of(list_keys(hardware)), expected) << static_cast<int>(error);
    }
}

TEST_P(VaultCheckedHardware, CreatesExactlyTheNameItAsksFor)
{
    FakeHardware hardware(platform_of(GetParam()));
    const auto request = request_for(GetParam(), 1);
    const auto before = must(list_keys(hardware));
    const auto name = must(create_key(hardware, request.name, request.secret, before));
    EXPECT_EQ(name.mode, GetParam());
    EXPECT_EQ(name.epoch, 1U);
    if (GetParam() == HardwareMode::tpm) {
        if (!name.point) {
            FAIL() << "a TPM key came back without its point";
        }
        EXPECT_EQ(name.point->front(), wire::tpm_point_uncompressed);
    } else {
        EXPECT_EQ(name.point, std::nullopt);
    }
    EXPECT_TRUE(hardware.holds(name));
    EXPECT_EQ(listed(must(list_keys(hardware))), std::vector<KeyName>{name});
}

TEST_P(VaultCheckedHardware, RefusesAndErasesAKeyNamedOtherwiseThanAsked)
{
    for (const auto lie : {Lie::other_name, Lie::malformed_name}) {
        FakeHardware hardware(platform_of(GetParam()));
        const auto request = request_for(GetParam(), next_epoch);
        hardware.lie(lie);
        EXPECT_EQ(error_of(create_key(hardware, request.name, request.secret, Inventory{})), Error::hardware_failure);
        if (GetParam() != HardwareMode::tpm) {
            EXPECT_FALSE(hardware.holds(request.name));
            EXPECT_EQ(hardware.calls(FakeCall::erase), 1U);
        }
    }
}

TEST(VaultCheckedHardware, RefusesATpmKeyWithoutAnUncompressedPoint)
{
    FakeHardware hardware(FakePlatform::windows);
    hardware.lie(Lie::point_prefix);
    const auto request = request_for(HardwareMode::tpm, 1);
    EXPECT_EQ(error_of(create_key(hardware, request.name, request.secret, Inventory{})), Error::hardware_failure);
}

TEST(VaultCheckedHardware, RefusesToCreateANameTheListingAlreadyHolds)
{
    FakeHardware hardware(FakePlatform::android);
    const auto request = request_for(HardwareMode::keystore, next_epoch);
    const auto name = created(hardware, request);
    const auto device = hardware.device();
    const auto creates = hardware.calls(FakeCall::create);
    hardware.lie(Lie::overwrite);
    const auto before = must(list_keys(hardware));
    EXPECT_EQ(error_of(create_key(hardware, request.name, request.secret, before)), Error::hardware_failure);
    EXPECT_EQ(hardware.calls(FakeCall::create), creates);
    EXPECT_EQ(hardware.device(), device);

    hardware.heal();
    EXPECT_EQ(error_of(create_key(hardware, request.name, request.secret, Inventory{})), Error::hardware_failure);
    EXPECT_EQ(hardware.device(), device);

    must(erase_key(hardware, name));
    EXPECT_TRUE(create_key(hardware, request.name, request.secret, before.without(name)).has_value());
}

TEST(VaultCheckedHardware, ChecksTheRequestBeforeAskingThePlatform)
{
    FakeHardware android(FakePlatform::android);
    FakeHardware windows(FakePlatform::windows);
    const auto secret = random_bytes(hardware_secret_size);
    const Bytes short_secret(hardware_secret_size - 1, 1);
    const auto refused = [](FakeHardware& hardware, const KeyName& name, const Bytes& given) {
        return error_of(create_key(hardware, name, given, Inventory{}));
    };
    EXPECT_EQ(refused(android, requested(HardwareMode::keystore, 0), {}), Error::invalid_parameters);
    EXPECT_EQ(refused(android, KeyName{.mode = HardwareMode::keystore, .epoch = 1, .point = point_of(1)}, {}),
        Error::invalid_parameters);
    EXPECT_EQ(refused(android, requested(outside_of<HardwareMode>(0), 1), {}), Error::invalid_parameters);
    EXPECT_EQ(refused(android, requested(HardwareMode::keystore, 1), secret), Error::invalid_parameters);
    EXPECT_EQ(refused(android, requested(HardwareMode::software, 1), {}), Error::invalid_parameters);
    EXPECT_EQ(refused(android, requested(HardwareMode::software, 1), short_secret), Error::invalid_parameters);
    EXPECT_EQ(refused(windows, requested(HardwareMode::tpm, 1), {}), Error::invalid_parameters);
    EXPECT_EQ(refused(windows, requested(HardwareMode::tpm, 1), short_secret), Error::invalid_parameters);
    EXPECT_EQ(refused(windows, tpm_name(1, point_of(1)), secret), Error::invalid_parameters);
    EXPECT_EQ(android.calls(), 0U);
    EXPECT_EQ(windows.calls(), 0U);
}

TEST(VaultCheckedHardware, MapsAFailedCreation)
{
    FakeHardware plain(FakePlatform::plain);
    const auto tpm = request_for(HardwareMode::tpm, 1);
    EXPECT_EQ(error_of(create_key(plain, tpm.name, tpm.secret, Inventory{})), Error::hardware_unsupported);
    EXPECT_EQ(error_of(create_key(plain, requested(HardwareMode::keystore, 1), {}, Inventory{})), Error::hardware_unsupported);

    FakeHardware android(FakePlatform::android);
    const auto keystore = requested(HardwareMode::keystore, 1);
    android.inject(Fault{.call = 1, .error = HardwareError::exists, .only = FakeCall::create, .dead = false});
    EXPECT_EQ(error_of(create_key(android, keystore, {}, Inventory{})), Error::hardware_failure);
    android.inject(Fault{.call = 2, .error = HardwareError::lockout, .only = FakeCall::create, .dead = false});
    EXPECT_EQ(error_of(create_key(android, keystore, {}, Inventory{})), Error::hardware_failure);
    android.inject(Fault{.call = 3, .error = HardwareError::unavailable, .only = FakeCall::create, .dead = false});
    EXPECT_EQ(error_of(create_key(android, keystore, {}, Inventory{})), Error::hardware_unavailable);
    android.inject(Fault{.call = 4, .error = HardwareError::key_missing, .only = FakeCall::create, .dead = false});
    EXPECT_EQ(error_of(create_key(android, keystore, {}, Inventory{})), Error::hardware_key_missing);
    EXPECT_TRUE(android.device().keys.empty());

    FakeHardware windows(FakePlatform::windows);
    windows.inject(Fault{.call = 1, .error = HardwareError::lockout, .only = FakeCall::create, .dead = false});
    EXPECT_EQ(error_of(create_key(windows, tpm.name, tpm.secret, Inventory{})), Error::hardware_lockout);
    windows.inject(Fault{.call = 2, .error = HardwareError::authorisation_failed, .only = FakeCall::create, .dead = false});
    EXPECT_EQ(error_of(create_key(windows, tpm.name, tpm.secret, Inventory{})), Error::hardware_failure);
}

TEST_P(VaultCheckedHardware, EvaluatesToTheSameThirtyTwoBytesEveryTime)
{
    FakeHardware hardware(platform_of(GetParam()));
    const auto request = request_for(GetParam(), 1);
    const auto name = created(hardware, request);
    const auto first = must(evaluate_key(hardware, name, request.input));
    const auto second = must(evaluate_key(hardware, name, request.input));
    EXPECT_EQ(first.size(), hardware_secret_size);
    EXPECT_TRUE(first.equals(second.view()));
    if (GetParam() == HardwareMode::software) {
        EXPECT_TRUE(first.equals(request.secret));
    }
}

TEST_P(VaultCheckedHardware, RefusesAShortOrAllZeroOutput)
{
    for (const auto lie : {Lie::short_output, Lie::zero_output}) {
        FakeHardware hardware(platform_of(GetParam()));
        const auto request = request_for(GetParam(), 1);
        const auto name = created(hardware, request);
        hardware.lie(lie);
        EXPECT_EQ(error_of(evaluate_key(hardware, name, request.input)), Error::hardware_failure) << static_cast<int>(lie);
    }
}

TEST_P(VaultCheckedHardware, ChecksTheEvaluationBeforeAskingThePlatform)
{
    FakeHardware hardware(platform_of(GetParam()));
    const auto request = request_for(GetParam(), 1);
    const auto name = created(hardware, request);
    const auto evaluations = hardware.calls(FakeCall::evaluate);
    const Bytes wrong_size(GetParam() == HardwareMode::software ? hardware_secret_size : 0, 1);
    EXPECT_EQ(error_of(evaluate_key(hardware, name, wrong_size)), Error::invalid_parameters);
    auto malformed = name;
    malformed.epoch = 0;
    EXPECT_EQ(error_of(evaluate_key(hardware, malformed, request.input)), Error::invalid_parameters);
    malformed = name;
    malformed.point = GetParam() == HardwareMode::tpm ? std::nullopt : std::optional<TpmPoint>(point_of(1));
    EXPECT_EQ(error_of(evaluate_key(hardware, malformed, request.input)), Error::invalid_parameters);
    EXPECT_EQ(hardware.calls(FakeCall::evaluate), evaluations);
}

TEST_P(VaultCheckedHardware, ReportsAKeyTheDeviceNoLongerHoldsAsMissing)
{
    FakeHardware hardware(platform_of(GetParam()));
    const auto request = request_for(GetParam(), 1);
    const auto name = created(hardware, request);
    hardware.device().keys.clear();
    EXPECT_EQ(error_of(evaluate_key(hardware, name, request.input)), Error::hardware_key_missing);
}

TEST(VaultCheckedHardware, ReportsALockedPhoneAsUnavailable)
{
    FakeHardware hardware(FakePlatform::android);
    const auto request = request_for(HardwareMode::keystore, 1);
    const auto name = created(hardware, request);
    hardware.device().locked = true;
    EXPECT_EQ(error_of(evaluate_key(hardware, name, request.input)), Error::hardware_unavailable);
    hardware.device().locked = false;
    EXPECT_TRUE(evaluate_key(hardware, name, request.input).has_value());
}

TEST(VaultCheckedHardware, CountsEveryRefusedAuthorisationTowardsTheTpmLockout)
{
    FakeHardware hardware(FakePlatform::windows);
    const auto request = request_for(HardwareMode::tpm, 1);
    const auto name = created(hardware, request);
    hardware.device().tpm.lockout_after = short_lockout;
    for (std::uint32_t attempt = 0; attempt < short_lockout; ++attempt) {
        EXPECT_EQ(error_of(evaluate_key(hardware, name, random_bytes(hardware_secret_size))), Error::wrong_passphrase);
    }
    EXPECT_EQ(error_of(evaluate_key(hardware, name, request.input)), Error::hardware_lockout);
    EXPECT_EQ(hardware.device().tpm.failures, short_lockout);
    EXPECT_EQ(hardware.device().tpm.attempts, short_lockout + 1);
}

TEST(VaultCheckedHardware, CallsAKeyWhosePointDoesNotMatchAnIntegrityFailure)
{
    FakeHardware hardware(FakePlatform::windows);
    const auto request = request_for(HardwareMode::tpm, 1);
    const auto name = created(hardware, request);
    hardware.inject(Fault{.call = 1, .error = HardwareError::mismatch, .only = FakeCall::evaluate, .dead = false});
    EXPECT_EQ(error_of(evaluate_key(hardware, name, request.input)), Error::integrity);

    FakeHardware plain(FakePlatform::plain);
    const auto software = request_for(HardwareMode::software, 1);
    const auto stored = created(plain, software);
    plain.inject(Fault{.call = 1, .error = HardwareError::mismatch, .only = FakeCall::evaluate, .dead = false});
    EXPECT_EQ(error_of(evaluate_key(plain, stored, software.input)), Error::hardware_failure);
}

TEST_P(VaultCheckedHardware, CountsAKeyAlreadyGoneAsErased)
{
    FakeHardware hardware(platform_of(GetParam()));
    const auto name = created(hardware, request_for(GetParam(), 1));
    EXPECT_TRUE(erase_key(hardware, name).has_value());
    EXPECT_FALSE(hardware.holds(name));
    EXPECT_TRUE(erase_key(hardware, name).has_value());
    EXPECT_EQ(hardware.calls(FakeCall::erase), 2U);
}

TEST_P(VaultCheckedHardware, MapsAFailedErasure)
{
    FakeHardware hardware(platform_of(GetParam()));
    const auto name = created(hardware, request_for(GetParam(), 1));
    hardware.inject(Fault{.call = 1, .error = HardwareError::unavailable, .only = FakeCall::erase, .dead = false});
    EXPECT_EQ(error_of(erase_key(hardware, name)), Error::hardware_unavailable);
    hardware.inject(Fault{.call = 2, .error = HardwareError::lockout, .only = FakeCall::erase, .dead = false});
    EXPECT_EQ(error_of(erase_key(hardware, name)),
        GetParam() == HardwareMode::tpm ? Error::hardware_lockout : Error::hardware_failure);
    hardware.inject(Fault{.call = 3, .error = HardwareError::authorisation_failed, .only = FakeCall::erase, .dead = false});
    EXPECT_EQ(error_of(erase_key(hardware, name)), Error::hardware_failure);
    EXPECT_TRUE(hardware.holds(name));
    auto malformed = name;
    malformed.epoch = 0;
    EXPECT_EQ(error_of(erase_key(hardware, malformed)), Error::invalid_parameters);
    EXPECT_EQ(hardware.calls(FakeCall::erase), 3U);
}

TEST(VaultCheckedHardware, ShowsAKeyThatSurvivedAnErasureInTheNextListing)
{
    FakeHardware hardware(FakePlatform::android);
    const auto name = created(hardware, request_for(HardwareMode::keystore, 1));
    hardware.lie(Lie::kept_on_erase);
    EXPECT_TRUE(erase_key(hardware, name).has_value());
    EXPECT_TRUE(must(list_keys(hardware)).lists(name));
}

TEST_P(VaultCheckedHardware, EstablishesAKeyThatAnswersTwiceAlike)
{
    FakeHardware hardware(platform_of(GetParam()));
    const auto request = request_for(GetParam(), 1);
    const auto key = must(establish_key(hardware, request.name, request.secret, request.input, Inventory{}));
    EXPECT_EQ(key.name().mode, GetParam());
    EXPECT_EQ(key.name().epoch, 1U);
    EXPECT_TRUE(hardware.holds(key.name()));
    EXPECT_EQ(hardware.calls(FakeCall::create), 1U);
    EXPECT_EQ(hardware.calls(FakeCall::evaluate), 2U);
    EXPECT_EQ(hardware.calls(FakeCall::erase), 0U);
}

TEST_P(VaultCheckedHardware, ErasesANewKeyThatAnswersBadly)
{
    for (const auto lie : {Lie::unstable_output, Lie::short_output, Lie::zero_output}) {
        FakeHardware hardware(platform_of(GetParam()));
        const auto request = request_for(GetParam(), 1);
        hardware.lie(lie);
        EXPECT_EQ(error_of(establish_key(hardware, request.name, request.secret, request.input, Inventory{})),
            Error::hardware_failure)
            << static_cast<int>(lie);
        EXPECT_TRUE(hardware.device().keys.empty()) << static_cast<int>(lie);
    }
}

TEST(VaultCheckedHardware, ErasesASoftwareKeyThatDoesNotAnswerWithTheSecretItWasGiven)
{
    FakeHardware hardware(FakePlatform::plain);
    const auto request = request_for(HardwareMode::software, 1);
    hardware.lie(Lie::other_secret);
    EXPECT_EQ(error_of(establish_key(hardware, request.name, request.secret, request.input, Inventory{})),
        Error::hardware_failure);
    EXPECT_TRUE(hardware.device().keys.empty());
}

TEST_P(VaultCheckedHardware, ErasesANewKeyWhoseFirstOrSecondAnswerFails)
{
    const auto mode = GetParam();
    const auto confirming = [mode](HardwareError error) {
        if (error == HardwareError::unavailable) {
            return Error::hardware_unavailable;
        }
        return error == HardwareError::lockout && mode == HardwareMode::tpm ? Error::hardware_lockout
                                                                            : Error::hardware_failure;
    };
    for (const std::uint64_t evaluation : {std::uint64_t{1}, std::uint64_t{2}}) {
        for (const auto error : {HardwareError::key_missing, HardwareError::authorisation_failed, HardwareError::lockout,
                 HardwareError::unavailable, HardwareError::mismatch, HardwareError::failure}) {
            FakeHardware hardware(platform_of(GetParam()));
            const auto request = request_for(GetParam(), 1);
            hardware.inject(Fault{.call = evaluation, .error = error, .only = FakeCall::evaluate, .dead = false});
            EXPECT_EQ(error_of(establish_key(hardware, request.name, request.secret, request.input, Inventory{})),
                confirming(error))
                << evaluation << ", " << static_cast<int>(error);
            EXPECT_TRUE(hardware.device().keys.empty()) << evaluation << ", " << static_cast<int>(error);
        }
    }
}

TEST_P(VaultCheckedHardware, EstablishesNothingFromARequestItCannotEvaluate)
{
    FakeHardware hardware(platform_of(GetParam()));
    const auto request = request_for(GetParam(), 1);
    const Bytes wrong_size(GetParam() == HardwareMode::software ? hardware_secret_size : 0, 1);
    EXPECT_EQ(error_of(establish_key(hardware, request.name, request.secret, wrong_size, Inventory{})),
        Error::invalid_parameters);
    EXPECT_EQ(hardware.calls(), 0U);
}

TEST(VaultCheckedHardware, KeepsAnExistingKeyWhenTheNewOneIsNamedWrongly)
{
    FakeHardware hardware(FakePlatform::android);
    const auto current = created(hardware, request_for(HardwareMode::keystore, 1));
    hardware.lie(Lie::other_name);
    const auto request = request_for(HardwareMode::keystore, next_epoch);
    EXPECT_EQ(error_of(establish_key(hardware, request.name, request.secret, request.input, must(list_keys(hardware)))),
        Error::hardware_failure);
    EXPECT_EQ(hardware.names(), std::vector<KeyName>{current});
}

}
}
