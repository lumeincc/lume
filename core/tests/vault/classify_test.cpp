// SPDX-FileCopyrightText: 2026 LUME Inc.
// SPDX-License-Identifier: AGPL-3.0-only

#include "vault/classify.hpp"

#include "lume/vault/hardware.hpp"
#include "lume/wire/structures.hpp"

#include <gtest/gtest.h>
#include "support/properties.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <limits>
#include <optional>
#include <vector>

namespace lume::vault {
namespace {

using wire::HardwareMode;

constexpr std::uint64_t last = std::numeric_limits<std::uint64_t>::max();
constexpr std::uint8_t first_seed = 1;
constexpr std::uint8_t second_seed = 2;

TpmPoint point_of(std::uint8_t seed)
{
    TpmPoint point{};
    point.fill(seed);
    point.front() = wire::tpm_point_uncompressed;
    return point;
}

wire::VaultHeader header_of(HardwareMode mode, std::uint64_t epoch, std::optional<TpmPoint> point = std::nullopt)
{
    wire::VaultHeader header{};
    header.hw_mode = mode;
    header.epoch = epoch;
    header.tpm_point = point;
    return header;
}

wire::VaultHeader keystore_header(std::uint64_t epoch)
{
    return header_of(HardwareMode::keystore, epoch);
}

wire::VaultHeader tpm_header(std::uint64_t epoch, std::uint8_t seed = first_seed)
{
    return header_of(HardwareMode::tpm, epoch, point_of(seed));
}

KeyName keystore(std::uint64_t epoch)
{
    return KeyName{.mode = HardwareMode::keystore, .epoch = epoch, .point = std::nullopt};
}

KeyName software(std::uint64_t epoch)
{
    return KeyName{.mode = HardwareMode::software, .epoch = epoch, .point = std::nullopt};
}

KeyName tpm(std::uint64_t epoch, std::uint8_t seed = first_seed)
{
    return KeyName{.mode = HardwareMode::tpm, .epoch = epoch, .point = point_of(seed)};
}

Verdict verdict(const wire::VaultHeader& header, std::initializer_list<KeyName> keys)
{
    const std::vector<KeyName> listed(keys);
    const auto forward = classify(header, listed);
    const std::vector<KeyName> reversed(listed.rbegin(), listed.rend());
    EXPECT_EQ(classify(header, reversed), forward) << "the order of the list changed the verdict";
    return forward;
}

TEST(VaultClassify, ProceedsWithTheKeyTheHeaderNamesInEveryMode)
{
    EXPECT_EQ(verdict(keystore_header(5), {keystore(5)}), Verdict::proceed);
    EXPECT_EQ(verdict(header_of(HardwareMode::software, 5), {software(5)}), Verdict::proceed);
    EXPECT_EQ(verdict(tpm_header(5), {tpm(1)}), Verdict::proceed);
    EXPECT_EQ(verdict(keystore_header(5), {keystore(3), keystore(4), keystore(5)}), Verdict::proceed);
}

TEST(VaultClassify, ReportsRollbackForAKeyTwoOrMoreEpochsAheadEvenBesideTheNamedKey)
{
    EXPECT_EQ(verdict(keystore_header(5), {keystore(5), keystore(7)}), Verdict::rollback);
    EXPECT_EQ(verdict(keystore_header(5), {keystore(7)}), Verdict::rollback);
    EXPECT_EQ(verdict(keystore_header(5), {keystore(5), keystore(6), keystore(100)}), Verdict::rollback);
    EXPECT_EQ(verdict(tpm_header(5), {tpm(1), tpm(7, second_seed)}), Verdict::rollback);
}

TEST(VaultClassify, ProceedsWithTheNamedKeyBesideAKeyOneEpochAhead)
{
    EXPECT_EQ(verdict(keystore_header(5), {keystore(5), keystore(6)}), Verdict::proceed);
    EXPECT_EQ(verdict(header_of(HardwareMode::software, 5), {software(6), software(5)}), Verdict::proceed);
    EXPECT_EQ(verdict(tpm_header(5), {tpm(1), tpm(6, second_seed)}), Verdict::proceed);
}

TEST(VaultClassify, ReportsRollbackForAKeyOneEpochAheadOnceTheNamedKeyIsGone)
{
    EXPECT_EQ(verdict(keystore_header(5), {keystore(6)}), Verdict::rollback);
    EXPECT_EQ(verdict(keystore_header(5), {keystore(4), keystore(6)}), Verdict::rollback);
    EXPECT_EQ(verdict(tpm_header(5), {tpm(6, second_seed)}), Verdict::rollback);
}

TEST(VaultClassify, ReportsAMissingKeyOnlyWhenNothingIsListed)
{
    EXPECT_EQ(verdict(keystore_header(5), {}), Verdict::missing);
    EXPECT_EQ(verdict(header_of(HardwareMode::software, 1), {}), Verdict::missing);
    EXPECT_EQ(verdict(tpm_header(1), {}), Verdict::missing);
    EXPECT_EQ(verdict(keystore_header(5), {keystore(4)}), Verdict::integrity);
}

TEST(VaultClassify, CallsEveryOtherListAnIntegrityFailure)
{
    EXPECT_EQ(verdict(keystore_header(5), {keystore(4)}), Verdict::integrity);
    EXPECT_EQ(verdict(keystore_header(5), {keystore(1), keystore(2), keystore(3), keystore(4)}), Verdict::integrity);
    EXPECT_EQ(verdict(keystore_header(5), {software(5)}), Verdict::integrity);
    EXPECT_EQ(verdict(tpm_header(5), {tpm(5, second_seed)}), Verdict::integrity);
    EXPECT_EQ(verdict(tpm_header(5), {tpm(1, second_seed), tpm(3, second_seed)}), Verdict::integrity);
}

TEST(VaultClassify, TellsAKeyOneEpochAheadFromOneTwoAhead)
{
    for (const std::uint64_t epoch : {std::uint64_t{1}, std::uint64_t{2}, std::uint64_t{41}, last - 2}) {
        SCOPED_TRACE(epoch);
        const auto header = keystore_header(epoch);
        EXPECT_EQ(verdict(header, {keystore(epoch), keystore(epoch + 1)}), Verdict::proceed);
        EXPECT_EQ(verdict(header, {keystore(epoch), keystore(epoch + 2)}), Verdict::rollback);
        EXPECT_EQ(verdict(header, {keystore(epoch + 1)}), Verdict::rollback);
        EXPECT_EQ(verdict(header, {keystore(epoch + 2)}), Verdict::rollback);
        EXPECT_EQ(verdict(header, {keystore(epoch - 1)}), Verdict::integrity);
    }
}

TEST(VaultClassify, NeverWrapsAroundNearTheLastEpoch)
{
    EXPECT_EQ(verdict(keystore_header(last), {keystore(last)}), Verdict::proceed);
    EXPECT_EQ(verdict(keystore_header(last - 1), {keystore(last - 1)}), Verdict::proceed);
    EXPECT_EQ(verdict(keystore_header(last - 1), {keystore(last - 1), keystore(last)}), Verdict::proceed);
    EXPECT_EQ(verdict(keystore_header(last - 1), {keystore(last)}), Verdict::rollback);
    EXPECT_EQ(verdict(keystore_header(last - 2), {keystore(last - 2), keystore(last)}), Verdict::rollback);
    EXPECT_EQ(verdict(keystore_header(last), {keystore(1)}), Verdict::integrity);
    EXPECT_EQ(verdict(keystore_header(last), {keystore(last), keystore(1)}), Verdict::proceed);
    EXPECT_EQ(verdict(keystore_header(5), {keystore(5), keystore(1)}), Verdict::proceed);
    EXPECT_EQ(verdict(keystore_header(1), {keystore(1), keystore(last)}), Verdict::rollback);
    EXPECT_EQ(verdict(keystore_header(0), {keystore(last)}), Verdict::rollback);
    EXPECT_EQ(verdict(tpm_header(last), {tpm(1)}), Verdict::proceed);
    EXPECT_EQ(verdict(tpm_header(1), {tpm(1), tpm(last, second_seed)}), Verdict::rollback);
}

TEST(VaultClassify, WeighsKeysOfEveryModeButMatchesOnlyTheHeadersMode)
{
    EXPECT_EQ(verdict(keystore_header(5), {software(5)}), Verdict::integrity);
    EXPECT_EQ(verdict(keystore_header(5), {keystore(5), software(7)}), Verdict::rollback);
    EXPECT_EQ(verdict(keystore_header(5), {keystore(5), software(6)}), Verdict::proceed);
    EXPECT_EQ(verdict(keystore_header(5), {software(6)}), Verdict::rollback);
    EXPECT_EQ(verdict(keystore_header(5), {software(5), keystore(5)}), Verdict::proceed);
    EXPECT_EQ(verdict(keystore_header(5), {tpm(5)}), Verdict::integrity);
    EXPECT_EQ(verdict(header_of(HardwareMode::software, 3), {keystore(3)}), Verdict::integrity);
    EXPECT_EQ(verdict(header_of(HardwareMode::software, 3), {software(3), keystore(3)}), Verdict::proceed);
    EXPECT_EQ(verdict(tpm_header(5), {software(5)}), Verdict::integrity);
    EXPECT_EQ(verdict(tpm_header(5), {software(5), tpm(1)}), Verdict::proceed);
    EXPECT_EQ(verdict(tpm_header(5), {tpm(1), software(7)}), Verdict::rollback);
}

TEST(VaultClassify, MatchesATpmKeyByItsPointWhateverItsEpoch)
{
    const auto header = tpm_header(9);
    EXPECT_EQ(verdict(header, {tpm(1)}), Verdict::proceed);
    EXPECT_EQ(verdict(header, {tpm(8)}), Verdict::proceed);
    EXPECT_EQ(verdict(header, {tpm(9)}), Verdict::proceed);
    EXPECT_EQ(verdict(header, {tpm(10)}), Verdict::proceed);
    EXPECT_EQ(verdict(header, {tpm(9, second_seed)}), Verdict::integrity);
    EXPECT_EQ(verdict(header, {tpm(1), tpm(10, second_seed)}), Verdict::proceed);
    EXPECT_EQ(verdict(header, {tpm(10, second_seed)}), Verdict::rollback);
    EXPECT_EQ(verdict(header, {tpm(1), tpm(11, second_seed)}), Verdict::rollback);
    const KeyName pointless{.mode = HardwareMode::tpm, .epoch = 9, .point = std::nullopt};
    EXPECT_EQ(verdict(header, {pointless}), Verdict::integrity);
    EXPECT_EQ(verdict(header_of(HardwareMode::tpm, 9), {pointless}), Verdict::integrity);
}

constexpr std::array<HardwareMode, 3> modes{HardwareMode::keystore, HardwareMode::tpm, HardwareMode::software};

std::uint64_t interesting_epoch(std::uint64_t around)
{
    const auto offset = *rc::gen::inRange<std::int64_t>(-3, 4);
    if (offset < 0) {
        const auto below = static_cast<std::uint64_t>(-offset);
        return around < below ? around : around - below;
    }
    const auto above = static_cast<std::uint64_t>(offset);
    return last - around < above ? around : around + above;
}

bool names_by_hand(const wire::VaultHeader& header, const KeyName& key)
{
    if (header.hw_mode == HardwareMode::tpm) {
        return key.mode == HardwareMode::tpm && key.point.has_value() && header.tpm_point.has_value()
            && std::ranges::equal(*key.point, *header.tpm_point);
    }
    return key.mode == header.hw_mode && key.epoch == header.epoch;
}

Verdict classify_by_hand(const wire::VaultHeader& header, const std::vector<KeyName>& keys)
{
    const auto at_least = [&header](std::uint64_t distance) {
        return [&header, distance](const KeyName& key) { return key.epoch >= distance && key.epoch - distance >= header.epoch; };
    };
    if (std::ranges::any_of(keys, at_least(2))) {
        return Verdict::rollback;
    }
    if (std::ranges::any_of(keys, [&header](const KeyName& key) { return names_by_hand(header, key); })) {
        return Verdict::proceed;
    }
    if (std::ranges::any_of(keys, at_least(1))) {
        return Verdict::rollback;
    }
    return keys.empty() ? Verdict::missing : Verdict::integrity;
}

RC_GTEST_PROP(VaultClassifyProperties, AgreesWithTheRulesWrittenWithoutASubtractionThatCanWrap, ())
{
    const auto around = *rc::gen::element(std::uint64_t{0}, std::uint64_t{1}, std::uint64_t{2}, std::uint64_t{1000}, last - 1, last);
    const auto header_mode = *rc::gen::elementOf(modes);
    const auto header = header_mode == HardwareMode::tpm
        ? header_of(header_mode, interesting_epoch(around), point_of(*rc::gen::inRange<std::uint8_t>(1, 4)))
        : header_of(header_mode, interesting_epoch(around));
    const auto count = *rc::gen::inRange<std::size_t>(0, key_inventory_bound + 1);
    std::vector<KeyName> keys;
    for (std::size_t index = 0; index < count; ++index) {
        const auto mode = *rc::gen::elementOf(modes);
        const auto epoch = interesting_epoch(around);
        keys.push_back(mode == HardwareMode::tpm
                ? KeyName{.mode = mode, .epoch = epoch, .point = point_of(*rc::gen::inRange<std::uint8_t>(1, 4))}
                : KeyName{.mode = mode, .epoch = epoch, .point = std::nullopt});
    }
    RC_ASSERT(classify(header, keys) == classify_by_hand(header, keys));
}

}
}
