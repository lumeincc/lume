// SPDX-FileCopyrightText: 2026 LUME Inc.
// SPDX-License-Identifier: AGPL-3.0-only

#include "vault/classify.hpp"

#include "lume/vault/hardware.hpp"
#include "lume/wire/structures.hpp"
#include "vault/keys.hpp"

#include <algorithm>
#include <cstdint>
#include <span>

namespace lume::vault {
namespace {

constexpr std::uint64_t rollback_distance = 2;

bool ahead_by(const KeyName& key, std::uint64_t epoch, std::uint64_t distance) noexcept
{
    return key.epoch > epoch && key.epoch - epoch >= distance;
}

}

Verdict classify(const wire::VaultHeader& header, std::span<const KeyName> keys) noexcept
{
    const auto ahead = [&header](std::uint64_t distance) noexcept {
        return [&header, distance](const KeyName& key) noexcept { return ahead_by(key, header.epoch, distance); };
    };
    if (std::ranges::any_of(keys, ahead(rollback_distance))) {
        return Verdict::rollback;
    }
    if (std::ranges::any_of(keys, [&header](const KeyName& key) noexcept { return names(header, key); })) {
        return Verdict::proceed;
    }
    if (std::ranges::any_of(keys, ahead(1))) {
        return Verdict::rollback;
    }
    if (keys.empty()) {
        return Verdict::missing;
    }
    return Verdict::integrity;
}

}
