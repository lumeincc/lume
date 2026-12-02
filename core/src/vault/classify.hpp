// SPDX-FileCopyrightText: 2026 LUME Inc.
// SPDX-License-Identifier: AGPL-3.0-only

#pragma once

#include "lume/vault/hardware.hpp"
#include "lume/wire/structures.hpp"

#include <cstdint>
#include <span>

namespace lume::vault {

enum class Verdict : std::uint8_t {
    proceed = 1,
    rollback = 2,
    missing = 3,
    integrity = 4,
};

[[nodiscard]] Verdict classify(const wire::VaultHeader& header, std::span<const KeyName> keys) noexcept;

}
