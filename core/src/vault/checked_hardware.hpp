// SPDX-FileCopyrightText: 2026 LUME Inc.
// SPDX-License-Identifier: AGPL-3.0-only

#pragma once

#include "lume/crypto/bytes.hpp"
#include "lume/crypto/secret_bytes.hpp"
#include "lume/vault/hardware.hpp"
#include "lume/vault/vault.hpp"
#include "lume/wire/structures.hpp"
#include "vault/keys.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>

namespace lume::vault {

enum class HardwareCall : std::uint8_t {
    keys = 1,
    create = 2,
    evaluate = 3,
    erase = 4,
};

class Inventory;

[[nodiscard]] Result<Inventory> list_keys(Hardware& hardware) noexcept;

class Inventory {
public:
    [[nodiscard]] std::span<const KeyName> keys() const noexcept;
    [[nodiscard]] bool empty() const noexcept;
    [[nodiscard]] bool lists(const KeyName& name) const noexcept;
    [[nodiscard]] bool holds(const TpmPoint& point) const noexcept;
    [[nodiscard]] std::optional<KeyName> named_by(const wire::VaultHeader& header) const noexcept;
    [[nodiscard]] Inventory without(const KeyName& name) const noexcept;

private:
    friend Result<Inventory> list_keys(Hardware& hardware) noexcept;

    std::array<KeyName, key_inventory_bound> keys_;
    std::size_t size_ = 0;
};

[[nodiscard]] Error hardware_error(HardwareCall call, wire::HardwareMode mode, HardwareError error) noexcept;
[[nodiscard]] Result<wire::HardwareMode> offered_hardware(Hardware& hardware) noexcept;
[[nodiscard]] Result<KeyName> create_key(
    Hardware& hardware, const KeyName& requested, crypto::ByteView secret, const Inventory& before) noexcept;
[[nodiscard]] Result<crypto::SecretBytes> evaluate_key(Hardware& hardware, const KeyName& key, crypto::ByteView input);
[[nodiscard]] Result<void> erase_key(Hardware& hardware, const KeyName& key) noexcept;
[[nodiscard]] Result<HardwareKey> establish_key(Hardware& hardware, const KeyName& requested, crypto::ByteView secret,
    crypto::ByteView input, const Inventory& before);

}
