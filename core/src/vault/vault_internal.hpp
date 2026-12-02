// SPDX-FileCopyrightText: 2026 LUME Inc.
// SPDX-License-Identifier: AGPL-3.0-only

#pragma once

#include "lume/crypto/aead.hpp"
#include "lume/crypto/bytes.hpp"
#include "lume/crypto/secret_bytes.hpp"
#include "lume/vault/hardware.hpp"
#include "lume/vault/vault.hpp"
#include "lume/wire/structures.hpp"
#include "vault/keys.hpp"
#include "vault/records.hpp"

#include <cstdint>
#include <functional>
#include <span>
#include <string_view>
#include <vector>

namespace lume::vault::detail {

using Nonce = crypto::ByteArray<crypto::aead_nonce_size>;

[[nodiscard]] Result<OpenedHeader> first_header(
    const MasterKey& master_key, const crypto::SecretBytes& data_key, const Nonce& nonce);

[[nodiscard]] Result<OpenedHeader> next_header(const HardwareKey& hardware_key, const OpenedHeader& current, const Nonce& nonce);

[[nodiscard]] Result<OpenedHeader> rekeyed_header(
    const MasterKey& master_key, const OpenedHeader& current, const Confirmed& confirmed, const Nonce& nonce);

[[nodiscard]] Result<crypto::Bytes> seal_record(
    const Keys& keys, const RecordAddress& address, crypto::ByteView payload, const Nonce& nonce);

[[nodiscard]] Result<crypto::Bytes> seal_address(
    const Keys& keys, std::uint64_t slot, const Located& located, const Nonce& nonce);

[[nodiscard]] Result<crypto::Bytes> seal_manifest(
    const OpenedHeader& opened, const std::vector<wire::ManifestEntry>& types, const Nonce& nonce);

using Derive = std::function<Result<PassphraseKey>(std::string_view passphrase, const Salt& salt, Cost cost, Platform platform)>;

[[nodiscard]] Result<PassphraseKey> derive_quickly(std::string_view passphrase, const Salt& salt, Cost cost, Platform platform);

struct Environment {
    const char* vfs = nullptr;
    Derive derive;
};

struct Flows {
    [[nodiscard]] static Result<Found> inspect(
        std::string_view path, Hardware& hardware, Platform platform, const Environment& environment);
    [[nodiscard]] static Result<Vault> create(std::string_view path, Hardware& hardware, Platform platform,
        std::string_view passphrase, Protection protection, std::span<const Change> initial, const Environment& environment);
    [[nodiscard]] static Result<Vault> unlock(std::string_view path, Hardware& hardware, Platform platform,
        std::string_view passphrase, const Environment& environment);
    [[nodiscard]] static Result<void> wipe(std::string_view path, Hardware& hardware, const Environment& environment);
    [[nodiscard]] static bool holds_passphrase_key(const Vault& vault);
};

}
