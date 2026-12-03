// SPDX-FileCopyrightText: 2026 LUME Inc.
// SPDX-License-Identifier: AGPL-3.0-only

#pragma once

#include "lume/crypto/bytes.hpp"
#include "lume/vault/vault.hpp"

#include <cstddef>
#include <optional>
#include <string_view>

namespace lume::test::vault_fuzz {

inline constexpr std::string_view path = "vault.db";
inline constexpr std::string_view passphrase = "the passphrase of every fuzzing seed";
inline constexpr std::string_view key_seed = "the hardware key seed of every fuzzing seed";
inline constexpr vault::Platform platform = vault::Platform::android;

struct Image {
    crypto::ByteView database;
    crypto::ByteView log;
};

struct Scanned {
    std::optional<vault::Error> error;
    vault::Status status = vault::Status::locked;
    std::size_t read = 0;
    std::size_t salvaged = 0;
    bool wrote = false;
};

[[nodiscard]] crypto::Bytes framed(crypto::ByteView database, crypto::ByteView log);
[[nodiscard]] Image unframed(crypto::ByteView input) noexcept;
[[nodiscard]] vault::Result<vault::Found> open(crypto::ByteView input);
[[nodiscard]] Scanned scan(crypto::ByteView input);

}
