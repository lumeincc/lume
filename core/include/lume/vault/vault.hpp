// SPDX-FileCopyrightText: 2026 LUME Inc.
// SPDX-License-Identifier: AGPL-3.0-only

#pragma once

#include "lume/crypto/bytes.hpp"
#include "lume/crypto/secret_bytes.hpp"
#include "lume/vault/hardware.hpp"
#include "lume/wire/structures.hpp"

#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

namespace lume::vault {

inline constexpr std::size_t passphrase_bound = 1024;
inline constexpr std::size_t passphrase_minimum = 10;
inline constexpr std::size_t software_passphrase_minimum = 14;
inline constexpr std::size_t record_id_bound = 64;
inline constexpr std::size_t payload_bound = (std::size_t{128} * 1024) - 1;
inline constexpr std::size_t changes_bound = 128;
inline constexpr std::size_t batch_payload_bound = std::size_t{4} * 1024 * 1024;
inline constexpr std::size_t live_types_bound = wire::manifest_types_bound;

enum class Error : std::uint8_t {
    wrong_passphrase = 1,
    integrity = 2,
    invalid_parameters = 3,
    passphrase_too_short = 4,
    invalid_passphrase = 5,
    record_too_large = 6,
    library_failure = 7,
    no_vault = 8,
    vault_exists = 9,
    wiped = 10,
    unsupported_version = 11,
    busy = 12,
    locked = 13,
    broken = 14,
    rollback = 15,
    hardware_key_missing = 16,
    hardware_lockout = 17,
    hardware_unavailable = 18,
    hardware_unsupported = 19,
    hardware_failure = 20,
    storage_full = 21,
    storage = 22,
};

template <typename T>
using Result = std::expected<T, Error>;

enum class Platform : std::uint8_t {
    android = 1,
    desktop = 2,
};

enum class Protection : std::uint8_t {
    hardware = 1,
    software_confirmed = 2,
};

enum class Status : std::uint8_t {
    open = 1,
    integrity = 2,
    broken = 3,
    locked = 4,
};

using RecordType = std::uint8_t;

struct Found {
    wire::HardwareMode mode = wire::HardwareMode::software;
    std::uint64_t epoch = 0;

    friend bool operator==(const Found&, const Found&) = default;
};

struct Change {
    RecordType type = 0;
    crypto::ByteView id;
    std::optional<crypto::ByteView> payload;
};

class Ids {
public:
    [[nodiscard]] std::size_t size() const noexcept;
    [[nodiscard]] crypto::ByteView at(std::size_t index) const noexcept;

private:
    friend class Vault;

    crypto::SecretBytes buffer_;
    std::vector<std::pair<std::uint32_t, std::uint8_t>> spans_;
};

struct Salvaged {
    RecordType type = 0;
    crypto::ByteView id;
    crypto::ByteView payload;
    bool verified = false;
};

using SalvageSink = std::function<void(const Salvaged&)>;

namespace detail {
struct Flows;
}

class Vault {
public:
    [[nodiscard]] static Result<Found> inspect(std::string_view path, Hardware& hardware, Platform platform);
    [[nodiscard]] static Result<Vault> create(std::string_view path, Hardware& hardware, Platform platform,
        std::string_view passphrase, Protection protection, std::span<const Change> initial = {});
    [[nodiscard]] static Result<Vault> unlock(
        std::string_view path, Hardware& hardware, Platform platform, std::string_view passphrase);
    [[nodiscard]] static Result<void> wipe(std::string_view path, Hardware& hardware);

    Vault(const Vault&) = delete;
    Vault& operator=(const Vault&) = delete;
    Vault(Vault&& other) noexcept;
    Vault& operator=(Vault&& other) noexcept;
    ~Vault();

    [[nodiscard]] Status status() const noexcept;
    [[nodiscard]] wire::HardwareMode mode() const noexcept;
    [[nodiscard]] std::uint64_t epoch() const noexcept;
    [[nodiscard]] bool erasure_pending() const noexcept;

    [[nodiscard]] Result<std::optional<crypto::SecretBytes>> get(RecordType type, crypto::ByteView id);
    [[nodiscard]] Result<Ids> list(RecordType type) const;
    [[nodiscard]] Result<void> write(std::span<const Change> changes);
    [[nodiscard]] Result<void> put(RecordType type, crypto::ByteView id, crypto::ByteView payload);
    [[nodiscard]] Result<void> remove(RecordType type, crypto::ByteView id);
    [[nodiscard]] Result<void> change_passphrase(std::string_view current, std::string_view next);
    [[nodiscard]] Result<std::size_t> salvage(const SalvageSink& sink);

    void lock() noexcept;
    [[nodiscard]] Result<void> lock_and_wipe();

private:
    friend struct detail::Flows;
    class Session;

    explicit Vault(std::unique_ptr<Session> session) noexcept;

    std::unique_ptr<Session> session_;
};

}
