// SPDX-FileCopyrightText: 2026 LUME Inc.
// SPDX-License-Identifier: AGPL-3.0-only

#pragma once

#include "lume/crypto/bytes.hpp"
#include "lume/crypto/secret_bytes.hpp"
#include "lume/vault/hardware.hpp"
#include "lume/vault/vault.hpp"
#include "lume/wire/structures.hpp"
#include "support/fake_hardware.hpp"
#include "support/memory_vfs.hpp"
#include "support/store_fixture.hpp"
#include "vault/vault_internal.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace lume::test {

inline constexpr std::string_view first_passphrase = "a passphrase long enough for every mode";
inline constexpr std::string_view second_passphrase = "another passphrase, also long enough";
inline constexpr std::array<wire::HardwareMode, 3> vault_modes{
    wire::HardwareMode::keystore, wire::HardwareMode::tpm, wire::HardwareMode::software};

struct Setup {
    wire::HardwareMode mode = wire::HardwareMode::software;
    FakePlatform device = FakePlatform::plain;
    vault::Platform platform = vault::Platform::desktop;
    vault::Protection protection = vault::Protection::software_confirmed;
};

[[nodiscard]] Setup setup_of(wire::HardwareMode mode) noexcept;
[[nodiscard]] std::string mode_name(wire::HardwareMode mode);

struct Snapshot {
    MemoryFiles files;
    FakeDevice device;
};

struct StoredRow {
    std::uint64_t slot = 0;
    crypto::Bytes address;
    crypto::Bytes record;
};

struct Stored {
    crypto::Bytes header;
    crypto::Bytes manifest;
    std::vector<StoredRow> rows;
};

using RecordKey = std::pair<vault::RecordType, crypto::Bytes>;

struct ByteOrder {
    [[nodiscard]] bool operator()(crypto::ByteView first, crypto::ByteView second) const noexcept;
};

struct RecordOrder {
    [[nodiscard]] bool operator()(const RecordKey& first, const RecordKey& second) const noexcept;
};

using Contents = std::map<RecordKey, crypto::Bytes, RecordOrder>;

class Rig {
public:
    explicit Rig(wire::HardwareMode mode);
    Rig(wire::HardwareMode mode, vault::Platform platform);
    Rig(const Rig&) = delete;
    Rig& operator=(const Rig&) = delete;
    Rig(Rig&&) = delete;
    Rig& operator=(Rig&&) = delete;
    ~Rig() = default;

    [[nodiscard]] FakeHardware& hardware() noexcept;
    [[nodiscard]] wire::HardwareMode mode() const noexcept;
    [[nodiscard]] vault::Platform platform() const noexcept;
    [[nodiscard]] const Place& place() const noexcept;
    [[nodiscard]] const vault::detail::Environment& environment() const noexcept;
    [[nodiscard]] std::uint64_t derivations() const noexcept;

    [[nodiscard]] vault::Result<vault::Vault> create(
        std::span<const vault::Change> initial = {}, std::string_view passphrase = first_passphrase);
    [[nodiscard]] vault::Result<vault::Vault> create_with(vault::Protection protection, std::string_view passphrase);
    [[nodiscard]] vault::Result<vault::Vault> unlock(std::string_view passphrase = first_passphrase);
    [[nodiscard]] vault::Result<vault::Vault> unlock_on(vault::Platform platform, std::string_view passphrase = first_passphrase);
    [[nodiscard]] vault::Result<vault::Found> inspect();
    [[nodiscard]] vault::Result<void> wipe();

    [[nodiscard]] Snapshot snapshot() const;
    void restore(const Snapshot& snapshot);

private:
    Place place_;
    Setup setup_;
    FakeHardware hardware_;
    std::shared_ptr<std::uint64_t> derivations_;
    vault::detail::Environment environment_;
};

class HeapLimit {
public:
    explicit HeapLimit(std::int64_t limit);
    HeapLimit(const HeapLimit&) = delete;
    HeapLimit& operator=(const HeapLimit&) = delete;
    HeapLimit(HeapLimit&&) = delete;
    HeapLimit& operator=(HeapLimit&&) = delete;
    ~HeapLimit();

private:
    std::int64_t prior_;
};

[[nodiscard]] Stored stored(const Place& place);
[[nodiscard]] wire::VaultHeader stored_header(const Place& place);
void store_header(const Place& place, const wire::VaultHeader& header);
void store_header_bytes(const Place& place, crypto::ByteView header);
void store_manifest(const Place& place, crypto::ByteView manifest);
void replace_in_file(const Place& place, crypto::ByteView from, crypto::ByteView to);
[[nodiscard]] std::size_t offset_of(const Place& place, crypto::ByteView bytes);
[[nodiscard]] crypto::Bytes bytes_at(const Place& place, std::size_t offset, std::size_t size);
[[nodiscard]] MemoryFiles significant(MemoryFiles files);
[[nodiscard]] bool log_is_empty(const Place& place);
[[nodiscard]] bool vault_files_exist(const Place& place);
[[nodiscard]] crypto::Bytes payload_of(std::uint8_t seed, std::size_t size = 40);
[[nodiscard]] crypto::Bytes copy_of(const crypto::SecretBytes& secret);
[[nodiscard]] Contents contents_of(vault::Vault& vault, std::span<const vault::RecordType> types);
[[nodiscard]] std::optional<crypto::Bytes> read(vault::Vault& vault, vault::RecordType type, crypto::ByteView id);
void fill(vault::Vault& vault, vault::RecordType type, std::size_t count, std::size_t size);
void evict(vault::Vault& vault, vault::RecordType type);
[[nodiscard]] std::vector<vault::KeyName> keys_of(const FakeHardware& hardware);
[[nodiscard]] MemoryFaults failing_writes(int code, std::uint64_t after);
[[nodiscard]] MemoryFaults failing_reads(int code);
void heal_storage();

}
