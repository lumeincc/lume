// SPDX-FileCopyrightText: 2026 LUME Inc.
// SPDX-License-Identifier: AGPL-3.0-only

#include "support/vault_fixture.hpp"

#include "lume/wire/structures.hpp"
#include "vault/store.hpp"

#include <sqlite3.h>

#include <algorithm>
#include <cstddef>
#include <iterator>
#include <stdexcept>

namespace lume::test {

Setup setup_of(wire::HardwareMode mode) noexcept
{
    switch (mode) {
    case wire::HardwareMode::keystore:
        return Setup{.mode = mode,
            .device = FakePlatform::android,
            .platform = vault::Platform::android,
            .protection = vault::Protection::hardware};
    case wire::HardwareMode::tpm:
        return Setup{.mode = mode,
            .device = FakePlatform::windows,
            .platform = vault::Platform::desktop,
            .protection = vault::Protection::hardware};
    case wire::HardwareMode::software:
        break;
    }
    return Setup{.mode = wire::HardwareMode::software,
        .device = FakePlatform::plain,
        .platform = vault::Platform::desktop,
        .protection = vault::Protection::software_confirmed};
}

std::string mode_name(wire::HardwareMode mode)
{
    switch (mode) {
    case wire::HardwareMode::keystore:
        return "Keystore";
    case wire::HardwareMode::tpm:
        return "Tpm";
    case wire::HardwareMode::software:
        return "Software";
    }
    return "Unknown";
}

Rig::Rig(wire::HardwareMode mode)
    : Rig(mode, setup_of(mode).platform)
{
}

Rig::Rig(wire::HardwareMode mode, vault::Platform platform)
    : place_(Backing::memory)
    , setup_(setup_of(mode))
    , hardware_(setup_.device)
    , derivations_(std::make_shared<std::uint64_t>(0))
{
    setup_.platform = platform;
    environment_.vfs = place_.vfs();
    environment_.derive = [counter = derivations_](
                              std::string_view passphrase, const vault::Salt& salt, vault::Cost cost, vault::Platform at) {
        ++*counter;
        return vault::detail::derive_quickly(passphrase, salt, cost, at);
    };
}

FakeHardware& Rig::hardware() noexcept
{
    return hardware_;
}

wire::HardwareMode Rig::mode() const noexcept
{
    return setup_.mode;
}

vault::Platform Rig::platform() const noexcept
{
    return setup_.platform;
}

const Place& Rig::place() const noexcept
{
    return place_;
}

const vault::detail::Environment& Rig::environment() const noexcept
{
    return environment_;
}

std::uint64_t Rig::derivations() const noexcept
{
    return *derivations_;
}

vault::Result<vault::Vault> Rig::create(std::span<const vault::Change> initial, std::string_view passphrase)
{
    return vault::detail::Flows::create(
        place_.path(), hardware_, setup_.platform, passphrase, setup_.protection, initial, environment_);
}

vault::Result<vault::Vault> Rig::create_with(vault::Protection protection, std::string_view passphrase)
{
    return vault::detail::Flows::create(place_.path(), hardware_, setup_.platform, passphrase, protection, {}, environment_);
}

vault::Result<vault::Vault> Rig::unlock(std::string_view passphrase)
{
    return unlock_on(setup_.platform, passphrase);
}

vault::Result<vault::Vault> Rig::unlock_on(vault::Platform platform, std::string_view passphrase)
{
    return vault::detail::Flows::unlock(place_.path(), hardware_, platform, passphrase, environment_);
}

vault::Result<vault::Found> Rig::inspect()
{
    return vault::detail::Flows::inspect(place_.path(), hardware_, setup_.platform, environment_);
}

vault::Result<void> Rig::wipe()
{
    return vault::detail::Flows::wipe(place_.path(), hardware_, environment_);
}

Snapshot Rig::snapshot() const
{
    return Snapshot{.files = memory_vfs::files(), .device = hardware_.device()};
}

void Rig::restore(const Snapshot& snapshot)
{
    memory_vfs::restore(snapshot.files);
    hardware_.restore(snapshot.device);
}

HeapLimit::HeapLimit(std::int64_t limit)
    : prior_(sqlite3_soft_heap_limit64(limit))
{
}

HeapLimit::~HeapLimit()
{
    sqlite3_soft_heap_limit64(prior_);
}

Stored stored(const Place& place)
{
    auto store = must(vault::Store::open_existing(place.path(), place.vfs()));
    Stored found{.header = store.opened().header, .manifest = store.opened().manifest, .rows = {}};
    must(store.begin_scan());
    std::vector<std::pair<std::uint64_t, crypto::Bytes>> addresses;
    for (auto row = must(store.next_row()); row; row = must(store.next_row())) {
        addresses.emplace_back(row->slot, crypto::Bytes(row->address.begin(), row->address.end()));
    }
    for (auto& [slot, address] : addresses) {
        auto record = must(store.body(slot));
        found.rows.push_back(StoredRow{.slot = slot, .address = std::move(address), .record = record.value_or(crypto::Bytes{})});
    }
    return found;
}

wire::VaultHeader stored_header(const Place& place)
{
    return must(wire::decode(stored(place).header, wire::read_vault_header));
}

void store_header(const Place& place, const wire::VaultHeader& header)
{
    store_header_bytes(place, wire::encode(header));
}

void store_header_bytes(const Place& place, crypto::ByteView header)
{
    const Side side(place);
    side.run("UPDATE vault SET header = ?1 WHERE id = 1", {header});
}

void store_manifest(const Place& place, crypto::ByteView manifest)
{
    const Side side(place);
    side.run("UPDATE vault SET manifest = ?1 WHERE id = 1", {manifest});
}

void replace_in_file(const Place& place, crypto::ByteView from, crypto::ByteView to)
{
    if (from.size() != to.size()) {
        throw std::runtime_error("a replacement must keep the size of what it replaces");
    }
    auto content = memory_vfs::content(place.path());
    if (!content) {
        throw std::runtime_error("the vault file is missing");
    }
    const auto found = std::ranges::search(*content, from);
    if (found.empty()) {
        throw std::runtime_error("the bytes to replace are not in the vault file");
    }
    std::ranges::copy(to, found.begin());
    memory_vfs::put(place.path(), *content);
}

std::size_t offset_of(const Place& place, crypto::ByteView bytes)
{
    const auto content = memory_vfs::content(place.path());
    if (!content) {
        throw std::runtime_error("the vault file is missing");
    }
    const auto found = std::ranges::search(*content, bytes);
    if (found.empty()) {
        throw std::runtime_error("the bytes are not in the vault file");
    }
    return static_cast<std::size_t>(std::distance(content->begin(), found.begin()));
}

crypto::Bytes bytes_at(const Place& place, std::size_t offset, std::size_t size)
{
    const auto content = memory_vfs::content(place.path());
    if (!content || content->size() < offset + size) {
        throw std::runtime_error("the vault file is shorter than the test expects");
    }
    return {std::next(content->begin(), static_cast<std::ptrdiff_t>(offset)),
        std::next(content->begin(), static_cast<std::ptrdiff_t>(offset + size))};
}

MemoryFiles significant(MemoryFiles files)
{
    std::erase_if(files, [](const auto& file) { return file.second.current.empty() && file.second.durable.empty(); });
    return files;
}

bool ByteOrder::operator()(crypto::ByteView first, crypto::ByteView second) const noexcept
{
    const auto [left_at, right_at] = std::ranges::mismatch(first, second);
    if (right_at == second.end()) {
        return false;
    }
    return left_at == first.end() || *left_at < *right_at;
}

bool RecordOrder::operator()(const RecordKey& first, const RecordKey& second) const noexcept
{
    if (first.first != second.first) {
        return first.first < second.first;
    }
    return ByteOrder{}(first.second, second.second);
}

bool log_is_empty(const Place& place)
{
    const auto log = place.read("-wal");
    return !log || log->empty();
}

bool vault_files_exist(const Place& place)
{
    return std::ranges::any_of(std::array<std::string_view, 4>{"", "-wal", "-shm", "-journal"},
        [&place](std::string_view suffix) { return place.exists(suffix); });
}

crypto::Bytes payload_of(std::uint8_t seed, std::size_t size)
{
    return patterned(size, seed);
}

crypto::Bytes copy_of(const crypto::SecretBytes& secret)
{
    const auto view = secret.view();
    return {view.begin(), view.end()};
}

Contents contents_of(vault::Vault& vault, std::span<const vault::RecordType> types)
{
    Contents contents;
    for (const auto type : types) {
        const auto ids = must(vault.list(type));
        for (std::size_t index = 0; index < ids.size(); ++index) {
            const auto id = ids.at(index);
            const auto payload = must(vault.get(type, id));
            if (!payload) {
                throw std::runtime_error("a listed record could not be read");
            }
            contents.emplace(std::pair(type, crypto::Bytes(id.begin(), id.end())), copy_of(*payload));
        }
    }
    return contents;
}

std::optional<crypto::Bytes> read(vault::Vault& vault, vault::RecordType type, crypto::ByteView id)
{
    const auto payload = must(vault.get(type, id));
    if (!payload) {
        return std::nullopt;
    }
    return copy_of(*payload);
}

void fill(vault::Vault& vault, vault::RecordType type, std::size_t count, std::size_t size)
{
    const auto payload = payload_of(9, size);
    std::vector<crypto::Bytes> ids;
    ids.reserve(count);
    for (std::size_t index = 0; index < count; ++index) {
        ids.push_back(bytes_of("filler-" + std::to_string(index)));
    }
    for (std::size_t start = 0; start < count; start += vault::changes_bound) {
        std::vector<vault::Change> changes;
        for (std::size_t index = start; index < std::min(count, start + vault::changes_bound); ++index) {
            changes.push_back(vault::Change{.type = type, .id = ids.at(index), .payload = crypto::ByteView(payload)});
        }
        must(vault.write(changes));
    }
}

void evict(vault::Vault& vault, vault::RecordType type)
{
    const HeapLimit limit(1);
    const auto ids = must(vault.list(type));
    for (std::size_t index = 0; index < ids.size(); ++index) {
        [[maybe_unused]] const auto read = vault.get(type, ids.at(index));
    }
}

std::vector<vault::KeyName> keys_of(const FakeHardware& hardware)
{
    return hardware.names();
}

MemoryFaults failing_writes(int code, std::uint64_t after)
{
    return MemoryFaults{.read = 0, .write = code, .open = 0, .busy_locks = 0, .after = after};
}

MemoryFaults failing_reads(int code)
{
    return MemoryFaults{.read = code, .write = 0, .open = 0, .busy_locks = 0, .after = 0};
}

void heal_storage()
{
    memory_vfs::inject(MemoryFaults{});
}

}
