// SPDX-FileCopyrightText: 2026 LUME Inc.
// SPDX-License-Identifier: AGPL-3.0-only

#include "support/vault_fuzz.hpp"

#include "lume/crypto/bytes.hpp"
#include "lume/vault/hardware.hpp"
#include "lume/vault/vault.hpp"
#include "lume/wire/structures.hpp"
#include "support/fake_hardware.hpp"
#include "support/memory_vfs.hpp"
#include "vault/store.hpp"
#include "vault/vault_internal.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace lume::test::vault_fuzz {
namespace {

constexpr std::size_t length_size = 4;
constexpr unsigned int byte_bits = 8;
constexpr std::string_view log_suffix = "-wal";
constexpr unsigned int last_type = 255;
constexpr vault::RecordType written_type = 1;
constexpr std::string_view written_id = "written by the fuzzer";

crypto::Bytes bytes_of(std::string_view text)
{
    crypto::Bytes bytes(text.size());
    std::ranges::transform(text, bytes.begin(), [](char letter) { return static_cast<std::uint8_t>(letter); });
    return bytes;
}

vault::detail::Environment environment()
{
    return vault::detail::Environment{.vfs = memory_vfs::name(), .derive = vault::detail::derive_quickly};
}

void load(crypto::ByteView input)
{
    const auto image = unframed(input);
    memory_vfs::clear();
    memory_vfs::put(path, image.database);
    if (!image.log.empty()) {
        memory_vfs::put(std::string(path) + std::string(log_suffix), image.log);
    }
}

void key(FakeHardware& hardware)
{
    hardware.derive_secrets(bytes_of(key_seed));
    const auto store = vault::Store::open_existing(path, memory_vfs::name());
    if (!store) {
        return;
    }
    const auto header = wire::decode(store->opened().header, wire::read_vault_header);
    if (!header || header->hw_mode != wire::HardwareMode::keystore) {
        return;
    }
    [[maybe_unused]] const auto made
        = hardware.create(vault::KeyName{.mode = wire::HardwareMode::keystore, .epoch = header->epoch, .point = std::nullopt}, {});
}

void read_type(vault::Vault& opened, vault::RecordType type, Scanned& scanned)
{
    const auto ids = opened.list(type);
    if (!ids) {
        return;
    }
    for (std::size_t index = 0; index < ids->size(); ++index) {
        const auto record = opened.get(type, ids->at(index));
        if (!record) {
            return;
        }
        if (*record) {
            ++scanned.read;
        }
    }
}

}

crypto::Bytes framed(crypto::ByteView database, crypto::ByteView log)
{
    crypto::Bytes input;
    input.reserve(length_size + database.size() + log.size());
    const auto length = static_cast<std::uint32_t>(database.size());
    for (std::size_t index = 0; index < length_size; ++index) {
        input.push_back(static_cast<std::uint8_t>(length >> (byte_bits * (length_size - 1 - index))));
    }
    input.insert(input.end(), database.begin(), database.end());
    input.insert(input.end(), log.begin(), log.end());
    return input;
}

Image unframed(crypto::ByteView input) noexcept
{
    if (input.size() < length_size) {
        return Image{.database = input, .log = {}};
    }
    std::size_t length = 0;
    for (const auto byte : input.first(length_size)) {
        length = (length << byte_bits) | byte;
    }
    const auto rest = input.subspan(length_size);
    const auto split = std::min(length, rest.size());
    return Image{.database = rest.first(split), .log = rest.subspan(split)};
}

vault::Result<vault::Found> open(crypto::ByteView input)
{
    load(input);
    FakeHardware hardware(FakePlatform::android);
    key(hardware);
    return vault::detail::Flows::inspect(path, hardware, platform, environment());
}

Scanned scan(crypto::ByteView input)
{
    load(input);
    FakeHardware hardware(FakePlatform::android);
    key(hardware);
    auto opened = vault::detail::Flows::unlock(path, hardware, platform, passphrase, environment());
    if (!opened) {
        return Scanned{.error = opened.error()};
    }
    Scanned scanned;
    for (unsigned int type = 1; type <= last_type && opened->status() == vault::Status::open; ++type) {
        read_type(*opened, static_cast<vault::RecordType>(type), scanned);
    }
    if (opened->status() == vault::Status::open) {
        scanned.wrote = opened->put(written_type, bytes_of(written_id), bytes_of(passphrase)).has_value();
    }
    if (opened->status() == vault::Status::integrity) {
        const auto salvaged = opened->salvage([](const vault::Salvaged&) {});
        scanned.salvaged = salvaged.value_or(0);
    }
    scanned.status = opened->status();
    opened->lock();
    return scanned;
}

}
