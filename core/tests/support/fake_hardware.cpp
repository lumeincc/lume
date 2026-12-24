// SPDX-FileCopyrightText: 2026 LUME Inc.
// SPDX-License-Identifier: AGPL-3.0-only

#include "support/fake_hardware.hpp"

#include "lume/crypto/bytes.hpp"
#include "lume/crypto/encoding.hpp"
#include "lume/crypto/kdf.hpp"
#include "lume/crypto/random.hpp"
#include "lume/vault/hardware.hpp"
#include "lume/wire/structures.hpp"
#include "support/memory_vfs.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

namespace lume::test {
namespace {

using vault::HardwareError;
using vault::KeyName;
using HardwareMode = wire::HardwareMode;

constexpr std::uint8_t compressed_prefix = 0x02;
constexpr std::size_t short_output_size = vault::hardware_secret_size - 1;
constexpr std::uint64_t byte_mask = 0xFFU;
constexpr unsigned byte_bits = 8;
constexpr std::string_view tpm_agreement = "fake tpm agreement";

std::vector<HardwareMode> modes_of(FakePlatform platform)
{
    switch (platform) {
    case FakePlatform::android:
        return {HardwareMode::keystore, HardwareMode::software};
    case FakePlatform::windows:
        return {HardwareMode::tpm, HardwareMode::software};
    case FakePlatform::plain:
        return {HardwareMode::software};
    }
    return {};
}

HardwareMode offered_by(FakePlatform platform) noexcept
{
    switch (platform) {
    case FakePlatform::android:
        return HardwareMode::keystore;
    case FakePlatform::windows:
        return HardwareMode::tpm;
    case FakePlatform::plain:
        return HardwareMode::software;
    }
    return HardwareMode::software;
}

template <typename Calls>
auto& counter_of(Calls& calls, FakeCall call) noexcept
{
    switch (call) {
    case FakeCall::keys:
        return calls.keys;
    case FakeCall::create:
        return calls.create;
    case FakeCall::evaluate:
        return calls.evaluate;
    case FakeCall::erase:
        return calls.erase;
    }
    return calls.keys;
}

crypto::Bytes bytes_of(crypto::ByteView view)
{
    return {view.begin(), view.end()};
}

crypto::Bytes random_bytes(std::size_t size)
{
    crypto::Bytes bytes(size);
    crypto::random_fill(bytes);
    return bytes;
}

crypto::Bytes hmac(crypto::ByteView key, crypto::ByteView message)
{
    return bytes_of(crypto::hmac_sha256(key, message).view());
}

vault::TpmPoint fresh_point()
{
    auto point = crypto::random_public_bytes<wire::tpm_point_size>();
    point.front() = wire::tpm_point_uncompressed;
    return point;
}

bool same(crypto::ByteView first, crypto::ByteView second) noexcept
{
    return first.size() == second.size() && std::ranges::mismatch(first, second).in1 == first.end();
}

bool matches(const FakeKey& key, const KeyName& name) noexcept
{
    if (key.name.mode != name.mode) {
        return false;
    }
    if (name.mode == HardwareMode::tpm) {
        return name.point.has_value() && key.name.point == name.point;
    }
    return key.name.epoch == name.epoch;
}

template <typename Body>
auto shielded(const Body& body) noexcept -> decltype(body())
{
    try {
        return body();
    } catch (...) {
        return std::unexpected(HardwareError::failure);
    }
}

}

FakeHardware::FakeHardware(FakePlatform platform, FakeDevice device)
    : modes_(modes_of(platform))
    , offered_(offered_by(platform))
    , device_(std::move(device))
{
}

wire::HardwareMode FakeHardware::offered() noexcept
{
    return offered_;
}

vault::HardwareResult<std::size_t> FakeHardware::keys(std::span<KeyName, vault::key_inventory_bound> out) noexcept
{
    return shielded([this, out]() -> vault::HardwareResult<std::size_t> {
        if (const auto fault = enter(FakeCall::keys)) {
            return std::unexpected(*fault);
        }
        std::vector<KeyName> listed;
        if (listing_) {
            listed = *listing_;
        } else {
            for (const auto& key : device_.keys) {
                if (implements(key.name.mode)) {
                    listed.push_back(reported(key.name));
                }
            }
        }
        const auto shown = std::min(listed.size(), out.size());
        std::ranges::copy(std::span(listed).first(shown), out.begin());
        if (lies(Lie::too_many_keys)) {
            return vault::key_inventory_bound + 1;
        }
        return listed.size();
    });
}

vault::HardwareResult<KeyName> FakeHardware::create(const KeyName& requested, crypto::ByteView secret) noexcept
{
    return shielded([this, &requested, secret]() -> vault::HardwareResult<KeyName> {
        if (const auto fault = enter(FakeCall::create)) {
            return std::unexpected(*fault);
        }
        if (!implements(requested.mode)) {
            return std::unexpected(HardwareError::unsupported);
        }
        const auto created
            = requested.mode == HardwareMode::tpm ? create_tpm(requested, secret) : create_rotating(requested, secret);
        if (!created) {
            return created;
        }
        auto name = reported(*created);
        if (lies(Lie::other_name)) {
            ++name.epoch;
        }
        return name;
    });
}

vault::HardwareResult<std::size_t> FakeHardware::evaluate(
    const KeyName& key, crypto::ByteView input, std::span<std::uint8_t, vault::hardware_secret_size> output) noexcept
{
    return shielded([this, &key, input, output]() -> vault::HardwareResult<std::size_t> {
        if (const auto fault = enter(FakeCall::evaluate)) {
            return std::unexpected(*fault);
        }
        const auto found = find(key);
        if (found == device_.keys.end() || !implements(found->name.mode)) {
            return std::unexpected(HardwareError::key_missing);
        }
        auto result = output_of(*found, input);
        if (!result) {
            return std::unexpected(result.error());
        }
        return written(std::move(*result), output);
    });
}

vault::HardwareResult<void> FakeHardware::erase(const KeyName& key) noexcept
{
    return shielded([this, &key]() -> vault::HardwareResult<void> {
        if (const auto fault = enter(FakeCall::erase)) {
            return std::unexpected(*fault);
        }
        const auto found = find(key);
        if (found == device_.keys.end() || !implements(found->name.mode)) {
            return std::unexpected(HardwareError::key_missing);
        }
        if (!lies(Lie::kept_on_erase)) {
            device_.keys.erase(found);
        }
        return {};
    });
}

const FakeDevice& FakeHardware::device() const noexcept
{
    return device_;
}

FakeDevice& FakeHardware::device() noexcept
{
    return device_;
}

void FakeHardware::restore(FakeDevice device)
{
    device_ = std::move(device);
}

std::vector<KeyName> FakeHardware::names() const
{
    std::vector<KeyName> held;
    held.reserve(device_.keys.size());
    for (const auto& key : device_.keys) {
        held.push_back(key.name);
    }
    return held;
}

bool FakeHardware::holds(const KeyName& name) const noexcept
{
    return std::ranges::any_of(device_.keys, [&name](const FakeKey& key) { return matches(key, name); });
}

void FakeHardware::offer(wire::HardwareMode mode) noexcept
{
    offered_ = mode;
}

void FakeHardware::derive_secrets(crypto::ByteView seed)
{
    derivation_ = bytes_of(seed);
}

void FakeHardware::inject(const Fault& fault)
{
    faults_.push_back(fault);
}

void FakeHardware::lie(Lie lie)
{
    lies_.insert(lie);
}

void FakeHardware::list_instead(std::vector<KeyName> names)
{
    listing_ = std::move(names);
}

void FakeHardware::halt_after(std::uint64_t operation) noexcept
{
    halt_ = operation;
}

void FakeHardware::heal() noexcept
{
    faults_.clear();
    lies_.clear();
    listing_.reset();
    halt_.reset();
}

std::uint64_t FakeHardware::calls() const noexcept
{
    return calls_;
}

std::uint64_t FakeHardware::calls(FakeCall call) const noexcept
{
    return counter_of(counts_, call);
}

std::optional<HardwareError> FakeHardware::enter(FakeCall call)
{
    ++calls_;
    const auto position = ++counter_of(counts_, call);
    if (halt_ && memory_vfs::operations() >= *halt_) {
        return HardwareError::failure;
    }
    if (call == FakeCall::create || call == FakeCall::erase) {
        memory_vfs::count_operation();
    }
    for (const auto& fault : faults_) {
        if (fault.only && *fault.only != call) {
            continue;
        }
        const auto index = fault.only ? position : calls_;
        if (fault.dead ? index >= fault.call : index == fault.call) {
            return fault.error;
        }
    }
    return std::nullopt;
}

bool FakeHardware::lies(Lie lie) const noexcept
{
    return lies_.contains(lie);
}

bool FakeHardware::implements(wire::HardwareMode mode) const noexcept
{
    return std::ranges::find(modes_, mode) != modes_.end();
}

std::vector<FakeKey>::iterator FakeHardware::find(const KeyName& name) noexcept
{
    return std::ranges::find_if(device_.keys, [&name](const FakeKey& key) { return matches(key, name); });
}

KeyName FakeHardware::reported(KeyName name) const noexcept
{
    if (lies(Lie::point_prefix) && name.point) {
        name.point->front() = compressed_prefix;
    }
    if (lies(Lie::malformed_name)) {
        name.epoch = 0;
    }
    return name;
}

vault::HardwareResult<KeyName> FakeHardware::create_tpm(const KeyName& requested, crypto::ByteView secret)
{
    if (secret.size() != vault::hardware_secret_size) {
        return std::unexpected(HardwareError::failure);
    }
    auto point = fresh_point();
    const auto taken = std::ranges::find_if(device_.keys, [](const FakeKey& key) { return key.name.point.has_value(); });
    if (lies(Lie::duplicate_point) && taken != device_.keys.end()) {
        const auto& existing = taken->name.point;
        if (existing) {
            point = *existing;
        }
    }
    const KeyName name{.mode = HardwareMode::tpm, .epoch = requested.epoch, .point = point};
    device_.keys.push_back(
        FakeKey{.name = name, .secret = random_bytes(vault::hardware_secret_size), .authorisation = bytes_of(secret)});
    return name;
}

vault::HardwareResult<KeyName> FakeHardware::create_rotating(const KeyName& requested, crypto::ByteView secret)
{
    const bool keystore = requested.mode == HardwareMode::keystore;
    if (secret.size() != (keystore ? 0 : vault::hardware_secret_size)) {
        return std::unexpected(HardwareError::failure);
    }
    auto stored = keystore || lies(Lie::other_secret) ? fresh_secret(requested) : bytes_of(secret);
    const KeyName name{.mode = requested.mode, .epoch = requested.epoch, .point = std::nullopt};
    const auto existing = find(name);
    if (existing != device_.keys.end()) {
        if (!lies(Lie::overwrite)) {
            return std::unexpected(HardwareError::exists);
        }
        existing->secret = std::move(stored);
        return name;
    }
    device_.keys.push_back(FakeKey{.name = name, .secret = std::move(stored), .authorisation = {}});
    return name;
}

crypto::Bytes FakeHardware::fresh_secret(const KeyName& name) const
{
    if (!derivation_) {
        return random_bytes(vault::hardware_secret_size);
    }
    crypto::Encoder encoder;
    encoder.u8(static_cast<std::uint8_t>(name.mode)).u64(name.epoch);
    return hmac(*derivation_, encoder.view());
}

vault::HardwareResult<crypto::Bytes> FakeHardware::output_of(const FakeKey& key, crypto::ByteView input)
{
    switch (key.name.mode) {
    case HardwareMode::keystore:
        if (device_.locked) {
            return std::unexpected(HardwareError::unavailable);
        }
        return hmac(key.secret, input);
    case HardwareMode::tpm: {
        auto& tpm = device_.tpm;
        ++tpm.attempts;
        if (tpm.failures >= tpm.lockout_after) {
            return std::unexpected(HardwareError::lockout);
        }
        if (!same(input, key.authorisation)) {
            ++tpm.failures;
            return std::unexpected(HardwareError::authorisation_failed);
        }
        return hmac(key.secret, crypto::label(tpm_agreement));
    }
    case HardwareMode::software:
        return key.secret;
    }
    return std::unexpected(HardwareError::failure);
}

std::size_t FakeHardware::written(crypto::Bytes output, std::span<std::uint8_t, vault::hardware_secret_size> out)
{
    output.resize(vault::hardware_secret_size);
    ++evaluations_;
    if (lies(Lie::zero_output)) {
        std::ranges::fill(output, std::uint8_t{0});
    }
    if (lies(Lie::unstable_output)) {
        auto counter = evaluations_;
        for (auto& byte : std::span(output).first(sizeof counter)) {
            byte = static_cast<std::uint8_t>(byte ^ (counter & byte_mask));
            counter >>= byte_bits;
        }
    }
    const auto length = lies(Lie::short_output) ? short_output_size : vault::hardware_secret_size;
    std::ranges::copy(std::span(output).first(length), out.begin());
    return length;
}

}
