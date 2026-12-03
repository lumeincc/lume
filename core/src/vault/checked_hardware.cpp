// SPDX-FileCopyrightText: 2026 LUME Inc.
// SPDX-License-Identifier: AGPL-3.0-only

#include "vault/checked_hardware.hpp"

#include "crypto/backend.hpp"
#include "lume/crypto/bytes.hpp"
#include "lume/crypto/secret_bytes.hpp"
#include "lume/vault/hardware.hpp"
#include "lume/vault/vault.hpp"
#include "lume/wire/structures.hpp"
#include "vault/keys.hpp"

#include <algorithm>
#include <cstddef>
#include <expected>
#include <iterator>
#include <optional>
#include <span>

namespace lume::vault {
namespace {

bool is_tpm(wire::HardwareMode mode) noexcept
{
    return mode == wire::HardwareMode::tpm;
}

std::size_t secret_size_of(wire::HardwareMode mode) noexcept
{
    return mode == wire::HardwareMode::keystore ? 0 : hardware_secret_size;
}

std::size_t input_size_of(wire::HardwareMode mode) noexcept
{
    return mode == wire::HardwareMode::software ? 0 : hardware_secret_size;
}

bool collide(const KeyName& first, const KeyName& second) noexcept
{
    if (first.point.has_value() && second.point.has_value() && *first.point == *second.point) {
        return true;
    }
    return rotates(first.mode) && first.mode == second.mode && first.epoch == second.epoch;
}

bool requestable(const KeyName& name) noexcept
{
    const bool known = rotates(name.mode) || is_tpm(name.mode);
    return known && name.epoch >= first_epoch && !name.point.has_value();
}

bool created_as_requested(const KeyName& requested, const KeyName& created, const Inventory& before) noexcept
{
    if (!is_tpm(requested.mode)) {
        return created == requested;
    }
    if (created.mode != requested.mode || created.epoch != requested.epoch || !created.point.has_value()) {
        return false;
    }
    return created.point->front() == wire::tpm_point_uncompressed && !before.holds(*created.point);
}

void abandon(Hardware& hardware, const KeyName& key) noexcept
{
    [[maybe_unused]] const auto erased = erase_key(hardware, key);
}

Error while_confirming(Error error) noexcept
{
    if (error == Error::hardware_unavailable || error == Error::hardware_lockout) {
        return error;
    }
    return Error::hardware_failure;
}

Result<HardwareKey> confirmed(Hardware& hardware, const KeyName& name, crypto::ByteView secret, crypto::ByteView input)
{
    const auto first = evaluate_key(hardware, name, input);
    if (!first) {
        return std::unexpected(while_confirming(first.error()));
    }
    const auto second = evaluate_key(hardware, name, input);
    if (!second) {
        return std::unexpected(while_confirming(second.error()));
    }
    if (!first->equals(second->view())) {
        return std::unexpected(Error::hardware_failure);
    }
    if (name.mode == wire::HardwareMode::software && !first->equals(secret)) {
        return std::unexpected(Error::hardware_failure);
    }
    return hardware_key(name, first->view());
}

}

std::span<const KeyName> Inventory::keys() const noexcept
{
    return std::span(keys_).first(size_);
}

bool Inventory::empty() const noexcept
{
    return size_ == 0;
}

bool Inventory::lists(const KeyName& name) const noexcept
{
    const auto listed = keys();
    return std::ranges::find(listed, name) != listed.end();
}

bool Inventory::holds(const TpmPoint& point) const noexcept
{
    return std::ranges::any_of(keys(), [&point](const KeyName& key) { return key.point == point; });
}

std::optional<KeyName> Inventory::named_by(const wire::VaultHeader& header) const noexcept
{
    const auto listed = keys();
    const auto found = std::ranges::find_if(listed, [&header](const KeyName& key) { return names(header, key); });
    if (found == listed.end()) {
        return std::nullopt;
    }
    return *found;
}

Inventory Inventory::without(const KeyName& name) const noexcept
{
    Inventory left;
    left.size_ = static_cast<std::size_t>(std::ranges::distance(left.keys_.begin(),
        std::ranges::copy_if(keys(), left.keys_.begin(), [&name](const KeyName& key) { return key != name; }).out));
    return left;
}

Error hardware_error(HardwareCall call, wire::HardwareMode mode, HardwareError error) noexcept
{
    const bool tpm_call = is_tpm(mode) && call != HardwareCall::keys;
    switch (error) {
    case HardwareError::key_missing:
        return call == HardwareCall::keys ? Error::hardware_failure : Error::hardware_key_missing;
    case HardwareError::authorisation_failed:
        return tpm_call && call == HardwareCall::evaluate ? Error::wrong_passphrase : Error::hardware_failure;
    case HardwareError::lockout:
        return tpm_call ? Error::hardware_lockout : Error::hardware_failure;
    case HardwareError::unavailable:
        return Error::hardware_unavailable;
    case HardwareError::unsupported:
        return call == HardwareCall::create ? Error::hardware_unsupported : Error::hardware_failure;
    case HardwareError::mismatch:
        return tpm_call && call == HardwareCall::evaluate ? Error::integrity : Error::hardware_failure;
    case HardwareError::exists:
    case HardwareError::failure:
        return Error::hardware_failure;
    }
    return Error::hardware_failure;
}

Result<wire::HardwareMode> offered_hardware(Hardware& hardware) noexcept
{
    const auto mode = hardware.offered();
    if (mode == wire::HardwareMode::keystore || mode == wire::HardwareMode::tpm) {
        return mode;
    }
    return std::unexpected(Error::hardware_unsupported);
}

Result<Inventory> list_keys(Hardware& hardware) noexcept
{
    Inventory listed;
    const auto count = hardware.keys(listed.keys_);
    if (!count) {
        return std::unexpected(hardware_error(HardwareCall::keys, wire::HardwareMode::software, count.error()));
    }
    if (*count > key_inventory_bound) {
        return std::unexpected(Error::hardware_failure);
    }
    listed.size_ = *count;
    std::ranges::fill(std::span(listed.keys_).subspan(listed.size_), KeyName{});
    const auto keys = listed.keys();
    for (auto current = keys.begin(); current != keys.end(); ++current) {
        const auto collides = [&current](const KeyName& earlier) { return collide(earlier, *current); };
        if (!well_formed(*current) || std::ranges::any_of(keys.begin(), current, collides)) {
            return std::unexpected(Error::hardware_failure);
        }
    }
    return listed;
}

Result<KeyName> create_key(Hardware& hardware, const KeyName& requested, crypto::ByteView secret, const Inventory& before) noexcept
{
    if (!requestable(requested) || secret.size() != secret_size_of(requested.mode)) {
        return std::unexpected(Error::invalid_parameters);
    }
    if (rotates(requested.mode) && before.lists(requested)) {
        return std::unexpected(Error::hardware_failure);
    }
    const auto created = hardware.create(requested, secret);
    if (!created) {
        return std::unexpected(hardware_error(HardwareCall::create, requested.mode, created.error()));
    }
    if (!created_as_requested(requested, *created, before)) {
        if (rotates(requested.mode)) {
            abandon(hardware, requested);
        }
        return std::unexpected(Error::hardware_failure);
    }
    return *created;
}

Result<crypto::SecretBytes> evaluate_key(Hardware& hardware, const KeyName& key, crypto::ByteView input)
{
    if (!well_formed(key) || input.size() != input_size_of(key.mode)) {
        return std::unexpected(Error::invalid_parameters);
    }
    crypto::SecretBytes output(hardware_secret_size);
    const auto written = hardware.evaluate(key, input, output.writable().first<hardware_secret_size>());
    if (!written) {
        return std::unexpected(hardware_error(HardwareCall::evaluate, key.mode, written.error()));
    }
    if (*written != hardware_secret_size || crypto::detail::is_zero(output.view())) {
        return std::unexpected(Error::hardware_failure);
    }
    return output;
}

Result<void> erase_key(Hardware& hardware, const KeyName& key) noexcept
{
    if (!well_formed(key)) {
        return std::unexpected(Error::invalid_parameters);
    }
    const auto erased = hardware.erase(key);
    if (erased || erased.error() == HardwareError::key_missing) {
        return {};
    }
    return std::unexpected(hardware_error(HardwareCall::erase, key.mode, erased.error()));
}

Result<HardwareKey> establish_key(Hardware& hardware, const KeyName& requested, crypto::ByteView secret,
    crypto::ByteView input, const Inventory& before)
{
    if (!requestable(requested) || input.size() != input_size_of(requested.mode)) {
        return std::unexpected(Error::invalid_parameters);
    }
    const auto created = create_key(hardware, requested, secret, before);
    if (!created) {
        return std::unexpected(created.error());
    }
    try {
        auto key = confirmed(hardware, *created, secret, input);
        if (!key) {
            abandon(hardware, *created);
        }
        return key;
    } catch (...) {
        abandon(hardware, *created);
        throw;
    }
}

}
