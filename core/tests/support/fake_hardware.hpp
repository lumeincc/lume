// SPDX-FileCopyrightText: 2026 LUME Inc.
// SPDX-License-Identifier: AGPL-3.0-only

#pragma once

#include "lume/crypto/bytes.hpp"
#include "lume/vault/hardware.hpp"
#include "lume/wire/structures.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <set>
#include <span>
#include <vector>

namespace lume::test {

inline constexpr std::uint32_t fake_lockout_after = 32;

struct FakeKey {
    vault::KeyName name;
    crypto::Bytes secret;
    crypto::Bytes authorisation;

    friend bool operator==(const FakeKey&, const FakeKey&) = default;
};

struct FakeTpm {
    std::uint32_t lockout_after = fake_lockout_after;
    std::uint32_t failures = 0;
    std::uint64_t attempts = 0;

    friend bool operator==(const FakeTpm&, const FakeTpm&) = default;
};

struct FakeDevice {
    std::vector<FakeKey> keys;
    FakeTpm tpm;
    bool locked = false;

    friend bool operator==(const FakeDevice&, const FakeDevice&) = default;
};

enum class FakePlatform : std::uint8_t {
    android = 1,
    windows = 2,
    plain = 3,
};

enum class FakeCall : std::uint8_t {
    keys = 1,
    create = 2,
    evaluate = 3,
    erase = 4,
};

enum class Lie : std::uint8_t {
    short_output = 1,
    zero_output = 2,
    unstable_output = 3,
    point_prefix = 4,
    duplicate_point = 5,
    overwrite = 6,
    too_many_keys = 7,
    malformed_name = 8,
    other_name = 9,
    other_secret = 10,
    kept_on_erase = 11,
};

struct FakeCalls {
    std::uint64_t keys = 0;
    std::uint64_t create = 0;
    std::uint64_t evaluate = 0;
    std::uint64_t erase = 0;
};

struct Fault {
    std::uint64_t call = 1;
    vault::HardwareError error = vault::HardwareError::failure;
    std::optional<FakeCall> only;
    bool dead = false;
};

class FakeHardware final : public vault::Hardware {
public:
    explicit FakeHardware(FakePlatform platform, FakeDevice device = {});

    [[nodiscard]] wire::HardwareMode offered() noexcept override;
    [[nodiscard]] vault::HardwareResult<std::size_t> keys(
        std::span<vault::KeyName, vault::key_inventory_bound> out) noexcept override;
    [[nodiscard]] vault::HardwareResult<vault::KeyName> create(
        const vault::KeyName& requested, crypto::ByteView secret) noexcept override;
    [[nodiscard]] vault::HardwareResult<std::size_t> evaluate(const vault::KeyName& key, crypto::ByteView input,
        std::span<std::uint8_t, vault::hardware_secret_size> output) noexcept override;
    [[nodiscard]] vault::HardwareResult<void> erase(const vault::KeyName& key) noexcept override;

    [[nodiscard]] const FakeDevice& device() const noexcept;
    [[nodiscard]] FakeDevice& device() noexcept;
    void restore(FakeDevice device);
    [[nodiscard]] std::vector<vault::KeyName> names() const;
    [[nodiscard]] bool holds(const vault::KeyName& name) const noexcept;

    void offer(wire::HardwareMode mode) noexcept;
    void derive_secrets(crypto::ByteView seed);
    void inject(const Fault& fault);
    void lie(Lie lie);
    void list_instead(std::vector<vault::KeyName> names);
    void halt_after(std::uint64_t operation) noexcept;
    void heal() noexcept;

    [[nodiscard]] std::uint64_t calls() const noexcept;
    [[nodiscard]] std::uint64_t calls(FakeCall call) const noexcept;

private:
    [[nodiscard]] std::optional<vault::HardwareError> enter(FakeCall call);
    [[nodiscard]] bool lies(Lie lie) const noexcept;
    [[nodiscard]] bool implements(wire::HardwareMode mode) const noexcept;
    [[nodiscard]] std::vector<FakeKey>::iterator find(const vault::KeyName& name) noexcept;
    [[nodiscard]] vault::KeyName reported(vault::KeyName name) const noexcept;
    [[nodiscard]] vault::HardwareResult<vault::KeyName> create_tpm(const vault::KeyName& requested, crypto::ByteView secret);
    [[nodiscard]] vault::HardwareResult<vault::KeyName> create_rotating(
        const vault::KeyName& requested, crypto::ByteView secret);
    [[nodiscard]] crypto::Bytes fresh_secret(const vault::KeyName& name) const;
    [[nodiscard]] vault::HardwareResult<crypto::Bytes> output_of(const FakeKey& key, crypto::ByteView input);
    [[nodiscard]] std::size_t written(crypto::Bytes output, std::span<std::uint8_t, vault::hardware_secret_size> out);

    std::vector<wire::HardwareMode> modes_;
    wire::HardwareMode offered_ = wire::HardwareMode::software;
    FakeDevice device_;
    std::vector<Fault> faults_;
    std::set<Lie> lies_;
    std::optional<std::vector<vault::KeyName>> listing_;
    std::optional<std::uint64_t> halt_;
    std::optional<crypto::Bytes> derivation_;
    std::uint64_t calls_ = 0;
    FakeCalls counts_;
    std::uint64_t evaluations_ = 0;
};

}
