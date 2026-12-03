// SPDX-FileCopyrightText: 2026 LUME Inc.
// SPDX-License-Identifier: AGPL-3.0-only

#include "lume/vault/vault.hpp"

#include "lume/crypto/bytes.hpp"
#include "lume/wire/structures.hpp"
#include "support/fake_hardware.hpp"
#include "support/store_fixture.hpp"
#include "support/vault_fixture.hpp"
#include "vault/vault_internal.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <iomanip>
#include <iostream>
#include <string>
#include <vector>

namespace lume::vault {
namespace {

using crypto::Bytes;
using test::first_passphrase;
using test::must;

constexpr std::array<RecordType, 4> bench_types{1, 2, 3, 4};
constexpr std::array<std::size_t, 3> sizes{10000, 50000, 100000};
constexpr std::size_t payload_size = 100;
constexpr std::size_t repeats = 3;
constexpr double milliseconds_per_second = 1000.0;
constexpr double bytes_per_mebibyte = 1024.0 * 1024.0;

using Clock = std::chrono::steady_clock;

double milliseconds_since(Clock::time_point start)
{
    return std::chrono::duration<double>(Clock::now() - start).count() * milliseconds_per_second;
}

double median_of(std::vector<double> samples)
{
    std::ranges::sort(samples);
    return samples.at(samples.size() / 2);
}

class Bench {
public:
    Bench()
        : place_(test::Backing::os)
        , hardware_(test::FakePlatform::android)
        , environment_{.vfs = nullptr, .derive = detail::derive_quickly}
        , payload_(test::payload_of(7, payload_size))
    {
        must(detail::Flows::create(place_.path(), hardware_, Platform::android, first_passphrase, Protection::hardware, {}, environment_))
            .lock();
    }

    void grow_to(std::size_t records)
    {
        auto vault = unlock();
        while (written_ < records) {
            const auto count = std::min(changes_bound, records - written_);
            std::vector<Bytes> ids;
            ids.reserve(count);
            for (std::size_t index = 0; index < count; ++index) {
                ids.push_back(test::bytes_of("record-" + std::to_string(written_ + index)));
            }
            std::vector<Change> changes;
            changes.reserve(count);
            for (std::size_t index = 0; index < count; ++index) {
                changes.push_back(Change{.type = bench_types.at((written_ + index) % bench_types.size()),
                    .id = ids.at(index),
                    .payload = crypto::ByteView(payload_)});
            }
            must(vault.write(changes));
            written_ += count;
        }
    }

    void measure()
    {
        std::vector<double> unlocks;
        std::vector<double> lists;
        std::vector<double> every_list;
        for (std::size_t round = 0; round < repeats; ++round) {
            const auto opened_at = Clock::now();
            auto vault = unlock();
            unlocks.push_back(milliseconds_since(opened_at));
            const auto listed_at = Clock::now();
            const auto ids = must(vault.list(bench_types.front()));
            lists.push_back(milliseconds_since(listed_at));
            EXPECT_EQ(ids.size(), (written_ + bench_types.size() - 1) / bench_types.size());
            const auto all_at = Clock::now();
            std::size_t total = 0;
            for (const auto type : bench_types) {
                total += must(vault.list(type)).size();
            }
            every_list.push_back(milliseconds_since(all_at));
            EXPECT_EQ(total, written_);
        }
        const auto file = static_cast<double>(std::filesystem::file_size(place_.path())) / bytes_per_mebibyte;
        std::cout << std::fixed << std::setprecision(1) << "VaultBench " << written_ << " records: file " << file
                  << " MiB; unlock and verification " << median_of(unlocks) << " ms (median of " << repeats
                  << "); list of one type (" << written_ / bench_types.size() << " ids) " << median_of(lists)
                  << " ms; list of every type " << median_of(every_list) << " ms\n";
    }

private:
    [[nodiscard]] Vault unlock()
    {
        return must(detail::Flows::unlock(place_.path(), hardware_, Platform::android, first_passphrase, environment_));
    }

    test::Place place_;
    test::FakeHardware hardware_;
    detail::Environment environment_;
    Bytes payload_;
    std::size_t written_ = 0;
};

TEST(VaultBench, DISABLED_VerifiesAndListsTenFiftyAndAHundredThousandRecords)
{
    Bench bench;
    for (const auto records : sizes) {
        bench.grow_to(records);
        bench.measure();
    }
}

}
}
