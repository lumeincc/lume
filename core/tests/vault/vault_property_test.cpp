// SPDX-FileCopyrightText: 2026 LUME Inc.
// SPDX-License-Identifier: AGPL-3.0-only

#include "lume/vault/vault.hpp"

#include "lume/crypto/bytes.hpp"
#include "lume/wire/structures.hpp"
#include "support/memory_vfs.hpp"
#include "support/mutate.hpp"
#include "support/properties.hpp"
#include "support/store_fixture.hpp"
#include "support/vault_fixture.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace lume::vault {
namespace {

using crypto::Bytes;
using test::first_passphrase;
using test::must;
using test::Rig;
using test::second_passphrase;

constexpr std::array<RecordType, 3> record_types{1, 2, 3};
constexpr std::size_t id_pool = 6;
constexpr std::size_t step_bound = 12;
constexpr std::size_t batch_bound = 6;
constexpr std::size_t small_payload = 600;
constexpr std::size_t large_payload = 20000;
constexpr std::array<Error, 6> damage_errors{
    Error::integrity, Error::wrong_passphrase, Error::rollback, Error::no_vault, Error::unsupported_version, Error::wiped};

enum class Action : std::uint8_t {
    put = 1,
    remove = 2,
    batch = 3,
    relock = 4,
    rekey = 5,
};

using Key = test::RecordKey;

Key any_key()
{
    const auto type = *rc::gen::elementOf(record_types);
    const auto index = *rc::gen::inRange<std::size_t>(0, id_pool);
    return {type, test::bytes_of("id-" + std::to_string(index))};
}

Bytes any_payload()
{
    const bool large = *rc::gen::inRange(0, 8) == 0;
    const auto size = *rc::gen::inRange<std::size_t>(0, large ? large_payload : small_payload);
    return test::random_bytes_of(size);
}

struct Planned {
    Key key;
    std::optional<Bytes> payload;
};

std::vector<Planned> any_batch()
{
    const auto count = *rc::gen::inRange<std::size_t>(1, batch_bound + 1);
    std::vector<Planned> planned;
    std::set<Key, test::RecordOrder> used;
    for (std::size_t index = 0; index < count; ++index) {
        auto key = any_key();
        if (!used.insert(key).second) {
            continue;
        }
        const bool removal = *rc::gen::inRange(0, 3) == 0;
        planned.push_back(Planned{.key = std::move(key), .payload = removal ? std::nullopt : std::optional<Bytes>(any_payload())});
    }
    return planned;
}

void apply(test::Contents& model, const std::vector<Planned>& planned)
{
    for (const auto& change : planned) {
        if (change.payload) {
            model.insert_or_assign(change.key, *change.payload);
        } else {
            model.erase(change.key);
        }
    }
}

std::vector<Change> changes_of(const std::vector<Planned>& planned)
{
    std::vector<Change> changes;
    changes.reserve(planned.size());
    for (const auto& change : planned) {
        changes.push_back(Change{.type = change.key.first,
            .id = change.key.second,
            .payload = change.payload ? std::optional<crypto::ByteView>(*change.payload) : std::nullopt});
    }
    return changes;
}

class Session {
public:
    explicit Session(Rig& rig)
        : rig_(&rig)
        , vault_(must(rig.create()))
    {
    }

    void step(Action action)
    {
        switch (action) {
        case Action::put: {
            const auto key = any_key();
            const auto payload = any_payload();
            RC_ASSERT(vault().put(key.first, key.second, payload).has_value());
            model_.insert_or_assign(key, payload);
            return;
        }
        case Action::remove: {
            const auto key = any_key();
            RC_ASSERT(vault().remove(key.first, key.second).has_value());
            model_.erase(key);
            return;
        }
        case Action::batch: {
            const auto planned = any_batch();
            RC_ASSERT(vault().write(changes_of(planned)).has_value());
            apply(model_, planned);
            return;
        }
        case Action::relock:
            relock();
            return;
        case Action::rekey:
            break;
        }
        const auto next = passphrase_ == first_passphrase ? second_passphrase : first_passphrase;
        RC_ASSERT(vault().change_passphrase(passphrase_, next).has_value());
        passphrase_ = next;
    }

    void relock()
    {
        const auto epoch = vault().epoch();
        vault().lock();
        auto reopened = rig_->unlock(passphrase_);
        RC_ASSERT(reopened.has_value());
        vault_ = std::move(*reopened);
        RC_ASSERT(vault().status() == Status::open);
        RC_ASSERT(vault().epoch() == epoch + 1);
    }

    void expect_model()
    {
        RC_ASSERT(test::contents_of(vault(), record_types) == model_);
    }

    void expect_only_current_passphrase()
    {
        vault().lock();
        const auto other = passphrase_ == first_passphrase ? second_passphrase : first_passphrase;
        const auto refused = rig_->unlock(other);
        RC_ASSERT(!refused.has_value());
        RC_ASSERT(refused.error() == Error::wrong_passphrase);
        relock_from_closed();
        expect_model();
    }

private:
    Vault& vault()
    {
        if (!vault_) {
            throw std::runtime_error("the session has no vault");
        }
        return *vault_;
    }

    void relock_from_closed()
    {
        auto reopened = rig_->unlock(passphrase_);
        RC_ASSERT(reopened.has_value());
        vault_ = std::move(*reopened);
    }

    Rig* rig_;
    std::optional<Vault> vault_;
    test::Contents model_;
    std::string_view passphrase_ = first_passphrase;
};

RC_GTEST_PROP(VaultModelProperties, AgreesWithAMapThroughWritesLocksAndPassphraseChanges, ())
{
    Rig rig(*rc::gen::elementOf(test::vault_modes));
    Session session(rig);
    const auto steps = *rc::gen::inRange<std::size_t>(1, step_bound + 1);
    for (std::size_t index = 0; index < steps; ++index) {
        session.step(*rc::gen::element(Action::put, Action::put, Action::remove, Action::batch, Action::relock, Action::rekey));
        session.expect_model();
    }
    session.expect_only_current_passphrase();
}

test::Contents any_contents()
{
    test::Contents contents;
    const auto count = *rc::gen::inRange<std::size_t>(0, batch_bound + 1);
    for (std::size_t index = 0; index < count; ++index) {
        contents.insert_or_assign(any_key(), any_payload());
    }
    return contents;
}

std::vector<Change> puts_of(const test::Contents& contents)
{
    std::vector<Change> changes;
    changes.reserve(contents.size());
    for (const auto& [key, payload] : contents) {
        changes.push_back(Change{.type = key.first, .id = key.second, .payload = crypto::ByteView(payload)});
    }
    return changes;
}

std::vector<Bytes> ids_of(const test::Contents& contents, RecordType type)
{
    std::vector<Bytes> ids;
    for (const auto& [key, payload] : contents) {
        if (key.first == type) {
            ids.push_back(key.second);
        }
    }
    return ids;
}

void expect_model_or_damage(Vault& vault, const test::Contents& model)
{
    for (const auto type : record_types) {
        const auto listed = vault.list(type);
        RC_ASSERT(listed.has_value());
        std::vector<Bytes> ids;
        for (std::size_t index = 0; index < listed->size(); ++index) {
            const auto id = listed->at(index);
            ids.emplace_back(id.begin(), id.end());
        }
        RC_ASSERT(ids == ids_of(model, type));
    }
    for (const auto& [key, payload] : model) {
        const auto read = vault.get(key.first, key.second);
        if (!read) {
            RC_ASSERT(read.error() == Error::integrity);
            RC_ASSERT(vault.status() == Status::integrity);
            return;
        }
        const auto& found = *read;
        RC_ASSERT(found.has_value());
        if (found) {
            RC_ASSERT(test::copy_of(*found) == payload);
        }
    }
    RC_ASSERT(vault.status() == Status::open);
}

RC_GTEST_PROP(VaultDamageProperties, AnyFlippedByteGivesAnAllowedErrorDamageOrTheStoredContent, ())
{
    Rig rig(*rc::gen::elementOf(test::vault_modes));
    const auto model = any_contents();
    {
        const auto initial = puts_of(model);
        auto vault = must(rig.create(initial));
        vault.lock();
    }
    must(rig.unlock()).lock();
    const auto path = rig.place().path();
    auto file = test::memory_vfs::content(path).value_or(Bytes{});
    RC_ASSERT(!file.empty());
    RC_ASSERT(test::log_is_empty(rig.place()));
    const auto position = *rc::gen::inRange<std::size_t>(0, file.size());
    const auto mask = *rc::gen::inRange<int>(1, 256);
    file.at(position) = static_cast<std::uint8_t>(file.at(position) ^ mask);
    test::memory_vfs::put(path, file);
    auto vault = rig.unlock();
    if (!vault) {
        RC_ASSERT(std::ranges::contains(damage_errors, vault.error()));
        return;
    }
    if (vault->status() == Status::integrity) {
        bool marked = false;
        const auto salvaged = vault->salvage([&marked](const Salvaged& record) { marked = marked || record.verified; });
        const bool whole_or_damaged = salvaged.has_value() || salvaged.error() == Error::integrity;
        RC_ASSERT(whole_or_damaged);
        RC_ASSERT(!marked);
        return;
    }
    RC_ASSERT(vault->status() == Status::open);
    expect_model_or_damage(*vault, model);
}

}
}
