// SPDX-FileCopyrightText: 2026 LUME Inc.
// SPDX-License-Identifier: AGPL-3.0-only

#include "lume/vault/vault.hpp"

#include "crypto/backend.hpp"
#include "lume/crypto/bytes.hpp"
#include "lume/crypto/library.hpp"
#include "lume/crypto/random.hpp"
#include "lume/crypto/secret_bytes.hpp"
#include "lume/vault/hardware.hpp"
#include "lume/wire/structures.hpp"
#include "vault/checked_hardware.hpp"
#include "vault/classify.hpp"
#include "vault/index.hpp"
#include "vault/keys.hpp"
#include "vault/records.hpp"
#include "vault/store.hpp"
#include "vault/vault_internal.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <iterator>
#include <limits>
#include <memory>
#include <optional>
#include <ranges>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace lume::vault {
namespace {

using crypto::SecretBytes;

constexpr std::uint64_t last_epoch = std::numeric_limits<std::uint64_t>::max();
constexpr std::size_t ids_bound = std::numeric_limits<std::uint32_t>::max();

struct KeyRequest {
    KeyName name;
    SecretBytes secret;
    SecretBytes input;
};

class Provisional {
public:
    Provisional(Hardware& hardware, std::optional<KeyName> name) noexcept
        : hardware_(&hardware)
        , name_(name)
    {
    }

    Provisional(const Provisional&) = delete;
    Provisional& operator=(const Provisional&) = delete;
    Provisional(Provisional&&) = delete;
    Provisional& operator=(Provisional&&) = delete;

    ~Provisional()
    {
        if (name_) {
            [[maybe_unused]] const auto erased = erase_key(*hardware_, *name_);
        }
    }

    void keep() noexcept
    {
        name_.reset();
    }

private:
    Hardware* hardware_;
    std::optional<KeyName> name_;
};

class WipedId {
public:
    explicit WipedId(crypto::Bytes& id) noexcept
        : id_(&id)
    {
    }

    WipedId(const WipedId&) = delete;
    WipedId& operator=(const WipedId&) = delete;
    WipedId(WipedId&&) = delete;
    WipedId& operator=(WipedId&&) = delete;

    ~WipedId()
    {
        crypto::detail::wipe(*id_);
    }

private:
    crypto::Bytes* id_;
};

detail::Environment standard_environment()
{
    return detail::Environment{.vfs = nullptr, .derive = derive_passphrase_key};
}

Result<Limits> started(Platform platform)
{
    if (!crypto::initialise()) {
        return std::unexpected(Error::library_failure);
    }
    const auto limits = limits_of(platform);
    if (!limits) {
        return std::unexpected(Error::invalid_parameters);
    }
    return *limits;
}

Cost cost_of(const wire::VaultHeader& header) noexcept
{
    return Cost{.ops = header.ops, .mem = header.mem};
}

Nonce leading_nonce(crypto::ByteView box) noexcept
{
    Nonce nonce{};
    std::ranges::copy(box.first(nonce.size()), nonce.begin());
    return nonce;
}

bool same_id(crypto::ByteView first, crypto::ByteView second) noexcept
{
    return first.size() == second.size() && std::ranges::mismatch(first, second).in1 == first.end();
}

Result<void> validated(std::span<const Change> changes)
{
    if (changes.size() > changes_bound) {
        return std::unexpected(Error::invalid_parameters);
    }
    std::size_t total = 0;
    std::vector<Index::KeyView> keys;
    keys.reserve(changes.size());
    for (const auto& change : changes) {
        if (change.type == 0 || change.id.size() > record_id_bound) {
            return std::unexpected(Error::invalid_parameters);
        }
        if (change.payload && change.payload->size() > payload_bound) {
            return std::unexpected(Error::record_too_large);
        }
        total += change.payload ? change.payload->size() : 0;
        keys.push_back(Index::KeyView{.type = change.type, .id = change.id});
    }
    if (total > batch_payload_bound) {
        return std::unexpected(Error::invalid_parameters);
    }
    std::ranges::sort(keys, Index::Order{});
    const auto same = [](const Index::KeyView& first, const Index::KeyView& second) {
        return first.type == second.type && same_id(first.id, second.id);
    };
    if (std::ranges::adjacent_find(keys, same) != keys.end()) {
        return std::unexpected(Error::invalid_parameters);
    }
    return {};
}

Result<void> validated_initial(std::span<const Change> initial)
{
    if (const auto valid = validated(initial); !valid) {
        return valid;
    }
    std::array<bool, record_type_count> used{};
    std::size_t types = 0;
    for (const auto& change : initial) {
        if (change.payload && !used.at(change.type)) {
            used.at(change.type) = true;
            ++types;
        }
    }
    if (types > live_types_bound) {
        return std::unexpected(Error::invalid_parameters);
    }
    return {};
}

Result<wire::HardwareMode> chosen_mode(Hardware& hardware, Protection protection) noexcept
{
    switch (protection) {
    case Protection::hardware:
        return offered_hardware(hardware);
    case Protection::software_confirmed:
        return wire::HardwareMode::software;
    }
    return std::unexpected(Error::invalid_parameters);
}

Result<wire::VaultHeader> stored_header(const Store& store, const Limits& limits)
{
    auto header = wire::decode(store.opened().header, wire::read_vault_header);
    if (!header || !well_formed(*header) || !within_bounds(cost_of(*header), limits.ceiling)) {
        return std::unexpected(Error::integrity);
    }
    return *header;
}

Error refusal_of(Verdict verdict) noexcept
{
    switch (verdict) {
    case Verdict::rollback:
        return Error::rollback;
    case Verdict::missing:
        return Error::hardware_key_missing;
    case Verdict::proceed:
    case Verdict::integrity:
        break;
    }
    return Error::integrity;
}

Result<KeyName> key_to_open(const wire::VaultHeader& header, const Inventory& inventory)
{
    const auto verdict = classify(header, inventory.keys());
    if (verdict != Verdict::proceed) {
        return std::unexpected(refusal_of(verdict));
    }
    const auto named = inventory.named_by(header);
    if (!named) {
        return std::unexpected(Error::integrity);
    }
    return *named;
}

Result<PassphraseKey> derived(const detail::Environment& environment, std::string_view passphrase, const Salt& salt,
    Cost cost, Platform platform)
{
    if (environment.derive) {
        return environment.derive(passphrase, salt, cost, platform);
    }
    return derive_passphrase_key(passphrase, salt, cost, platform);
}

Result<HardwareKey> evaluated(Hardware& hardware, const KeyName& name, const PassphraseKey& passphrase_key)
{
    const auto input = hardware_input(passphrase_key, name.mode);
    if (!input) {
        return std::unexpected(input.error());
    }
    const auto output = evaluate_key(hardware, name, input->view());
    if (!output) {
        return std::unexpected(output.error());
    }
    return hardware_key(name, output->view());
}

Result<KeyRequest> request_for(wire::HardwareMode mode, std::uint64_t epoch, const PassphraseKey& passphrase_key)
{
    auto input = hardware_input(passphrase_key, mode);
    if (!input) {
        return std::unexpected(input.error());
    }
    KeyRequest request{.name = KeyName{.mode = mode, .epoch = epoch, .point = std::nullopt}, .secret = {}, .input = {}};
    if (mode == wire::HardwareMode::tpm) {
        request.secret = input->clone();
    }
    if (mode == wire::HardwareMode::software) {
        request.secret = crypto::random_secret(hardware_secret_size);
    }
    request.input = std::move(*input);
    return request;
}

Result<HardwareKey> established(Hardware& hardware, const KeyRequest& request, const Inventory& before)
{
    return establish_key(hardware, request.name, request.secret.view(), request.input.view(), before);
}

Result<HardwareKey> renewed(Result<HardwareKey> key)
{
    if (!key && key.error() == Error::hardware_unsupported) {
        return std::unexpected(Error::hardware_failure);
    }
    return key;
}

Result<HardwareKey> fresh_key(
    Hardware& hardware, const Inventory& inventory, const wire::VaultHeader& header, const PassphraseKey& passphrase_key)
{
    const auto request = request_for(header.hw_mode, header.epoch + 1, passphrase_key);
    if (!request) {
        return std::unexpected(request.error());
    }
    if (!rotates(header.hw_mode)) {
        return renewed(established(hardware, *request, inventory));
    }
    if (inventory.lists(request->name)) {
        if (const auto erased = erase_key(hardware, request->name); !erased) {
            return std::unexpected(erased.error());
        }
    }
    return renewed(established(hardware, *request, inventory.without(request->name)));
}

void erase_listed(Hardware& hardware, const Inventory& inventory) noexcept
{
    for (const auto& key : inventory.keys()) {
        [[maybe_unused]] const auto erased = erase_key(hardware, key);
    }
}

Result<Inventory> cleared(Hardware& hardware) noexcept
{
    const auto listed = list_keys(hardware);
    if (!listed) {
        return std::unexpected(listed.error());
    }
    erase_listed(hardware, *listed);
    const auto left = list_keys(hardware);
    if (!left) {
        return std::unexpected(left.error());
    }
    if (!left->empty()) {
        return std::unexpected(Error::hardware_failure);
    }
    return *left;
}

void prune(Hardware& hardware, const wire::VaultHeader& header) noexcept
{
    const auto listed = list_keys(hardware);
    if (!listed) {
        return;
    }
    for (const auto& key : listed->keys()) {
        if (!names(header, key)) {
            [[maybe_unused]] const auto erased = erase_key(hardware, key);
        }
    }
}

Result<void> settled(const CommitResult& result) noexcept
{
    switch (result.outcome) {
    case Outcome::committed:
        return {};
    case Outcome::mismatch:
        return std::unexpected(Error::integrity);
    case Outcome::rolled_back:
    case Outcome::unknown:
        break;
    }
    return std::unexpected(result.error);
}

bool keeps_new_key(const CommitResult& result) noexcept
{
    return result.outcome == Outcome::committed || result.outcome == Outcome::unknown;
}

std::uint64_t counted(const wire::Manifest& manifest) noexcept
{
    std::uint64_t total = 0;
    for (const auto& entry : manifest.types) {
        total += entry.count;
    }
    return total;
}

Result<void> admitted(Index& index, std::uint64_t bound, const Keys& keys, const TermHasher& hasher, const ScannedRow& row,
    SecretBytes& scratch)
{
    if (index.records() >= bound) {
        return std::unexpected(Error::integrity);
    }
    auto located = open_address(keys, row.slot, row.address, scratch);
    if (!located) {
        return std::unexpected(Error::integrity);
    }
    const WipedId wiped(located->address.id);
    const auto term = hasher.term(located->address, located->nonce);
    if (!term) {
        return std::unexpected(Error::integrity);
    }
    return index.admit(*located, row.slot, leading_nonce(row.address), *term);
}

Result<void> verified(Store& store, const OpenedHeader& opened, const TermHasher& hasher, const wire::Manifest& manifest,
    Index& index, SecretBytes& scratch)
{
    const auto bound = counted(manifest);
    if (const auto begun = store.begin_scan(); !begun) {
        return std::unexpected(begun.error());
    }
    for (;;) {
        const auto row = store.next_row();
        if (!row) {
            return std::unexpected(row.error());
        }
        if (!*row) {
            break;
        }
        if (const auto taken = admitted(index, bound, opened.keys(), hasher, **row, scratch); !taken) {
            return std::unexpected(taken.error());
        }
    }
    if (!index.matches(manifest)) {
        return std::unexpected(Error::integrity);
    }
    return {};
}

Result<crypto::Bytes> resealed_manifest(const OpenedHeader& opened, const Index& index)
{
    const auto manifest = index.manifest(opened.header().epoch);
    if (!manifest) {
        return std::unexpected(manifest.error());
    }
    return seal_manifest(opened, manifest->types);
}

CommitResult swapped(Store& store, const OpenedHeader& next, crypto::ByteView manifest)
{
    const crypto::Bytes old_header = store.opened().header;
    const crypto::Bytes old_manifest = store.opened().manifest;
    const auto new_header = wire::encode(next.header());
    return store.commit({}, Swap{.old_header = old_header, .new_header = new_header}, old_manifest, manifest);
}

Result<void> zeroed(std::string_view path, const char* vfs)
{
    auto store = Store::open_existing(path, vfs);
    if (!store) {
        const auto error = store.error();
        if (error == Error::busy || error == Error::invalid_parameters) {
            return std::unexpected(error);
        }
        return {};
    }
    if (store->mark_wiped().outcome == Outcome::committed) {
        [[maybe_unused]] const auto emptied = store->checkpoint();
    }
    return {};
}

void erase_every_key(Hardware& hardware) noexcept
{
    const auto listed = list_keys(hardware);
    if (listed) {
        erase_listed(hardware, *listed);
    }
}

}

class Vault::Session {
public:
    [[nodiscard]] static std::unique_ptr<Session> make(Hardware& hardware, Platform platform, std::string_view path,
        const detail::Environment& environment, Store store, wire::HardwareMode mode, std::uint64_t epoch)
    {
        auto session = std::make_unique<Session>();
        session->hardware_ = &hardware;
        session->platform_ = platform;
        session->path_ = std::string(path);
        session->environment_ = environment;
        session->mode_ = mode;
        session->epoch_ = epoch;
        session->store_.emplace(std::move(store));
        return session;
    }

    [[nodiscard]] Status status() const noexcept
    {
        return status_;
    }

    [[nodiscard]] wire::HardwareMode mode() const noexcept
    {
        return mode_;
    }

    [[nodiscard]] std::uint64_t epoch() const noexcept
    {
        return epoch_;
    }

    [[nodiscard]] bool erasure_pending() const noexcept
    {
        return erasure_pending_;
    }

    [[nodiscard]] bool holds_passphrase_key() const
    {
        return opened_ && hardware_input(*opened_).has_value();
    }

    [[nodiscard]] Result<const Index*> readable() const noexcept
    {
        if (const auto open = usable(); !open) {
            return std::unexpected(open.error());
        }
        if (!index_) {
            return std::unexpected(Error::library_failure);
        }
        return &*index_;
    }

    [[nodiscard]] Result<void> found_vault(
        const PassphraseKey& passphrase_key, const HardwareKey& hardware_key, std::span<const Change> initial, Provisional& provisional)
    {
        if (!store_) {
            return std::unexpected(Error::library_failure);
        }
        Store& store = *store_;
        const auto master_key = derive_master_key(passphrase_key, hardware_key);
        if (!master_key) {
            return std::unexpected(master_key.error());
        }
        auto first = first_header(*master_key);
        if (!first) {
            return std::unexpected(first.error());
        }
        auto term_hasher = TermHasher::of(first->keys());
        if (!term_hasher) {
            return std::unexpected(term_hasher.error());
        }
        Index& index = index_.emplace();
        auto plan = index.plan(*first, *term_hasher, initial);
        if (!plan) {
            return std::unexpected(plan.error());
        }
        const auto result = store.initialise(wire::encode(first->header()), plan->manifest, plan->rows);
        if (keeps_new_key(result)) {
            provisional.keep();
        }
        if (const auto done = settled(result); !done) {
            return done;
        }
        erasure_pending_ = !store.checkpoint().has_value();
        store.seal_statements();
        index.apply(std::move(*plan));
        epoch_ = first->header().epoch;
        opened_.emplace(std::move(*first));
        hasher_.emplace(std::move(*term_hasher));
        return {};
    }

    [[nodiscard]] Result<void> verify(const MasterKey& master_key, const wire::VaultHeader& header)
    {
        if (!store_) {
            return std::unexpected(Error::library_failure);
        }
        Store& store = *store_;
        auto header_opened = open_header(master_key, header);
        if (!header_opened) {
            if (header_opened.error() != Error::integrity) {
                return std::unexpected(header_opened.error());
            }
            auto keys = salvage_keys(master_key, header);
            if (!keys) {
                return std::unexpected(Error::integrity);
            }
            salvaged_.emplace(std::move(*keys));
            return found_damage();
        }
        const OpenedHeader& opened = opened_.emplace(std::move(*header_opened));
        const auto manifest = open_manifest(opened, store.opened().manifest);
        if (!manifest) {
            return found_damage();
        }
        auto term_hasher = TermHasher::of(opened.keys());
        if (!term_hasher) {
            return std::unexpected(term_hasher.error());
        }
        const TermHasher& hasher = hasher_.emplace(std::move(*term_hasher));
        Index& index = index_.emplace();
        if (const auto checked = verified(store, opened, hasher, *manifest, index, scratch_); !checked) {
            index_.reset();
            return checked.error() == Error::integrity ? found_damage() : std::unexpected(checked.error());
        }
        return {};
    }

    [[nodiscard]] Result<void> bump(const Inventory& inventory, const HardwareKey& current_key, const PassphraseKey& passphrase_key)
    {
        if (!opened_) {
            return std::unexpected(Error::library_failure);
        }
        const OpenedHeader& opened = *opened_;
        const auto& header = opened.header();
        if (header.epoch == last_epoch) {
            return std::unexpected(Error::integrity);
        }
        std::optional<HardwareKey> created;
        if (rotates(header.hw_mode)) {
            auto fresh = fresh_key(*hardware_, inventory, header, passphrase_key);
            if (!fresh) {
                return std::unexpected(fresh.error());
            }
            created.emplace(std::move(*fresh));
        }
        Provisional provisional(*hardware_, created ? std::optional<KeyName>(created->name()) : std::nullopt);
        auto next = next_header(created ? *created : current_key, opened);
        if (!next) {
            return std::unexpected(next.error());
        }
        if (const auto replaced = replace_header(std::move(*next), provisional); !replaced) {
            return replaced;
        }
        if (store_) {
            store_->seal_statements();
        }
        return {};
    }

    [[nodiscard]] Result<std::optional<SecretBytes>> get(RecordType type, crypto::ByteView id)
    {
        if (const auto open = usable(); !open) {
            return std::unexpected(open.error());
        }
        if (!store_ || !opened_ || !index_) {
            return std::unexpected(Error::library_failure);
        }
        Store& store = *store_;
        const OpenedHeader& opened = *opened_;
        const Index& index = *index_;
        if (type == 0 || id.size() > record_id_bound) {
            return std::unexpected(Error::invalid_parameters);
        }
        const Entry* found = index.find(type, id);
        if (found == nullptr) {
            return std::optional<SecretBytes>{};
        }
        const Entry entry = *found;
        const auto body = store.body(entry.slot);
        if (!body || !*body) {
            const auto error = body ? Error::integrity : body.error();
            if (error == Error::integrity) {
                status_ = Status::integrity;
            }
            return std::unexpected(error);
        }
        RecordAddress address{.type = type, .id = crypto::Bytes(id.begin(), id.end()), .counter = entry.counter};
        const WipedId wiped(address.id);
        auto payload = open_record(opened.keys(), address, entry.nonce, **body);
        if (!payload) {
            status_ = Status::integrity;
            return std::unexpected(Error::integrity);
        }
        return std::optional<SecretBytes>(std::move(*payload));
    }

    [[nodiscard]] Result<void> write(std::span<const Change> changes)
    {
        if (const auto open = usable(); !open) {
            return open;
        }
        if (!store_ || !opened_ || !hasher_ || !index_) {
            return std::unexpected(Error::library_failure);
        }
        Store& store = *store_;
        const OpenedHeader& opened = *opened_;
        const TermHasher& hasher = *hasher_;
        Index& index = *index_;
        if (const auto valid = validated(changes); !valid) {
            return valid;
        }
        const auto absent = [&index](const Change& change) { return !change.payload && index.find(change.type, change.id) == nullptr; };
        if (std::ranges::all_of(changes, absent)) {
            return {};
        }
        auto plan = index.plan(opened, hasher, changes);
        if (!plan) {
            return std::unexpected(plan.error());
        }
        const crypto::Bytes old_manifest = store.opened().manifest;
        const auto result = store.commit(plan->rows, std::nullopt, old_manifest, plan->manifest);
        if (const auto done = settle(result); !done) {
            return done;
        }
        index.apply(std::move(*plan));
        erasure_pending_ = !store.checkpoint().has_value();
        return {};
    }

    [[nodiscard]] Result<void> change_passphrase(std::string_view current, std::string_view next)
    {
        if (const auto open = usable(); !open) {
            return open;
        }
        if (const auto acceptable = check_new_passphrase(next, mode_); !acceptable) {
            return acceptable;
        }
        const auto limits = limits_of(platform_);
        if (!limits) {
            return std::unexpected(Error::invalid_parameters);
        }
        const auto confirmed = confirmed_by(current);
        if (!confirmed) {
            return std::unexpected(confirmed.error());
        }
        const auto passphrase_key = derive(next, fresh_salt(), limits->cost);
        if (!passphrase_key) {
            return std::unexpected(passphrase_key.error());
        }
        return rekey(*passphrase_key, *confirmed);
    }

    [[nodiscard]] Result<std::size_t> salvage(const SalvageSink& sink)
    {
        if (const auto allowed = salvageable(); !allowed) {
            return std::unexpected(allowed.error());
        }
        if (!sink) {
            return std::unexpected(Error::invalid_parameters);
        }
        const Keys* keys = record_keys();
        if (!store_ || keys == nullptr) {
            return std::unexpected(Error::library_failure);
        }
        Store& store = *store_;
        if (const auto begun = store.begin_scan(); !begun) {
            return std::unexpected(begun.error());
        }
        std::size_t count = 0;
        for (;;) {
            const auto row = store.next_salvage_row();
            if (!row) {
                return std::unexpected(row.error());
            }
            if (!*row) {
                return count;
            }
            const auto taken = exported(store, *keys, **row, sink);
            if (!taken) {
                return std::unexpected(taken.error());
            }
            if (*taken) {
                ++count;
            }
        }
    }

    void lock() noexcept
    {
        close(true);
    }

    [[nodiscard]] Result<void> lock_and_wipe()
    {
        close(false);
        return detail::Flows::wipe(path_, *hardware_, environment_);
    }

private:
    void close(bool reclaim) noexcept
    {
        index_.reset();
        hasher_.reset();
        salvaged_.reset();
        opened_.reset();
        scratch_ = SecretBytes{};
        if (store_ && erasure_pending_ && status_ != Status::broken) {
            erasure_pending_ = !store_->checkpoint().has_value();
        }
        if (reclaim && store_ && status_ == Status::open && !erasure_pending_) {
            if (const auto reclaimed = store_->reclaim(); reclaimed && *reclaimed) {
                erasure_pending_ = !store_->checkpoint().has_value();
            }
        }
        store_.reset();
        status_ = Status::locked;
    }

    [[nodiscard]] Result<void> usable() const noexcept
    {
        switch (status_) {
        case Status::open:
            return {};
        case Status::integrity:
            return std::unexpected(Error::integrity);
        case Status::broken:
            return std::unexpected(Error::broken);
        case Status::locked:
            break;
        }
        return std::unexpected(Error::locked);
    }

    [[nodiscard]] Result<void> salvageable() const noexcept
    {
        switch (status_) {
        case Status::integrity:
            return {};
        case Status::open:
            return std::unexpected(Error::invalid_parameters);
        case Status::broken:
            return std::unexpected(Error::broken);
        case Status::locked:
            break;
        }
        return std::unexpected(Error::locked);
    }

    [[nodiscard]] Result<PassphraseKey> derive(std::string_view passphrase, const Salt& salt, Cost cost) const
    {
        return derived(environment_, passphrase, salt, cost, platform_);
    }

    [[nodiscard]] Result<void> settle(const CommitResult& result) noexcept
    {
        if (result.outcome == Outcome::mismatch) {
            status_ = Status::integrity;
        }
        if (result.outcome == Outcome::unknown) {
            status_ = Status::broken;
        }
        return settled(result);
    }

    [[nodiscard]] Result<void> found_damage() noexcept
    {
        status_ = Status::integrity;
        if (opened_) {
            opened_->forget_passphrase();
        }
        return {};
    }

    [[nodiscard]] Result<void> replace_header(OpenedHeader next, Provisional& provisional)
    {
        if (!store_ || !index_) {
            return std::unexpected(Error::library_failure);
        }
        Store& store = *store_;
        const auto manifest = resealed_manifest(next, *index_);
        if (!manifest) {
            return std::unexpected(manifest.error());
        }
        const auto result = swapped(store, next, *manifest);
        if (keeps_new_key(result)) {
            provisional.keep();
        }
        if (const auto done = settle(result); !done) {
            return done;
        }
        erasure_pending_ = !store.checkpoint().has_value();
        prune(*hardware_, next.header());
        epoch_ = next.header().epoch;
        opened_.emplace(std::move(next));
        return {};
    }

    [[nodiscard]] Result<Confirmed> confirmed_by(std::string_view current) const
    {
        if (!opened_) {
            return std::unexpected(Error::library_failure);
        }
        const OpenedHeader& opened = *opened_;
        const auto& header = opened.header();
        const auto passphrase_key = derive(current, header.salt, cost_of(header));
        if (!passphrase_key) {
            return std::unexpected(passphrase_key.error());
        }
        const auto hardware_key = evaluated(*hardware_, opened.hardware(), *passphrase_key);
        if (!hardware_key) {
            return std::unexpected(hardware_key.error());
        }
        const auto master_key = derive_master_key(*passphrase_key, *hardware_key);
        if (!master_key) {
            return std::unexpected(master_key.error());
        }
        return confirm(*master_key, opened);
    }

    [[nodiscard]] Result<void> rekey(const PassphraseKey& passphrase_key, const Confirmed& confirmed)
    {
        if (!opened_) {
            return std::unexpected(Error::library_failure);
        }
        const OpenedHeader& opened = *opened_;
        if (opened.header().epoch == last_epoch) {
            return std::unexpected(Error::integrity);
        }
        const auto inventory = list_keys(*hardware_);
        if (!inventory) {
            return std::unexpected(inventory.error());
        }
        const auto created = fresh_key(*hardware_, *inventory, opened.header(), passphrase_key);
        if (!created) {
            return std::unexpected(created.error());
        }
        Provisional provisional(*hardware_, created->name());
        const auto master_key = derive_master_key(passphrase_key, *created);
        if (!master_key) {
            return std::unexpected(master_key.error());
        }
        auto rekeyed = rekeyed_header(*master_key, opened, confirmed);
        if (!rekeyed) {
            return std::unexpected(rekeyed.error());
        }
        return replace_header(std::move(*rekeyed), provisional);
    }

    [[nodiscard]] const Keys* record_keys() const noexcept
    {
        if (opened_) {
            return &opened_->keys();
        }
        return salvaged_ ? &*salvaged_ : nullptr;
    }

    [[nodiscard]] bool current(std::uint64_t slot, const Located& located) const noexcept
    {
        if (!index_) {
            return false;
        }
        const Entry* entry = index_->find(located.address.type, located.address.id);
        return entry != nullptr && entry->slot == slot && entry->counter == located.address.counter
            && entry->nonce == located.nonce;
    }

    [[nodiscard]] Result<bool> exported(Store& store, const Keys& keys, const ScannedRow& row, const SalvageSink& sink)
    {
        auto located = open_address(keys, row.slot, row.address, scratch_);
        if (!located) {
            return false;
        }
        const WipedId wiped(located->address.id);
        const auto body = store.salvage_body(row.slot);
        if (!body) {
            return std::unexpected(body.error());
        }
        if (!*body) {
            return false;
        }
        const auto payload = open_record(keys, located->address, located->nonce, **body);
        if (!payload) {
            return false;
        }
        sink(Salvaged{.type = located->address.type,
            .id = located->address.id,
            .payload = payload->view(),
            .verified = current(row.slot, *located)});
        return true;
    }

    Hardware* hardware_ = nullptr;
    Platform platform_ = Platform::desktop;
    std::string path_;
    detail::Environment environment_;
    Status status_ = Status::open;
    wire::HardwareMode mode_ = wire::HardwareMode::software;
    std::uint64_t epoch_ = 0;
    bool erasure_pending_ = false;
    std::optional<Store> store_;
    std::optional<OpenedHeader> opened_;
    std::optional<Keys> salvaged_;
    std::optional<TermHasher> hasher_;
    std::optional<Index> index_;
    SecretBytes scratch_;
};

namespace detail {

Result<Found> Flows::inspect(std::string_view path, Hardware& hardware, Platform platform, const Environment& environment)
{
    const auto limits = started(platform);
    if (!limits) {
        return std::unexpected(limits.error());
    }
    const auto store = Store::open_existing(path, environment.vfs);
    if (!store) {
        return std::unexpected(store.error());
    }
    const auto header = stored_header(*store, *limits);
    if (!header) {
        return std::unexpected(header.error());
    }
    const auto inventory = list_keys(hardware);
    if (!inventory) {
        return std::unexpected(inventory.error());
    }
    const auto verdict = classify(*header, inventory->keys());
    if (verdict != Verdict::proceed) {
        return std::unexpected(refusal_of(verdict));
    }
    return Found{.mode = header->hw_mode, .epoch = header->epoch};
}

Result<Vault> Flows::create(std::string_view path, Hardware& hardware, Platform platform, std::string_view passphrase,
    Protection protection, std::span<const Change> initial, const Environment& environment)
{
    const auto limits = started(platform);
    if (!limits) {
        return std::unexpected(limits.error());
    }
    if (const auto valid = validated_initial(initial); !valid) {
        return std::unexpected(valid.error());
    }
    const auto mode = chosen_mode(hardware, protection);
    if (!mode) {
        return std::unexpected(mode.error());
    }
    if (const auto acceptable = check_new_passphrase(passphrase, *mode); !acceptable) {
        return std::unexpected(acceptable.error());
    }
    auto store = Store::open_new(path, environment.vfs);
    if (!store) {
        return std::unexpected(store.error());
    }
    const auto before = cleared(hardware);
    if (!before) {
        return std::unexpected(before.error());
    }
    const auto passphrase_key = derived(environment, passphrase, fresh_salt(), limits->cost, platform);
    if (!passphrase_key) {
        return std::unexpected(passphrase_key.error());
    }
    const auto request = request_for(*mode, first_epoch, *passphrase_key);
    if (!request) {
        return std::unexpected(request.error());
    }
    const auto hardware_key = established(hardware, *request, *before);
    if (!hardware_key) {
        return std::unexpected(hardware_key.error());
    }
    Provisional provisional(hardware, hardware_key->name());
    auto session = Vault::Session::make(hardware, platform, path, environment, std::move(*store), *mode, first_epoch);
    if (const auto made = session->found_vault(*passphrase_key, *hardware_key, initial, provisional); !made) {
        return std::unexpected(made.error());
    }
    return Vault(std::move(session));
}

Result<Vault> Flows::unlock(
    std::string_view path, Hardware& hardware, Platform platform, std::string_view passphrase, const Environment& environment)
{
    const auto limits = started(platform);
    if (!limits) {
        return std::unexpected(limits.error());
    }
    auto store = Store::open_existing(path, environment.vfs);
    if (!store) {
        return std::unexpected(store.error());
    }
    const auto header = stored_header(*store, *limits);
    if (!header) {
        return std::unexpected(header.error());
    }
    const auto inventory = list_keys(hardware);
    if (!inventory) {
        return std::unexpected(inventory.error());
    }
    const auto named = key_to_open(*header, *inventory);
    if (!named) {
        return std::unexpected(named.error());
    }
    const auto passphrase_key = derived(environment, passphrase, header->salt, cost_of(*header), platform);
    if (!passphrase_key) {
        return std::unexpected(passphrase_key.error());
    }
    const auto hardware_key = evaluated(hardware, *named, *passphrase_key);
    if (!hardware_key) {
        return std::unexpected(hardware_key.error());
    }
    const auto master_key = derive_master_key(*passphrase_key, *hardware_key);
    if (!master_key) {
        return std::unexpected(master_key.error());
    }
    auto session = Vault::Session::make(hardware, platform, path, environment, std::move(*store), header->hw_mode, header->epoch);
    if (const auto checked = session->verify(*master_key, *header); !checked) {
        return std::unexpected(checked.error());
    }
    if (session->status() == Status::open) {
        if (const auto bumped = session->bump(*inventory, *hardware_key, *passphrase_key); !bumped) {
            return std::unexpected(bumped.error());
        }
    }
    return Vault(std::move(session));
}

Result<void> Flows::wipe(std::string_view path, Hardware& hardware, const Environment& environment)
{
    if (!crypto::initialise()) {
        return std::unexpected(Error::library_failure);
    }
    if (const auto zeroed_header = zeroed(path, environment.vfs); !zeroed_header) {
        return zeroed_header;
    }
    erase_every_key(hardware);
    const auto removed = Store::remove_files(path, environment.vfs);
    const auto left = list_keys(hardware);
    if (!left) {
        return std::unexpected(left.error());
    }
    if (!left->empty()) {
        return std::unexpected(Error::hardware_failure);
    }
    return removed;
}

bool Flows::holds_passphrase_key(const Vault& vault)
{
    return vault.session_ && vault.session_->holds_passphrase_key();
}

}

std::size_t Ids::size() const noexcept
{
    return spans_.size();
}

crypto::ByteView Ids::at(std::size_t index) const noexcept
{
    if (index >= spans_.size()) {
        return {};
    }
    const auto& [offset, length] = *std::next(spans_.begin(), static_cast<std::ptrdiff_t>(index));
    return buffer_.view().subspan(offset, length);
}

Result<Found> Vault::inspect(std::string_view path, Hardware& hardware, Platform platform)
{
    return detail::Flows::inspect(path, hardware, platform, standard_environment());
}

Result<Vault> Vault::create(std::string_view path, Hardware& hardware, Platform platform, std::string_view passphrase,
    Protection protection, std::span<const Change> initial)
{
    return detail::Flows::create(path, hardware, platform, passphrase, protection, initial, standard_environment());
}

Result<Vault> Vault::unlock(std::string_view path, Hardware& hardware, Platform platform, std::string_view passphrase)
{
    return detail::Flows::unlock(path, hardware, platform, passphrase, standard_environment());
}

Result<void> Vault::wipe(std::string_view path, Hardware& hardware)
{
    return detail::Flows::wipe(path, hardware, standard_environment());
}

Vault::Vault(std::unique_ptr<Session> session) noexcept
    : session_(std::move(session))
{
}

Vault::Vault(Vault&& other) noexcept = default;

Vault& Vault::operator=(Vault&& other) noexcept
{
    if (this != &other) {
        lock();
        session_ = std::move(other.session_);
    }
    return *this;
}

Vault::~Vault()
{
    lock();
}

Status Vault::status() const noexcept
{
    return session_ ? session_->status() : Status::locked;
}

wire::HardwareMode Vault::mode() const noexcept
{
    return session_ ? session_->mode() : wire::HardwareMode::software;
}

std::uint64_t Vault::epoch() const noexcept
{
    return session_ ? session_->epoch() : 0;
}

bool Vault::erasure_pending() const noexcept
{
    return session_ && session_->erasure_pending();
}

Result<std::optional<SecretBytes>> Vault::get(RecordType type, crypto::ByteView id)
{
    if (!session_) {
        return std::unexpected(Error::locked);
    }
    return session_->get(type, id);
}

Result<Ids> Vault::list(RecordType type) const
{
    if (!session_) {
        return std::unexpected(Error::locked);
    }
    const auto index = session_->readable();
    if (!index) {
        return std::unexpected(index.error());
    }
    if (type == 0) {
        return std::unexpected(Error::invalid_parameters);
    }
    const auto& entries = (*index)->entries();
    const auto first = entries.lower_bound(Index::KeyView{.type = type, .id = {}});
    const auto last = std::find_if(first, entries.end(), [type](const auto& entry) { return entry.first.first != type; });
    const auto listed = std::ranges::subrange(first, last);
    std::size_t total = 0;
    for (const auto& entry : listed) {
        total += entry.first.second.size();
    }
    if (total > ids_bound) {
        return std::unexpected(Error::library_failure);
    }
    Ids ids;
    ids.spans_.reserve(static_cast<std::size_t>(std::ranges::distance(listed)));
    if (total > 0) {
        ids.buffer_ = SecretBytes(total);
    }
    const auto buffer = ids.buffer_.writable();
    std::size_t offset = 0;
    for (const auto& entry : listed) {
        const auto& id = entry.first.second;
        std::ranges::copy(id, buffer.subspan(offset).begin());
        ids.spans_.emplace_back(static_cast<std::uint32_t>(offset), static_cast<std::uint8_t>(id.size()));
        offset += id.size();
    }
    return ids;
}

Result<void> Vault::write(std::span<const Change> changes)
{
    if (!session_) {
        return std::unexpected(Error::locked);
    }
    return session_->write(changes);
}

Result<void> Vault::put(RecordType type, crypto::ByteView id, crypto::ByteView payload)
{
    const std::array changes{Change{.type = type, .id = id, .payload = payload}};
    return write(changes);
}

Result<void> Vault::remove(RecordType type, crypto::ByteView id)
{
    const std::array changes{Change{.type = type, .id = id, .payload = std::nullopt}};
    return write(changes);
}

Result<void> Vault::change_passphrase(std::string_view current, std::string_view next)
{
    if (!session_) {
        return std::unexpected(Error::locked);
    }
    return session_->change_passphrase(current, next);
}

Result<std::size_t> Vault::salvage(const SalvageSink& sink)
{
    if (!session_) {
        return std::unexpected(Error::locked);
    }
    return session_->salvage(sink);
}

void Vault::lock() noexcept
{
    if (session_) {
        session_->lock();
    }
}

Result<void> Vault::lock_and_wipe()
{
    if (!session_) {
        return std::unexpected(Error::locked);
    }
    return session_->lock_and_wipe();
}

}
