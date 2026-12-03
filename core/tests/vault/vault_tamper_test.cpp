// SPDX-FileCopyrightText: 2026 LUME Inc.
// SPDX-License-Identifier: AGPL-3.0-only

#include "lume/vault/vault.hpp"

#include "lume/crypto/bytes.hpp"
#include "lume/vault/hardware.hpp"
#include "lume/wire/structures.hpp"
#include "support/expected.hpp"
#include "support/fake_hardware.hpp"
#include "support/memory_vfs.hpp"
#include "support/store_fixture.hpp"
#include "support/vault_fixture.hpp"
#include "vault/keys.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace lume::vault {
namespace {

using crypto::Bytes;
using test::bytes_of;
using test::error_of;
using test::FakeCall;
using test::Fault;
using test::first_passphrase;
using test::must;
using test::Rig;
using test::second_passphrase;
using test::significant;
using wire::HardwareMode;

constexpr RecordType contacts = 1;
constexpr RecordType sessions = 2;
constexpr std::array<RecordType, 2> record_types{contacts, sessions};
constexpr std::size_t smallest_record = 296;
constexpr std::size_t filler_count = 64;
constexpr std::size_t filler_size = 1500;
constexpr std::uint64_t unused_slot = 4242;
constexpr std::uint32_t raised_ops = cost_ceiling.ops + 1;
constexpr std::size_t mode_offset = 1 + wire::vault_salt_size + 4 + 4;

class VaultTamper : public ::testing::TestWithParam<HardwareMode> {};

INSTANTIATE_TEST_SUITE_P(Modes, VaultTamper, ::testing::ValuesIn(test::vault_modes),
    [](const ::testing::TestParamInfo<HardwareMode>& instance) { return test::mode_name(instance.param); });

const Bytes& alice()
{
    static const Bytes id = bytes_of("alice");
    return id;
}

const Bytes& bob()
{
    static const Bytes id = bytes_of("bob");
    return id;
}

const Bytes& carol()
{
    static const Bytes id = bytes_of("carol");
    return id;
}

test::Contents seeded()
{
    return {{{contacts, alice()}, test::payload_of(1)}, {{contacts, bob()}, test::payload_of(2, 300)},
        {{sessions, alice()}, test::payload_of(3, 5000)}};
}

test::Contents later()
{
    return {{{contacts, alice()}, test::payload_of(4)}, {{contacts, carol()}, test::payload_of(5, 90)},
        {{sessions, alice()}, test::payload_of(3, 5000)}};
}

struct History {
    test::Stored first;
    test::Stored middle;
    test::Stored last;
};

struct Slots {
    std::uint64_t alice = 0;
    std::uint64_t bob = 0;
    std::uint64_t carol = 0;
};

const test::StoredRow& row_at(const test::Stored& stored, std::uint64_t slot)
{
    const auto found = std::ranges::find_if(stored.rows, [slot](const test::StoredRow& row) { return row.slot == slot; });
    if (found == stored.rows.end()) {
        throw std::runtime_error("no stored row has the slot the test looks for");
    }
    return *found;
}

bool holds(const test::Stored& stored, std::uint64_t slot)
{
    return std::ranges::any_of(stored.rows, [slot](const test::StoredRow& row) { return row.slot == slot; });
}

Slots slots_of(const History& history)
{
    Slots slots;
    for (const auto& row : history.first.rows) {
        if (row.record.size() == smallest_record) {
            slots.alice = row.slot;
        } else if (!holds(history.last, row.slot)) {
            slots.bob = row.slot;
        }
    }
    for (const auto& row : history.last.rows) {
        if (!holds(history.first, row.slot)) {
            slots.carol = row.slot;
        }
    }
    if (slots.alice == 0 || slots.bob == 0 || slots.carol == 0) {
        throw std::runtime_error("the rows of the shaped vault are not the ones the test expects");
    }
    return slots;
}

History shaped(Rig& rig)
{
    History history;
    {
        const auto contents = seeded();
        std::vector<Change> initial;
        initial.reserve(contents.size());
        for (const auto& [key, payload] : contents) {
            initial.push_back(Change{.type = key.first, .id = key.second, .payload = crypto::ByteView(payload)});
        }
        must(rig.create(initial)).lock();
    }
    history.first = test::stored(rig.place());
    test::MemoryFiles middle;
    {
        auto vault = must(rig.unlock());
        must(vault.put(contacts, alice(), test::payload_of(4)));
        middle = test::memory_vfs::files();
        must(vault.remove(contacts, bob()));
        must(vault.put(contacts, carol(), test::payload_of(5, 90)));
    }
    const auto last = test::memory_vfs::files();
    test::memory_vfs::restore(middle);
    history.middle = test::stored(rig.place());
    test::memory_vfs::restore(last);
    history.last = test::stored(rig.place());
    return history;
}

void swap_in_file(const test::Place& place, crypto::ByteView first, crypto::ByteView second)
{
    const Bytes marker(first.size(), 0);
    test::replace_in_file(place, first, marker);
    test::replace_in_file(place, second, first);
    test::replace_in_file(place, marker, second);
}

std::string slot_text(std::uint64_t slot)
{
    return std::to_string(slot);
}

void expect_untouched(Rig& rig, const test::Snapshot& before)
{
    EXPECT_EQ(significant(test::memory_vfs::files()), significant(before.files)) << "the vault wrote to a tampered file";
    EXPECT_EQ(rig.hardware().device().keys, before.device.keys) << "the vault touched a key of a tampered file";
}

std::size_t salvaged_only(Vault& vault, std::size_t& verified)
{
    EXPECT_EQ(vault.status(), Status::integrity);
    EXPECT_EQ(error_of(vault.get(contacts, alice())), Error::integrity);
    EXPECT_EQ(error_of(vault.list(sessions)), Error::integrity);
    EXPECT_EQ(error_of(vault.put(contacts, bytes_of("mallory"), test::payload_of(9))), Error::integrity);
    EXPECT_EQ(error_of(vault.remove(contacts, carol())), Error::integrity);
    EXPECT_EQ(error_of(vault.change_passphrase(first_passphrase, second_passphrase)), Error::integrity);
    const auto everything = later();
    verified = 0;
    const auto exported = vault.salvage([&everything, &verified](const Salvaged& record) {
        const auto found = everything.find(std::pair(record.type, Bytes(record.id.begin(), record.id.end())));
        if (found != everything.end()) {
            EXPECT_EQ(Bytes(record.payload.begin(), record.payload.end()), found->second);
        }
        verified += record.verified ? 1 : 0;
    });
    if (!exported) {
        ADD_FAILURE() << "salvage refused a vault in status integrity";
        return 0;
    }
    return *exported;
}

enum class Expect : std::uint8_t {
    salvage = 1,
    refused = 2,
    caught_on_read = 3,
    ignored = 4,
};

struct Tampering {
    std::string name;
    std::function<void(Rig&, const History&, const Slots&)> edit;
    Expect expect = Expect::salvage;
    std::size_t exported = 0;
    Error error = Error::integrity;
};

void edit_header(Rig& rig, const std::function<void(wire::VaultHeader&)>& change)
{
    auto header = test::stored_header(rig.place());
    change(header);
    test::store_header(rig.place(), header);
}

std::vector<Tampering> closed_tamperings(HardwareMode mode)
{
    const auto changed_mode = mode == HardwareMode::software ? HardwareMode::keystore : HardwareMode::software;
    std::vector<Tampering> cases{
        {.name = "a row deleted by a side connection",
            .edit = [](Rig& rig, const History&,
                        const Slots& slots) { test::Side(rig.place()).run("DELETE FROM record WHERE slot = " + slot_text(slots.alice)); },
            .expect = Expect::salvage,
            .exported = 2},
        {.name = "an earlier row added back by a side connection",
            .edit =
                [](Rig& rig, const History& history, const Slots& slots) {
                    const auto& removed = row_at(history.first, slots.bob);
                    const test::Side side(rig.place());
                    side.run("INSERT INTO record (slot, address) VALUES (" + slot_text(slots.bob) + ", ?1)", {removed.address});
                    side.run("INSERT INTO body (slot, record) VALUES (" + slot_text(slots.bob) + ", ?1)", {removed.record});
                },
            .expect = Expect::salvage,
            .exported = 4},
        {.name = "two rows swapped in the file",
            .edit =
                [](Rig& rig, const History& history, const Slots& slots) {
                    swap_in_file(rig.place(), row_at(history.last, slots.alice).address, row_at(history.last, slots.carol).address);
                },
            .expect = Expect::salvage,
            .exported = 1},
        {.name = "two rows swapped by a side connection",
            .edit =
                [](Rig& rig, const History& history, const Slots& slots) {
                    const test::Side side(rig.place());
                    side.run("UPDATE record SET address = ?1 WHERE slot = " + slot_text(slots.alice), {row_at(history.last, slots.carol).address});
                    side.run("UPDATE record SET address = ?1 WHERE slot = " + slot_text(slots.carol), {row_at(history.last, slots.alice).address});
                },
            .expect = Expect::salvage,
            .exported = 1},
        {.name = "an address moved to another slot",
            .edit =
                [](Rig& rig, const History&, const Slots& slots) {
                    test::Side(rig.place()).run("UPDATE record SET slot = " + slot_text(unused_slot) + " WHERE slot = " + slot_text(slots.alice));
                },
            .expect = Expect::salvage,
            .exported = 2},
        {.name = "an older body put back in the file",
            .edit =
                [](Rig& rig, const History& history, const Slots& slots) {
                    test::replace_in_file(rig.place(), row_at(history.last, slots.alice).record, row_at(history.first, slots.alice).record);
                },
            .expect = Expect::caught_on_read,
            .exported = 2},
        {.name = "an older body put back by a side connection",
            .edit =
                [](Rig& rig, const History& history, const Slots& slots) {
                    test::Side(rig.place()).run(
                        "UPDATE body SET record = ?1 WHERE slot = " + slot_text(slots.alice), {row_at(history.first, slots.alice).record});
                },
            .expect = Expect::caught_on_read,
            .exported = 2},
        {.name = "an orphan body",
            .edit =
                [](Rig& rig, const History& history, const Slots& slots) {
                    test::Side(rig.place()).run(
                        "INSERT INTO body (slot, record) VALUES (" + slot_text(unused_slot) + ", ?1)", {row_at(history.first, slots.bob).record});
                },
            .expect = Expect::ignored},
        {.name = "an older manifest of the same epoch put back in the file",
            .edit = [](Rig& rig, const History& history,
                        const Slots&) { test::replace_in_file(rig.place(), history.last.manifest, history.middle.manifest); },
            .expect = Expect::salvage,
            .exported = 3},
        {.name = "an older manifest of the same epoch put back by a side connection",
            .edit = [](Rig& rig, const History& history, const Slots&) { test::store_manifest(rig.place(), history.middle.manifest); },
            .expect = Expect::salvage,
            .exported = 3},
        {.name = "a manifest of another epoch",
            .edit = [](Rig& rig, const History& history, const Slots&) { test::store_manifest(rig.place(), history.first.manifest); },
            .expect = Expect::salvage,
            .exported = 3},
        {.name = "the hardware mode edited in the file",
            .edit =
                [changed_mode](Rig& rig, const History& history, const Slots&) {
                    auto edited = history.last.header;
                    edited.at(mode_offset) = static_cast<std::uint8_t>(changed_mode);
                    test::replace_in_file(rig.place(), history.last.header, edited);
                },
            .expect = Expect::refused,
            .error = Error::integrity},
        {.name = "the hardware mode edited by a side connection",
            .edit =
                [changed_mode](Rig& rig, const History&, const Slots&) {
                    edit_header(rig, [changed_mode](wire::VaultHeader& header) {
                        header.hw_mode = changed_mode;
                        header.tpm_point.reset();
                    });
                },
            .expect = Expect::refused,
            .error = Error::integrity},
        {.name = "the cost raised above the ceiling",
            .edit = [](Rig& rig, const History&,
                        const Slots&) { edit_header(rig, [](wire::VaultHeader& header) { header.ops = raised_ops; }); },
            .expect = Expect::refused,
            .error = Error::integrity},
        {.name = "the memory cost raised above the ceiling",
            .edit = [](Rig& rig, const History&,
                        const Slots&) { edit_header(rig, [](wire::VaultHeader& header) { header.mem = cost_ceiling.mem * 2; }); },
            .expect = Expect::refused,
            .error = Error::integrity},
    };
    const bool tpm = mode == HardwareMode::tpm;
    for (const auto& [name, delta] : {std::pair{"the epoch edited down", -1}, std::pair{"the epoch edited up", 1},
             std::pair{"the epoch edited up by two", 2}}) {
        const auto expect = tpm ? Expect::salvage : Expect::refused;
        const auto error = delta < 0 ? Error::rollback : Error::integrity;
        cases.push_back(Tampering{.name = name,
            .edit = [delta](Rig& rig, const History&,
                        const Slots&) { edit_header(rig, [delta](wire::VaultHeader& header) { header.epoch += static_cast<std::uint64_t>(delta); }); },
            .expect = expect,
            .exported = 3,
            .error = error});
    }
    if (tpm) {
        cases.push_back(Tampering{.name = "the TPM point edited",
            .edit = [](Rig& rig, const History&,
                        const Slots&) { edit_header(rig, [](wire::VaultHeader& header) {
                            if (header.tpm_point) {
                                header.tpm_point->back() ^= 1U;
                            }
                        });
                    },
            .expect = Expect::refused,
            .exported = 0,
            .error = Error::integrity});
    }
    return cases;
}

void check_closed(Rig& rig, const Tampering& tampering, std::uint64_t epoch)
{
    const auto derived = rig.derivations();
    const auto found = rig.inspect();
    auto vault = rig.unlock();
    switch (tampering.expect) {
    case Expect::refused:
        EXPECT_EQ(error_of(found), tampering.error);
        EXPECT_EQ(error_of(vault), tampering.error);
        EXPECT_EQ(rig.derivations(), derived) << "the vault derived a key for a header it could refuse first";
        return;
    case Expect::salvage: {
        if (!vault) {
            ADD_FAILURE() << "no vault opened for salvage: error " << static_cast<int>(vault.error());
            return;
        }
        EXPECT_TRUE(found.has_value());
        EXPECT_EQ(vault->epoch(), found ? found->epoch : epoch);
        std::size_t verified = 0;
        EXPECT_EQ(salvaged_only(*vault, verified), tampering.exported);
        EXPECT_EQ(verified, 0U);
        return;
    }
    case Expect::caught_on_read: {
        if (!vault) {
            ADD_FAILURE() << "the vault did not open: error " << static_cast<int>(vault.error());
            return;
        }
        EXPECT_EQ(vault->status(), Status::open);
        EXPECT_EQ(test::read(*vault, contacts, carol()), std::optional<Bytes>(test::payload_of(5, 90)));
        EXPECT_EQ(error_of(vault->get(contacts, alice())), Error::integrity);
        std::size_t verified = 0;
        EXPECT_EQ(salvaged_only(*vault, verified), tampering.exported);
        EXPECT_EQ(verified, tampering.exported);
        return;
    }
    case Expect::ignored:
        break;
    }
    if (!vault) {
        ADD_FAILURE() << "the vault did not open: error " << static_cast<int>(vault.error());
        return;
    }
    EXPECT_EQ(vault->status(), Status::open);
    EXPECT_EQ(test::contents_of(*vault, record_types), later());
}

TEST_P(VaultTamper, CatchesEveryEditOfAClosedVault)
{
    Rig rig(GetParam());
    const auto history = shaped(rig);
    const auto slots = slots_of(history);
    const auto pristine = rig.snapshot();
    const auto epoch = test::stored_header(rig.place()).epoch;
    for (const auto& tampering : closed_tamperings(GetParam())) {
        SCOPED_TRACE(tampering.name);
        rig.restore(pristine);
        tampering.edit(rig, history, slots);
        const auto tampered = rig.snapshot();
        check_closed(rig, tampering, epoch);
        if (tampering.expect != Expect::ignored && tampering.expect != Expect::caught_on_read) {
            expect_untouched(rig, tampered);
        }
    }
}

TEST_P(VaultTamper, RefusesACopyTakenBeforeAnUnlockUnlessItIsATpmVaultWhosePassphraseNeverChanged)
{
    Rig rig(GetParam());
    static_cast<void>(shaped(rig));
    const auto copy = test::memory_vfs::files();
    must(rig.unlock()).lock();
    const auto after_one = test::memory_vfs::files();
    must(rig.unlock()).lock();
    for (const auto& older : {copy, after_one}) {
        test::memory_vfs::restore(older);
        const auto before = rig.snapshot();
        if (GetParam() == HardwareMode::tpm) {
            auto vault = must(rig.unlock());
            EXPECT_EQ(vault.status(), Status::open);
            EXPECT_EQ(test::contents_of(vault, record_types), later());
            continue;
        }
        EXPECT_EQ(error_of(rig.inspect()), Error::rollback);
        EXPECT_EQ(error_of(rig.unlock()), Error::rollback);
        EXPECT_EQ(error_of(rig.unlock(second_passphrase)), Error::rollback);
        expect_untouched(rig, before);
    }
}

TEST_P(VaultTamper, AcceptsTheCopyThatACrashBetweenTheCommitAndThePruneLeaves)
{
    Rig rig(GetParam());
    static_cast<void>(shaped(rig));
    const auto copy = test::memory_vfs::files();
    const auto epoch = test::stored_header(rig.place()).epoch;
    rig.hardware().inject(Fault{.call = 1, .error = HardwareError::failure, .only = FakeCall::erase, .dead = true});
    must(rig.unlock()).lock();
    rig.hardware().heal();
    const auto keys = test::keys_of(rig.hardware());
    EXPECT_EQ(keys.size(), GetParam() == HardwareMode::tpm ? 1U : 2U);
    test::memory_vfs::restore(copy);
    EXPECT_EQ(must(rig.inspect()).epoch, epoch);
    {
        auto vault = must(rig.unlock());
        EXPECT_EQ(vault.status(), Status::open);
        EXPECT_EQ(vault.epoch(), epoch + 1);
        EXPECT_EQ(test::contents_of(vault, record_types), later());
    }
    const auto left = test::keys_of(rig.hardware());
    ASSERT_EQ(left.size(), 1U);
    EXPECT_TRUE(names(test::stored_header(rig.place()), left.front()));
}

TEST(VaultTamperTpm, RefusesACopyTakenBeforeAPassphraseChange)
{
    Rig rig(HardwareMode::tpm);
    static_cast<void>(shaped(rig));
    const auto copy = test::memory_vfs::files();
    must(rig.unlock()).lock();
    test::memory_vfs::restore(copy);
    EXPECT_TRUE(rig.unlock().has_value());
    {
        auto vault = must(rig.unlock());
        must(vault.change_passphrase(first_passphrase, second_passphrase));
    }
    test::memory_vfs::restore(copy);
    EXPECT_EQ(error_of(rig.inspect()), Error::rollback);
    EXPECT_EQ(error_of(rig.unlock(first_passphrase)), Error::rollback);
    EXPECT_EQ(error_of(rig.unlock(second_passphrase)), Error::rollback);
}

std::vector<Bytes> fillers()
{
    std::vector<Bytes> ids;
    ids.reserve(filler_count);
    for (std::size_t index = 0; index < filler_count; ++index) {
        ids.push_back(bytes_of("filler-" + std::to_string(index)));
    }
    return ids;
}

test::Contents filled_contents()
{
    auto contents = later();
    for (const auto& id : fillers()) {
        contents.emplace(std::pair(sessions, id), test::payload_of(9, filler_size));
    }
    return contents;
}

void fill(Rig& rig)
{
    const auto ids = fillers();
    const auto payload = test::payload_of(9, filler_size);
    std::vector<Change> changes;
    changes.reserve(ids.size());
    for (const auto& id : ids) {
        changes.push_back(Change{.type = sessions, .id = id, .payload = crypto::ByteView(payload)});
    }
    auto vault = must(rig.unlock());
    must(vault.write(changes));
}

void expect_stopped(Vault& vault, std::size_t exported)
{
    EXPECT_EQ(vault.status(), Status::integrity);
    EXPECT_EQ(error_of(vault.get(contacts, carol())), Error::integrity);
    EXPECT_EQ(error_of(vault.list(contacts)), Error::integrity);
    EXPECT_EQ(error_of(vault.put(contacts, carol(), test::payload_of(10))), Error::integrity);
    std::size_t verified = 0;
    const auto everything = filled_contents();
    const auto salvaged = vault.salvage([&everything, &verified](const Salvaged& record) {
        const auto found = everything.find(std::pair(record.type, Bytes(record.id.begin(), record.id.end())));
        EXPECT_TRUE(found != everything.end());
        if (found != everything.end() && record.verified) {
            EXPECT_EQ(Bytes(record.payload.begin(), record.payload.end()), found->second);
            ++verified;
        }
    });
    if (!salvaged) {
        ADD_FAILURE() << "salvage refused a vault in status integrity";
        return;
    }
    EXPECT_EQ(*salvaged, exported);
    EXPECT_EQ(verified, exported);
}

TEST_P(VaultTamper, CatchesAnOlderBodyPutBackWhileTheVaultIsOpenWhenItReadsIt)
{
    Rig rig(GetParam());
    const auto history = shaped(rig);
    const auto slots = slots_of(history);
    fill(rig);
    const auto current = row_at(test::stored(rig.place()), slots.alice);
    auto vault = must(rig.unlock());
    test::replace_in_file(rig.place(), current.record, row_at(history.first, slots.alice).record);
    EXPECT_EQ(test::read(vault, contacts, carol()), std::optional<Bytes>(test::payload_of(5, 90)));
    EXPECT_EQ(error_of(vault.get(contacts, alice())), Error::integrity);
    expect_stopped(vault, filled_contents().size() - 1);
}

TEST_P(VaultTamper, CatchesAnOlderRowPutBackWhileTheVaultIsOpenWhenItWritesOverIt)
{
    Rig rig(GetParam());
    const auto history = shaped(rig);
    const auto slots = slots_of(history);
    fill(rig);
    const auto current = row_at(test::stored(rig.place()), slots.alice);
    auto vault = must(rig.unlock());
    test::replace_in_file(rig.place(), current.address, row_at(history.first, slots.alice).address);
    const auto before = test::memory_vfs::files();
    test::evict(vault, sessions);
    EXPECT_EQ(error_of(vault.put(contacts, alice(), test::payload_of(11))), Error::integrity);
    EXPECT_EQ(significant(test::memory_vfs::files()), significant(before));
    expect_stopped(vault, filled_contents().size() - 1);
}

TEST_P(VaultTamper, CatchesAnOlderManifestPutBackWhileTheVaultIsOpenWhenItWritesOverIt)
{
    Rig rig(GetParam());
    const auto history = shaped(rig);
    fill(rig);
    const auto offset = test::offset_of(rig.place(), test::stored(rig.place()).manifest);
    const auto size = history.last.manifest.size();
    auto vault = must(rig.unlock());
    must(vault.put(contacts, bytes_of("dave"), test::payload_of(6)));
    const auto older = test::bytes_at(rig.place(), offset, size);
    must(vault.remove(contacts, bytes_of("dave")));
    const auto current = test::bytes_at(rig.place(), offset, size);
    ASSERT_NE(older, current);
    test::replace_in_file(rig.place(), current, older);
    const auto before = test::memory_vfs::files();
    test::evict(vault, sessions);
    EXPECT_EQ(error_of(vault.put(contacts, bytes_of("erin"), test::payload_of(7))), Error::integrity);
    EXPECT_EQ(significant(test::memory_vfs::files()), significant(before));
    expect_stopped(vault, filled_contents().size());
}

TEST_P(VaultTamper, WritesOverAnOlderManifestItNeverReadsAndNeverAcceptsIt)
{
    Rig rig(GetParam());
    const auto history = shaped(rig);
    const auto offset = test::offset_of(rig.place(), history.last.manifest);
    const auto size = history.last.manifest.size();
    {
        auto vault = must(rig.unlock());
        must(vault.put(contacts, bytes_of("dave"), test::payload_of(6)));
        const auto older = test::bytes_at(rig.place(), offset, size);
        must(vault.remove(contacts, bytes_of("dave")));
        test::replace_in_file(rig.place(), test::bytes_at(rig.place(), offset, size), older);
        EXPECT_TRUE(vault.put(contacts, bytes_of("erin"), test::payload_of(7)).has_value());
        EXPECT_EQ(vault.status(), Status::open);
        EXPECT_NE(test::bytes_at(rig.place(), offset, size), older);
    }
    auto expected = later();
    expected.emplace(std::pair(contacts, bytes_of("erin")), test::payload_of(7));
    auto vault = must(rig.unlock());
    EXPECT_EQ(vault.status(), Status::open);
    EXPECT_EQ(test::contents_of(vault, record_types), expected);
}

}
}
