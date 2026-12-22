// Tests for active/filesystem.hpp (file_storage_t, the contacts file)

#include "platform.hpp"

#include "active/filesystem.hpp"

#include <cstring>
#include <algorithm>


namespace {

    using storage_t = bhop::active::file_storage_t<fake::filesystem_t>;
    using err_t     = bhop::types::error_t;

    // On disk, one contact slot is: used (1 byte) | node id (12) | handshake counter (8) = 21 bytes
    constexpr std::size_t SLOT_SIZE = 21;

    consteval bhop::types::node_id_t make_id(uint8_t fill) {
        bhop::types::node_id_t node_id{};
        node_id.fill(fill);
        return node_id;
    }

    // The n-th distinct ID
    constexpr bhop::types::node_id_t make_numbered_id(uint32_t n) {
        bhop::types::node_id_t node_id{};
        node_id[0] = static_cast<uint8_t>(n);
        node_id[1] = static_cast<uint8_t>(n >> 8);
        node_id[2] = 0xC0;
        return node_id;
    }

    struct fixture_t {
        fake::filesystem_t filesystem;
        storage_t          storage{filesystem};

        fixture_t() {
            storage.init(true);
        }
    };

    constexpr std::span<const uint8_t, fake::filesystem_t::FILE_SIZE> contacts_file() {
        return fake::filesystem_t::contents(bhop::types::file_t::CONTACTS);
    }

} // namespace

TEST_CASE("a new storage has no contacts") {
    fake::reset_all();
    fixture_t fixture;

    CHECK(fixture.storage.get_num_contacts() == 0u);
    CHECK_FALSE(fixture.storage.is_contact_stored(make_id(1)));
}

TEST_CASE("add_contact") {
    fake::reset_all();
    fixture_t fixture;

    SUBCASE("stores the contact") {
        CHECK(fixture.storage.add_contact(make_id(1)) == err_t::ERR_OK);
        CHECK(fixture.storage.is_contact_stored(make_id(1)));
        CHECK_FALSE(fixture.storage.is_contact_stored(make_id(2)));
        CHECK(fixture.storage.get_num_contacts() == 1u);
    }
    SUBCASE("refuses a contact that already exists") {
        REQUIRE(fixture.storage.add_contact(make_id(1)) == err_t::ERR_OK);
        CHECK(fixture.storage.add_contact(make_id(1)) == err_t::ERR_CONTACT_ALREADY_EXISTS);
        CHECK(fixture.storage.get_num_contacts() == 1u);
    }
    SUBCASE("saves the contact in the file with a handshake counter of 0 (spec 4)") {
        REQUIRE(fixture.storage.add_contact(make_id(0x77)) == err_t::ERR_OK);

        const auto file = contacts_file();
        CHECK(static_cast<bool>(file[0])); // used
        for (std::size_t i = 1; i <= 12; i++) {
            CHECK(file[i] == 0x77); // node ID
        }
        uint64_t counter = 0xFF;
        std::ranges::copy_n(file.data() + 13, sizeof(counter), reinterpret_cast<uint8_t*>(&counter));
        CHECK(counter == 0u);
    }
    SUBCASE("puts the next contact in the next slot") {
        REQUIRE(fixture.storage.add_contact(make_id(0x11)) == err_t::ERR_OK);
        REQUIRE(fixture.storage.add_contact(make_id(0x22)) == err_t::ERR_OK);

        // make_id(0x11)
        CHECK(contacts_file()[0] == 1);
        CHECK(contacts_file()[1] == 0x11);

        // make_id(0x22)
        CHECK(contacts_file()[SLOT_SIZE] == 1);
        CHECK(contacts_file()[SLOT_SIZE + 1] == 0x22);
    }
    SUBCASE("refuses a contact when the list is full") {
        for (uint32_t i = 0; i < bhop::config::MAX_CONTACTS; i++) {
            REQUIRE(fixture.storage.add_contact(make_numbered_id(i)) == err_t::ERR_OK);
        }
        CHECK(fixture.storage.get_num_contacts() == bhop::config::MAX_CONTACTS);
        CHECK(fixture.storage.add_contact(make_numbered_id(bhop::config::MAX_CONTACTS)) ==
              err_t::ERR_CONTACT_LIST_FULL);
        CHECK(fixture.storage.get_num_contacts() == bhop::config::MAX_CONTACTS);
    }
}

TEST_CASE("delete_contact") {
    fake::reset_all();
    fixture_t fixture;
    REQUIRE(fixture.storage.add_contact(make_id(1)) == err_t::ERR_OK);
    REQUIRE(fixture.storage.add_contact(make_id(2)) == err_t::ERR_OK);

    SUBCASE("removes the contact") {
        CHECK(fixture.storage.delete_contact(make_id(1)) == err_t::ERR_OK);
        CHECK_FALSE(fixture.storage.is_contact_stored(make_id(1)));
        CHECK(fixture.storage.is_contact_stored(make_id(2)));
        CHECK(fixture.storage.get_num_contacts() == 1u);
        CHECK(contacts_file()[0] == 0); // slot is marked unused in the file too
    }
    SUBCASE("refuses a contact that does not exist") {
        CHECK(fixture.storage.delete_contact(make_id(3)) == err_t::ERR_CONTACT_NOT_EXIST);
        CHECK(fixture.storage.get_num_contacts() == 2u);
    }
    SUBCASE("refuses to delete the same contact twice") {
        REQUIRE(fixture.storage.delete_contact(make_id(1)) == err_t::ERR_OK);
        CHECK(fixture.storage.delete_contact(make_id(1)) == err_t::ERR_CONTACT_NOT_EXIST);
    }
    SUBCASE("the freed slot is used by the next contact") {
        REQUIRE(fixture.storage.delete_contact(make_id(1)) == err_t::ERR_OK);
        REQUIRE(fixture.storage.add_contact(make_id(3)) == err_t::ERR_OK);

        CHECK(contacts_file()[0] == 1);
        CHECK(contacts_file()[1] == 3);
    }
    SUBCASE("a full list accepts a contact again after a delete") {
        for (uint32_t i = 2; i < bhop::config::MAX_CONTACTS; i++) {
            REQUIRE(fixture.storage.add_contact(make_numbered_id(i)) == err_t::ERR_OK);
        }
        REQUIRE(fixture.storage.add_contact(make_numbered_id(1000)) == err_t::ERR_CONTACT_LIST_FULL);

        REQUIRE(fixture.storage.delete_contact(make_id(1)) == err_t::ERR_OK);
        CHECK(fixture.storage.add_contact(make_numbered_id(1000)) == err_t::ERR_OK);
    }
}

TEST_CASE("update_peer_handshake_counter") {
    fake::reset_all();
    fixture_t  fixture;
    const auto node_id = make_id(0x42);
    REQUIRE(fixture.storage.add_contact(node_id) == err_t::ERR_OK);

    SUBCASE("saves the counter in RAM and in the file") {
        CHECK(fixture.storage.update_peer_handshake_counter(node_id, 7) == err_t::ERR_OK);

        const auto slot = fixture.storage.get_full_id_from_prefix(storage_t::get_prefix(node_id), 0);
        REQUIRE(slot.has_value());
        const uint64_t counter_in_ram = slot->handshake_counter;
        CHECK(counter_in_ram == 7u);

        uint64_t counter_in_file = 0;
        std::ranges::copy_n(
            contacts_file().data() + 13, sizeof(counter_in_file), reinterpret_cast<uint8_t*>(&counter_in_file));
        CHECK(counter_in_file == 7u);
    }
    SUBCASE("keeps the contact") {
        REQUIRE(fixture.storage.update_peer_handshake_counter(node_id, 7) == err_t::ERR_OK);
        CHECK(fixture.storage.is_contact_stored(node_id));
        CHECK(fixture.storage.get_num_contacts() == 1u);
    }
    SUBCASE("refuses a contact that does not exist") {
        CHECK(fixture.storage.update_peer_handshake_counter(make_id(0x43), 7) == err_t::ERR_CONTACT_NOT_EXIST);
    }
}

TEST_CASE("prefix lookup") {
    fake::reset_all();
    fixture_t fixture;

    // a and b share their first 4 bytes, c does not
    const auto node_id_1 = make_id(0x10);
    auto       node_id_2 = make_id(0x10);
    node_id_2[11]        = 0x99;
    const auto node_id_3 = make_id(0x20);

    REQUIRE(fixture.storage.add_contact(node_id_1) == err_t::ERR_OK);
    REQUIRE(fixture.storage.add_contact(node_id_2) == err_t::ERR_OK);
    REQUIRE(fixture.storage.add_contact(node_id_3) == err_t::ERR_OK);

    SUBCASE("get_prefix is the first 4 bytes of the ID") {
        auto node_id      = make_id(0);
        node_id[0]        = 1;
        node_id[3]        = 4;
        node_id[4]        = 5;
        const auto prefix = storage_t::get_prefix(node_id);
        CHECK(prefix[0] == 1);
        CHECK(prefix[3] == 4);
        CHECK(prefix.size() == 4u);
    }
    SUBCASE("counts every contact with the prefix") {
        CHECK(fixture.storage.get_num_contacts_matching_prefix(storage_t::get_prefix(node_id_1)) == 2u);
        CHECK(fixture.storage.get_num_contacts_matching_prefix(storage_t::get_prefix(node_id_3)) == 1u);
        CHECK(fixture.storage.get_num_contacts_matching_prefix(storage_t::get_prefix(make_id(0x30))) == 0u);
    }
    SUBCASE("hands out the full IDs by index") {
        const auto first  = fixture.storage.get_full_id_from_prefix(storage_t::get_prefix(node_id_1), 0);
        const auto second = fixture.storage.get_full_id_from_prefix(storage_t::get_prefix(node_id_1), 1);
        const auto third  = fixture.storage.get_full_id_from_prefix(storage_t::get_prefix(node_id_1), 2);

        REQUIRE(first.has_value());
        REQUIRE(second.has_value());
        CHECK(first->node_id == node_id_1);
        CHECK(second->node_id == node_id_2);
        CHECK_FALSE(third.has_value());
    }
    SUBCASE("a deleted contact no longer matches") {
        REQUIRE(fixture.storage.delete_contact(node_id_1) == err_t::ERR_OK);
        CHECK(fixture.storage.get_num_contacts_matching_prefix(storage_t::get_prefix(node_id_1)) == 1u);
    }
}

TEST_CASE("contacts survive a reboot") {
    fake::reset_all();
    fixture_t fixture;
    REQUIRE(fixture.storage.add_contact(make_id(1)) == err_t::ERR_OK);
    REQUIRE(fixture.storage.add_contact(make_id(2)) == err_t::ERR_OK);
    REQUIRE(fixture.storage.update_peer_handshake_counter(make_id(2), 9) == err_t::ERR_OK);

    storage_t after_reboot{fixture.filesystem};
    after_reboot.init(false);

    CHECK(after_reboot.get_num_contacts() == 2u);
    CHECK(after_reboot.is_contact_stored(make_id(1)));
    CHECK(after_reboot.is_contact_stored(make_id(2)));

    const auto slot = after_reboot.get_full_id_from_prefix(storage_t::get_prefix(make_id(2)), 0);
    REQUIRE(slot.has_value());
    const uint64_t counter = slot->handshake_counter;
    CHECK(counter == 9u);
}

TEST_CASE("first boot wipes the contacts file") {
    fake::reset_all();
    fixture_t fixture;
    REQUIRE(fixture.storage.add_contact(make_id(1)) == err_t::ERR_OK);

    storage_t first_boot{fixture.filesystem};
    first_boot.init(true);

    storage_t next_boot{fixture.filesystem};
    next_boot.init(false);
    CHECK(next_boot.get_num_contacts() == 0u);
}

TEST_CASE("deinit clears the RAM copy and leaves the file alone") {
    fake::reset_all();
    fixture_t fixture;
    REQUIRE(fixture.storage.add_contact(make_id(1)) == err_t::ERR_OK);

    fixture.storage.deinit();

    CHECK(fixture.storage.get_num_contacts() == 0u);
    CHECK_FALSE(fixture.storage.is_contact_stored(make_id(1)));

    storage_t after_reboot{fixture.filesystem};
    after_reboot.init(false);
    CHECK(after_reboot.is_contact_stored(make_id(1)));
}
