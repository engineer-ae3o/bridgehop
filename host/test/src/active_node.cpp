// Active node (spec sections 2, 4, 6): identity, contacts, packet dispatch. Session logic lives in test_session_pending.cpp

#define DOCTEST_CONFIG_NO_EXCEPTIONS_BUT_WITH_ALL_ASSERTS
#include "doctest.hpp"
#include "test/platform.hpp"

#include <set>
#include <array>
#include <ranges>
#include <cstring>
#include <cstddef>
#include <cstdint>
#include <utility>
#include <optional>
#include <algorithm>


namespace {

    using bhop::active::config_file_t;
    using bhop::active::contact_slot_t;
    using bhop::active::contacts_file_header_t;
    using result_t = fake::types::error_t;

    constexpr int CONFIG_FILE   = static_cast<int>(fake::types::file_t::CONFIG);
    constexpr int CONTACTS_FILE = static_cast<int>(fake::types::file_t::CONTACTS);

    fake::vec_bytes_t seed_bytes(uint8_t fill) {
        return fake::vec_bytes_t(32, fill);
    }

    fake::types::ed25519_seed_t seed_filled(uint8_t fill) {
        fake::types::ed25519_seed_t seed{};
        seed.fill(fill);
        return seed;
    }

    fake::types::ed25519_key_t pub_key_from_fill(uint8_t fill) {
        fake::types::ed25519_key_t pub_key{};
        fake::ed25519_t::get_pub_key_from_seed(seed_filled(fill), pub_key);
        return pub_key;
    }

    fake::types::node_id_t contact_id(uint32_t number) {
        fake::types::node_id_t node_id{};
        node_id[0] = static_cast<uint8_t>(number);
        node_id[1] = static_cast<uint8_t>(number >> 8);
        node_id[2] = 0x5C;
        return node_id;
    }

    config_file_t read_config_file(std::size_t node_index = 0) {
        config_file_t            config{};
        const fake::vec_bytes_t& contents = fake::world(node_index).files[CONFIG_FILE];
        if (contents.size() >= sizeof(config)) {
            std::memcpy(&config, contents.data(), sizeof(config));
        }
        return config;
    }

    struct rig_t {
        fake::env_t         environment;
        fake::event_reset_t event_reset;
        fake::active_node_t node;

        explicit rig_t(uint8_t seed_fill = 0x42) {
            fake::rng_t::push_bytes(seed_bytes(seed_fill));
            REQUIRE(node.init(fake::make_active_cfg(0, true)) == result_t::ERR_OK);
        }
        static fake::world_t& node_world() {
            return fake::world(0);
        }
        [[nodiscard]] fake::types::node_id_t our_id() {
            return node.get_our_node_id().value();
        }
        static void rx(fake::vec_bytes_t packet) {
            node_world().inject(std::move(packet));
        }
        [[nodiscard]] uint32_t debug_counter() const {
            return node.get_debug_counter().value();
        }
    };

    fake::build_opts_t
    addressed_to(const fake::types::node_id_t& target, uint8_t sender_fill = 0xAA, uint8_t hop = 10) {
        fake::build_opts_t opts;
        opts.target = target;
        opts.sender = fake::id_of(sender_fill);
        opts.hop    = hop;
        return opts;
    }

} // namespace

// ----------------------------------------------------------------------------------------------
// lifecycle
// ----------------------------------------------------------------------------------------------

TEST_CASE("active: init without an event sink is rejected before anything is touched") {
    [[maybe_unused]] const fake::env_t environment;
    fake::active_node_t                node;

    auto config       = fake::make_active_cfg(0);
    config.event_sink = nullptr;
    CHECK(node.init(config) == result_t::ERR_INVALID_ARG);
    CHECK(fake::world(0).transport_inits == 0);
    CHECK(fake::world(0).mutex_inits == 0);
    CHECK(fake::world(0).fs_inits == 0);
    CHECK(fake::world(0).timer_inits == 0);
    CHECK(node.get_our_node_id() == std::nullopt);
}

TEST_CASE("active: lifecycle states") {
    [[maybe_unused]] const fake::env_t environment;
    fake::active_node_t                node;

    CHECK(node.deinit() == result_t::ERR_INVALID_STATE);
    fake::rng_t::push_bytes(seed_bytes(1));
    CHECK(node.init(fake::make_active_cfg(0)) == result_t::ERR_OK);
    CHECK(node.init(fake::make_active_cfg(0)) == result_t::ERR_INVALID_STATE);
    CHECK(node.deinit() == result_t::ERR_OK);
    CHECK(node.deinit() == result_t::ERR_INVALID_STATE);
}

TEST_CASE("active: init and deinit bring each platform piece up and down exactly once") {
    [[maybe_unused]] const fake::env_t environment;
    {
        fake::active_node_t node;
        fake::rng_t::push_bytes(seed_bytes(1));
        REQUIRE(node.init(fake::make_active_cfg(0)) == result_t::ERR_OK);
        const auto& node_world = fake::world(0);
        CHECK(node_world.transport_inits == 1);
        CHECK(node_world.fs_inits == 1);
        CHECK(node_world.timer_inits == 1);
        CHECK(node_world.mutex_inits == 1);
        REQUIRE(node.deinit() == result_t::ERR_OK);
        CHECK(node_world.transport_deinits == 1);
        CHECK(node_world.fs_deinits == 1);
        CHECK(node_world.timer_deinits == 1);
        CHECK(node_world.mutex_deinits == 1);
    }
    CHECK(fake::world(0).transport_deinits == 1);
}

TEST_CASE("active: nothing is available before init") {
    [[maybe_unused]] const fake::env_t environment;
    fake::active_node_t                node;

    const fake::types::node_id_t peer_id = fake::id_of(9);
    CHECK(node.get_our_node_id() == std::nullopt);
    CHECK(node.get_num_contacts() == std::nullopt);
    CHECK(node.get_debug_counter() == std::nullopt);
    CHECK_FALSE(node.is_contact_stored(peer_id));
    CHECK(node.add_contact(peer_id) == result_t::ERR_INVALID_STATE);
    CHECK(node.delete_contact(peer_id) == result_t::ERR_INVALID_STATE);
    CHECK(node.open(peer_id) == result_t::ERR_INVALID_STATE);
    CHECK(node.close(peer_id) == result_t::ERR_INVALID_STATE);
    const std::array<uint8_t, 1> message = {1};
    CHECK(node.send(peer_id, message) == result_t::ERR_INVALID_STATE);
}

TEST_CASE("active: nothing is available after deinit") {
    rig_t rig;
    (void)rig.node.deinit();
    CHECK(rig.node.get_our_node_id() == std::nullopt);
    CHECK(rig.node.get_num_contacts() == std::nullopt);
    CHECK(rig.node.add_contact(fake::id_of(1)) == result_t::ERR_INVALID_STATE);
}

TEST_CASE("active: init does not emit any application events") {
    rig_t rig;
    CHECK(fake::default_event_log().records.empty());
}

// ----------------------------------------------------------------------------------------------
// identity (spec section 4)
// ----------------------------------------------------------------------------------------------

TEST_CASE("active spec 4: first boot draws a 32 byte seed from the random source and derives the identity from it") {
    rig_t rig(0x42);
    CHECK(fake::rng_t::calls >= 1U);
    const auto config = read_config_file();
    CHECK(config.ed25519_seed == seed_filled(0x42));
    CHECK(config.ed25519_pub_key == pub_key_from_fill(0x42));
}

TEST_CASE("active spec 4: the node ID is the first 16 bytes of SHA256(public key)") {
    rig_t      rig(0x42);
    const auto expected = fake::node_id_from_pub(pub_key_from_fill(0x42));
    CHECK(rig.our_id() == expected);
    CHECK(read_config_file().node_id == expected);
}

TEST_CASE("active spec 4: two devices with different seeds get different IDs") {
    fake::types::node_id_t first_id{};
    fake::types::node_id_t second_id{};
    {
        rig_t rig(0x01);
        first_id = rig.our_id();
    }
    {
        rig_t rig(0x02);
        second_id = rig.our_id();
    }
    CHECK(first_id != second_id);
}

TEST_CASE("active spec 4: the handshake counter starts at 0") {
    rig_t rig;
    CHECK(read_config_file().handshake_counter == 0U);
}

TEST_CASE("active spec 4: first boot starts with an empty contact list") {
    rig_t rig;
    CHECK(rig.node.get_num_contacts() == 0U);
    const auto& contents = fake::world(0).files[CONTACTS_FILE];
    REQUIRE(contents.size() >= sizeof(contacts_file_header_t));
    for (const auto idx : std::views::iota(0uz, sizeof(contacts_file_header_t))) {
        CHECK(contents[idx] == 0);
    }
}

TEST_CASE("active: the config file is written last, so a power cut mid way is caught by the credential check on the "
          "next boot") {
    rig_t rig;
    REQUIRE(!fake::world(0).writes.empty());
    CHECK(fake::world(0).writes.back().file == fake::types::file_t::CONFIG);
}

TEST_CASE("active spec 4: a normal boot reloads the same identity and does not draw a new seed") {
    rig_t      rig(0x42);
    const auto first_id = rig.our_id();
    REQUIRE(rig.node.deinit() == result_t::ERR_OK);
    fake::rng_t::calls = 0;
    fake::rng_t::push_bytes(seed_bytes(0x99)); // would be used if the node wrongly regenerated its identity
    REQUIRE(rig.node.init(fake::make_active_cfg(0, false)) == result_t::ERR_OK);
    CHECK(rig.our_id() == first_id);
    CHECK(fake::rng_t::calls == 0U);
    CHECK(read_config_file().ed25519_seed == seed_filled(0x42));
}

TEST_CASE("active spec 4: a stored ID that does not match the recomputed one is rejected") {
    rig_t rig(0x42);
    REQUIRE(rig.node.deinit() == result_t::ERR_OK);
    fake::world(0).files[CONFIG_FILE][offsetof(config_file_t, node_id)] ^= 0x01;
    CHECK(rig.node.init(fake::make_active_cfg(0, false)) == result_t::ERR_INVALID_CREDENTIALS);
}

TEST_CASE("active spec 4: a corrupted seed is rejected") {
    rig_t rig(0x42);
    REQUIRE(rig.node.deinit() == result_t::ERR_OK);
    fake::world(0).files[CONFIG_FILE][offsetof(config_file_t, ed25519_seed) + 5] ^= 0x80;
    CHECK(rig.node.init(fake::make_active_cfg(0, false)) == result_t::ERR_INVALID_CREDENTIALS);
}

TEST_CASE("active spec 4: a corrupted stored public key is rejected") {
    rig_t rig(0x42);
    REQUIRE(rig.node.deinit() == result_t::ERR_OK);
    fake::world(0).files[CONFIG_FILE][offsetof(config_file_t, ed25519_pub_key) + 31] ^= 0x01;
    CHECK(rig.node.init(fake::make_active_cfg(0, false)) == result_t::ERR_INVALID_CREDENTIALS);
}

TEST_CASE("active spec 4: a missing config file is rejected on a normal boot") {
    [[maybe_unused]] const fake::env_t environment;
    fake::active_node_t                node;
    CHECK(node.init(fake::make_active_cfg(0, false)) == result_t::ERR_INVALID_CREDENTIALS);
}

TEST_CASE("active spec 4: a failed init leaves the node uninitialised and every platform piece released") {
    rig_t rig(0x42);
    REQUIRE(rig.node.deinit() == result_t::ERR_OK);
    fake::world(0).files[CONFIG_FILE][offsetof(config_file_t, node_id)] ^= 0x01;
    const int transport_inits_before = fake::world(0).transport_inits;
    REQUIRE(rig.node.init(fake::make_active_cfg(0, false)) == result_t::ERR_INVALID_CREDENTIALS);
    CHECK(rig.node.get_our_node_id() == std::nullopt);
    CHECK(rig.node.deinit() == result_t::ERR_INVALID_STATE);
    CHECK(fake::world(0).transport_inits - transport_inits_before == 1);
    CHECK(fake::world(0).transport_deinits == fake::world(0).transport_inits);
    CHECK(fake::world(0).mutex_deinits == fake::world(0).mutex_inits);
    CHECK(fake::world(0).fs_deinits == fake::world(0).fs_inits);
    CHECK(fake::world(0).timer_deinits == fake::world(0).timer_inits);
    CHECK(fake::world(0).rx_cb == nullptr);
    CHECK(fake::world(0).depth == 0);
    CHECK(fake::world(0).unbalanced == 0);
}

TEST_CASE("active: after a failed init the node can be initialised again once the files are right") {
    rig_t      rig(0x42);
    const auto good_config = fake::world(0).files[CONFIG_FILE];
    REQUIRE(rig.node.deinit() == result_t::ERR_OK);
    fake::world(0).files[CONFIG_FILE][offsetof(config_file_t, node_id)] ^= 0x01;
    REQUIRE(rig.node.init(fake::make_active_cfg(0, false)) == result_t::ERR_INVALID_CREDENTIALS);
    fake::world(0).files[CONFIG_FILE] = good_config;
    CHECK(rig.node.init(fake::make_active_cfg(0, false)) == result_t::ERR_OK);
}

TEST_CASE("active: the identity and contact data in memory are wiped on deinit") {
    rig_t      rig;
    const auto wiped_before = fake::system_t::wiped_bytes;
    (void)rig.node.deinit();
    CHECK(fake::system_t::wiped_bytes - wiped_before >= sizeof(config_file_t) + sizeof(contacts_file_header_t));
}

// ----------------------------------------------------------------------------------------------
// contacts (spec section 4)
// ----------------------------------------------------------------------------------------------

TEST_CASE("active spec 4: adding contacts counts them") {
    rig_t rig;
    for (const auto number : std::views::iota(1U, 11U)) {
        CHECK(rig.node.add_contact(contact_id(number)) == result_t::ERR_OK);
        CHECK(rig.node.get_num_contacts() == number);
    }
}

TEST_CASE("active spec 4: an added contact is stored") {
    rig_t rig;
    CHECK_FALSE(rig.node.is_contact_stored(contact_id(1)));
    CHECK(rig.node.add_contact(contact_id(1)) == result_t::ERR_OK);
    CHECK(rig.node.is_contact_stored(contact_id(1)));
    CHECK_FALSE(rig.node.is_contact_stored(contact_id(2)));
}

TEST_CASE("active spec 4: adding the same contact twice is refused and does not use another slot") {
    rig_t rig;
    CHECK(rig.node.add_contact(contact_id(1)) == result_t::ERR_OK);
    CHECK(rig.node.add_contact(contact_id(1)) == result_t::ERR_CONTACT_ALREADY_EXISTS);
    CHECK(rig.node.get_num_contacts() == 1U);
}

TEST_CASE("active spec 4: contacts that differ only in the last byte are different contacts") {
    rig_t      rig;
    const auto first  = contact_id(1);
    auto       second = first;
    second[15] ^= 1;
    CHECK(rig.node.add_contact(first) == result_t::ERR_OK);
    CHECK(rig.node.add_contact(second) == result_t::ERR_OK);
    CHECK(rig.node.get_num_contacts() == 2U);
    CHECK(rig.node.is_contact_stored(first));
    CHECK(rig.node.is_contact_stored(second));
}

TEST_CASE("active spec 4: the contact limit is MAX_CONTACTS, one more is refused") {
    rig_t rig;
    for (const auto number : std::views::iota(0U, fake::cfg::MAX_CONTACTS)) {
        REQUIRE(rig.node.add_contact(contact_id(number)) == result_t::ERR_OK);
    }
    CHECK(rig.node.get_num_contacts() == fake::cfg::MAX_CONTACTS);
    CHECK(rig.node.add_contact(contact_id(fake::cfg::MAX_CONTACTS)) == result_t::ERR_CONTACT_LIST_FULL);
    CHECK(rig.node.get_num_contacts() == fake::cfg::MAX_CONTACTS);
}

TEST_CASE("active spec 4: every contact lands in its own slot with a zero handshake counter") {
    rig_t              rig;
    constexpr uint32_t CONTACT_COUNT = 70; // spans more than one byte of the bitmask, and its high bits
    for (const auto number : std::views::iota(0U, CONTACT_COUNT)) {
        REQUIRE(rig.node.add_contact(contact_id(number)) == result_t::ERR_OK);
    }

    const auto&       contents    = fake::world(0).files[CONTACTS_FILE];
    const std::size_t header_size = sizeof(contacts_file_header_t);
    REQUIRE(contents.size() >= header_size + (CONTACT_COUNT * sizeof(contact_slot_t)));

    std::set<fake::types::node_id_t> stored_ids;
    uint32_t                         used_slots = 0;
    for (const auto slot_index : std::views::iota(0U, fake::cfg::MAX_CONTACTS)) {
        const bool is_used =
            (slot_index / 8 < header_size) && (((contents[slot_index / 8] >> (slot_index % 8)) & 1) != 0);
        if (!is_used) {
            continue;
        }
        used_slots++;
        contact_slot_t slot{};
        REQUIRE(contents.size() >= header_size + ((slot_index + 1) * sizeof(slot)));
        // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-pointer-arithmetic)
        std::memcpy(&slot, contents.data() + header_size + (slot_index * sizeof(slot)), sizeof(slot));
        CHECK(slot.handshake_counter == 0U);
        stored_ids.insert(slot.node_id);
    }
    CHECK(used_slots == CONTACT_COUNT);
    CHECK(stored_ids.size() == CONTACT_COUNT);
    for (const auto number : std::views::iota(0U, CONTACT_COUNT)) {
        CHECK(stored_ids.contains(contact_id(number)));
    }
}

TEST_CASE("active spec 4: contacts survive a restart") {
    rig_t rig;
    for (const auto number : std::views::iota(1U, 4U)) {
        REQUIRE(rig.node.add_contact(contact_id(number)) == result_t::ERR_OK);
    }
    REQUIRE(rig.node.deinit() == result_t::ERR_OK);
    REQUIRE(rig.node.init(fake::make_active_cfg(0, false)) == result_t::ERR_OK);
    CHECK(rig.node.get_num_contacts() == 3U);
    for (const auto number : std::views::iota(1U, 4U)) {
        CHECK(rig.node.is_contact_stored(contact_id(number)));
    }
    CHECK_FALSE(rig.node.is_contact_stored(contact_id(4)));
}

TEST_CASE("active spec 4: a deleted contact is gone and its slot is reusable") {
    rig_t rig;
    for (const auto number : std::views::iota(0U, fake::cfg::MAX_CONTACTS)) {
        REQUIRE(rig.node.add_contact(contact_id(number)) == result_t::ERR_OK);
    }
    CHECK(rig.node.delete_contact(contact_id(7)) == result_t::ERR_OK);
    CHECK_FALSE(rig.node.is_contact_stored(contact_id(7)));
    CHECK(rig.node.get_num_contacts() == fake::cfg::MAX_CONTACTS - 1U);
    CHECK(rig.node.add_contact(contact_id(9999)) == result_t::ERR_OK);
    CHECK(rig.node.get_num_contacts() == fake::cfg::MAX_CONTACTS);
}

TEST_CASE("active: deleting a contact that is not stored reports it") {
    rig_t rig;
    CHECK(rig.node.delete_contact(contact_id(1)) == result_t::ERR_CONTACT_NOT_EXIST);
}

TEST_CASE("active spec 4: sessions can only be opened, closed or used with stored contacts") {
    rig_t                        rig;
    const std::array<uint8_t, 3> message = {1, 2, 3};
    CHECK(rig.node.open(contact_id(1)) == result_t::ERR_CONTACT_NOT_EXIST);
    CHECK(rig.node.close(contact_id(1)) == result_t::ERR_CONTACT_NOT_EXIST);
    CHECK(rig.node.send(contact_id(1), message) == result_t::ERR_CONTACT_NOT_EXIST);
    CHECK(rig_t::node_world().sent.empty());
}

// ----------------------------------------------------------------------------------------------
// packet dispatch (spec section 6 steps 5 and 6)
// ----------------------------------------------------------------------------------------------

TEST_CASE("active spec 6.6: a packet for someone else is relayed with the hop count lowered") {
    rig_t      rig;
    const auto packet = fake::data_packet(40, addressed_to(fake::id_of(0x77), 0xAA, 8));
    rig_t::rx(packet);
    rig_t::node_world().fire_all();
    REQUIRE(rig_t::node_world().sent.size() == 1U);

    auto expected = packet;
    expected[0]   = 7;
    CHECK(rig_t::node_world().sent[0] == expected);
}

TEST_CASE("active spec 6.6: a packet for someone else is relayed even if its sender is unknown") {
    rig_t rig;
    rig_t::rx(fake::data_packet(40, addressed_to(fake::id_of(0x77), 0x01)));
    rig_t::node_world().fire_all();
    CHECK(rig_t::node_world().sent.size() == 1U);
}

TEST_CASE("active spec 6.6: every packet type for someone else is relayed") {
    rig_t      rig;
    const auto target = fake::id_of(0x77);
    rig_t::rx(fake::data_packet(30, addressed_to(target, 1)));
    rig_t::rx(fake::handshake_packet(true, addressed_to(target, 2)));
    rig_t::rx(fake::handshake_packet(false, addressed_to(target, 3)));
    rig_t::rx(fake::ack_packet(addressed_to(target, 4)));
    rig_t::rx(fake::close_packet(addressed_to(target, 5)));
    rig_t::node_world().fire_all();
    CHECK(rig_t::node_world().sent.size() == 5U);
}

TEST_CASE("active spec 6.5: a packet for this node from an unknown sender is dropped, counted and not relayed") {
    rig_t rig;
    rig_t::rx(fake::data_packet(40, addressed_to(rig.our_id(), 0x01)));
    rig_t::node_world().fire_all();
    CHECK(rig_t::node_world().sent.empty());
    CHECK(rig.debug_counter() == 1U);
}

TEST_CASE("active spec 6.5: no packet type for this node from an unknown sender is relayed or answered") {
    rig_t      rig;
    const auto our_id = rig.our_id();
    rig_t::rx(fake::data_packet(30, addressed_to(our_id, 1)));
    rig_t::rx(fake::handshake_packet(true, addressed_to(our_id, 2)));
    rig_t::rx(fake::handshake_packet(false, addressed_to(our_id, 3)));
    rig_t::rx(fake::ack_packet(addressed_to(our_id, 4)));
    rig_t::rx(fake::close_packet(addressed_to(our_id, 5)));
    rig_t::node_world().fire_all();
    CHECK(rig_t::node_world().sent.empty());
    CHECK(rig.debug_counter() == 5U);
}

TEST_CASE("active spec 6.6: a packet addressed to this node is never forwarded, even from a stored contact") {
    rig_t rig;
    REQUIRE(rig.node.add_contact(fake::id_of(0xAA)) == result_t::ERR_OK);
    rig_t::rx(fake::data_packet(40, addressed_to(rig.our_id(), 0xAA)));
    rig_t::node_world().fire_all();
    CHECK(rig_t::node_world().sent.empty());
}

TEST_CASE("active spec 6.1: a duplicate is dropped for every node, including the target") {
    rig_t      rig;
    const auto packet = fake::data_packet(40, addressed_to(rig.our_id(), 0x01));
    rig_t::rx(packet);
    CHECK(rig.debug_counter() == 1U); // unknown sender
    rig_t::rx(packet);
    CHECK(rig.debug_counter() == 2U); // duplicate
}

TEST_CASE("active spec 6.1: a duplicate of a relayed packet is relayed once") {
    rig_t      rig;
    const auto packet = fake::data_packet(40, addressed_to(fake::id_of(0x77), 0x01));
    rig_t::rx(packet);
    rig_t::rx(packet);
    rig_t::node_world().fire_all();
    CHECK(rig_t::node_world().sent.size() == 1U);
    CHECK(rig.debug_counter() == 1U);
}

TEST_CASE("active spec 11: bad packets are dropped and counted before the target check") {
    rig_t      rig;
    const auto our_id = rig.our_id();

    auto unknown_version    = addressed_to(our_id, 1);
    unknown_version.version = 2;
    rig_t::rx(fake::data_packet(30, unknown_version));

    auto wrong_id     = addressed_to(our_id, 2);
    wrong_id.valid_id = false;
    rig_t::rx(fake::data_packet(30, wrong_id));

    rig_t::rx(fake::build_packet(7, fake::payload_of_size(30), addressed_to(our_id, 3)));
    rig_t::rx(fake::data_packet(30, addressed_to(our_id, 4, 11)));
    rig_t::rx(fake::vec_bytes_t(5, 0));
    CHECK(rig.debug_counter() == 5U);
    rig_t::node_world().fire_all();
    CHECK(rig_t::node_world().sent.empty());
}

TEST_CASE("active spec 5.1: reserved bits of byte 0 and the reserved byte do not stop a packet being relayed") {
    rig_t rig;
    auto  opts         = addressed_to(fake::id_of(0x77), 1, 5);
    opts.reserved_bits = 0xC;
    opts.reserved_byte = 0x33;
    rig_t::rx(fake::data_packet(30, opts));
    rig_t::node_world().fire_all();
    REQUIRE(rig_t::node_world().sent.size() == 1U);
    CHECK(rig_t::node_world().sent[0][0] == 0xC4);
    CHECK(rig_t::node_world().sent[0][10] == 0x33);
}

TEST_CASE("active spec 6.7: the relay delay of an active node is within 0 to 250 ms") {
    rig_t rig;
    for (const auto fill : std::views::iota(1, 9)) {
        rig_t::rx(fake::data_packet(20, addressed_to(fake::id_of(0x77), static_cast<uint8_t>(fill))));
    }
    REQUIRE(rig_t::node_world().requested_timeouts.size() == 8U);
    for (const auto delay_ms : rig_t::node_world().requested_timeouts) {
        CHECK(delay_ms <= 250U);
    }
}

TEST_CASE("active spec 6.7: hop count 0 for someone else is not relayed") {
    rig_t rig;
    rig_t::rx(fake::data_packet(30, addressed_to(fake::id_of(0x77), 1, 0)));
    CHECK(rig_t::node_world().pending() == 0U);
}

TEST_CASE(
    "active: relay queue limit applies to active nodes too, and a dropped packet can be relayed when heard again") {
    rig_t rig;
    for (const auto idx : std::views::iota(0U, fake::cfg::MAX_PENDING_PACKETS_TO_RELAY)) {
        rig_t::rx(fake::data_packet(20, addressed_to(fake::id_of(0x77), static_cast<uint8_t>(idx + 1))));
    }
    const auto late = fake::data_packet(20, addressed_to(fake::id_of(0x77), 0xEE));
    rig_t::rx(late);
    CHECK(rig_t::node_world().pending() == fake::cfg::MAX_PENDING_PACKETS_TO_RELAY);
    rig_t::node_world().fire_all();
    rig_t::rx(late);
    rig_t::node_world().fire_all();
    CHECK(rig_t::node_world().sent.size() == fake::cfg::MAX_PENDING_PACKETS_TO_RELAY + 1U);
}

TEST_CASE("active spec 10: a relay timer firing touches node state and must run under the lock (race)") {
    rig_t rig;
    rig_t::rx(fake::data_packet(30, addressed_to(fake::id_of(0x77), 1)));
    rig_t::node_world().fire_all();
    REQUIRE(rig_t::node_world().sent_mutex_depth.size() == 1U);
    CHECK(rig_t::node_world().sent_mutex_depth[0] >= 1);
}

TEST_CASE("active: a relay timer firing inside create_start_timer does not leak the relay slot (race)") {
    rig_t rig;
    rig_t::node_world().sync_fire = true;
    for (const auto idx : std::views::iota(0U, fake::cfg::MAX_PENDING_PACKETS_TO_RELAY * 2)) {
        rig_t::rx(fake::data_packet(20, addressed_to(fake::id_of(0x77), static_cast<uint8_t>(idx + 1))));
    }
    CHECK(rig_t::node_world().sent.size() == fake::cfg::MAX_PENDING_PACKETS_TO_RELAY * 2);
}

TEST_CASE("active: the lock is always released, and every take has a give") {
    rig_t rig;
    rig_t::rx(fake::data_packet(30, addressed_to(fake::id_of(0x77), 1)));
    rig_t::rx(fake::data_packet(30, addressed_to(rig.our_id(), 2)));
    rig_t::rx(fake::vec_bytes_t(3, 0));
    (void)rig.node.add_contact(contact_id(1));
    (void)rig.node.get_num_contacts();
    (void)rig.node.get_our_node_id();
    (void)rig.node.is_contact_stored(contact_id(1));
    (void)rig.node.open(contact_id(2));
    rig_t::node_world().fire_all();
    CHECK(rig_t::node_world().depth == 0);
    CHECK(rig_t::node_world().unbalanced == 0);
    CHECK(rig_t::node_world().takes == rig_t::node_world().gives);
}

TEST_CASE("active: deinit cancels pending relays and stops reception") {
    rig_t rig;
    rig_t::rx(fake::data_packet(30, addressed_to(fake::id_of(0x77), 1)));
    REQUIRE(rig_t::node_world().pending() == 1U);
    REQUIRE(rig.node.deinit() == result_t::ERR_OK);
    CHECK(rig_t::node_world().pending() == 0U);
    CHECK(rig_t::node_world().rx_cb == nullptr);
}

TEST_CASE("active: a node never transmits on its own while idle") {
    rig_t rig;
    fake::system_t::now += 3U * 3600U * 1000U;
    rig_t::node_world().fire_all();
    CHECK(rig_t::node_world().sent.empty());
}
