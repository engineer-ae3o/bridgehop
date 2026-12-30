// Tests for active/node.hpp
// The node owns the lifecycle (init, identity, contacts) and the locking, and forwards the rest to the session code.
// Session behaviour itself is tested in tests/src/session.cpp. Here we only check what the node adds on top.

#include "platform.hpp"
#include "helpers.hpp"

#include "active/node.hpp"
#include "utils/constants.hpp"

#include <array>
#include <cstring>
#include <algorithm>


namespace {

    using node_t   = bhop::active::node_t<fake::transport_t,
                                          fake::filesystem_t,
                                          fake::timers_t,
                                          fake::mutex_t,
                                          fake::aes_t,
                                          fake::ed25519_t,
                                          fake::x25519_t,
                                          fake::rng_t,
                                          fake::sha256_t,
                                          fake::system_t>;
    using config_t = bhop::active::config_t<fake::transport_t, fake::filesystem_t, fake::timers_t, fake::mutex_t>;
    using err_t    = bhop::types::error_t;

    using helpers::event_log_t;
    using helpers::peer_t;
    namespace offset = helpers::offset;

    constexpr std::array<uint8_t, 3> MESSAGE_TO_PEER = {1, 2, 3};

    constexpr uint8_t PEER_SEED_BYTE     = 0x42;
    constexpr uint8_t STARTING_HOP_COUNT = 0x05;

    constexpr config_t make_config(event_log_t& events, bool is_first_boot = true) {
        return {
            .is_first_boot = is_first_boot,
            .event_sink    = event_log_t::sink,
            .arg           = &events,
            .transport     = fake::transport_t{},
            .filesystem    = fake::filesystem_t{},
            .timer         = fake::timers_t{},
            .mutex         = fake::mutex_t{},
        };
    }

    // The n-th distinct ID
    constexpr bhop::types::node_id_t make_numbered_id(uint32_t n) {
        bhop::types::node_id_t node_id{};
        node_id[0] = static_cast<uint8_t>(n);
        node_id[1] = static_cast<uint8_t>(n >> 8);
        node_id[2] = 0xC0;
        return node_id;
    }

    // Boots a node once so an identity is saved in the config file, then shuts it down
    void save_an_identity(event_log_t& events) {
        node_t node(make_config(events, true));
        REQUIRE(node.init() == err_t::ERR_OK);
    }

    // Flips every bit of one byte in the config file
    void corrupt_config_file(uint32_t offset) {
        fake::filesystem_t filesystem;
        uint8_t            byte = 0;
        filesystem.read(bhop::types::file_t::CONFIG, std::span<uint8_t>{&byte, 1}, offset);
        byte = static_cast<uint8_t>(byte ^ 0xFF);
        filesystem.write(bhop::types::file_t::CONFIG, std::span<const uint8_t>{&byte, 1}, offset);
    }

} // namespace

TEST_CASE("first boot creates an identity and saves it (spec 4)") {
    fake::reset_all();
    event_log_t events;
    node_t      node(make_config(events));
    REQUIRE(node.init() == err_t::ERR_OK);

    const auto node_id = node.get_our_node_id();
    REQUIRE(node_id.has_value());

    bhop::active::config_file_t stored;
    std::ranges::copy_n(fake::filesystem_t::contents(bhop::types::file_t::CONFIG).data(),
                        sizeof(stored),
                        reinterpret_cast<uint8_t*>(&stored));

    // Handshake counter starts at 1
    CHECK(stored.handshake_counter == 1u);

    // Public key comes from the seed
    bhop::types::ed25519_key_t expected_pub_key;
    fake::ed25519_t::get_pub_key_from_seed(stored.ed25519_seed, expected_pub_key);
    CHECK(stored.ed25519_pub_key == expected_pub_key);

    // Node ID is the first 12 bytes of the SHA256 of the public key
    bhop::types::sha256_digest_t digest;
    fake::sha256_t::hash(expected_pub_key, {}, digest);

    CHECK(std::memcmp(stored.node_id.data(), digest.data(), bhop::constants::NODE_ID_LEN_BYTES) == 0);
    CHECK(stored.node_id == node_id.value());
}

TEST_CASE("init refuses a config without an event sink") {
    fake::reset_all();
    event_log_t events;

    config_t config   = make_config(events);
    config.event_sink = nullptr;
    node_t node(std::move(config));

    CHECK(node.init() == err_t::ERR_INVALID_ARG);
    CHECK_FALSE(node.get_our_node_id().has_value());
}

TEST_CASE("init and deinit") {
    fake::reset_all();
    event_log_t events;
    node_t      node(make_config(events));

    SUBCASE("deinit before init fails") {
        CHECK(node.deinit() == err_t::ERR_INVALID_STATE);
    }
    SUBCASE("init works once") {
        CHECK(node.init() == err_t::ERR_OK);
        CHECK(node.init() == err_t::ERR_INVALID_STATE);
    }
    SUBCASE("init sets up the platform and deinit tears it down") {
        REQUIRE(node.init() == err_t::ERR_OK);
        CHECK(fake::transport_t::is_initialized);
        CHECK(fake::timers_t::is_initialized);

        CHECK(node.deinit() == err_t::ERR_OK);
        CHECK_FALSE(fake::transport_t::is_initialized);
        CHECK_FALSE(fake::timers_t::is_initialized);
        CHECK(node.deinit() == err_t::ERR_INVALID_STATE);
    }
}

TEST_CASE("the identity survives a reboot") {
    fake::reset_all();
    event_log_t            events;
    bhop::types::node_id_t first_id{};
    {
        node_t node(make_config(events, true));
        REQUIRE(node.init() == err_t::ERR_OK);
        REQUIRE(node.get_our_node_id().has_value());
        first_id = node.get_our_node_id().value();
    }

    node_t rebooted(make_config(events, false));
    REQUIRE(rebooted.init() == err_t::ERR_OK);

    CHECK(rebooted.get_our_node_id().value() == first_id);
}

TEST_CASE("contacts survive a reboot") {
    fake::reset_all();
    event_log_t  events;
    const peer_t peer(PEER_SEED_BYTE);
    {
        node_t node(make_config(events, true));
        REQUIRE(node.init() == err_t::ERR_OK);
        REQUIRE(node.add_contact(peer.node_id()) == err_t::ERR_OK);
    }

    node_t rebooted(make_config(events, false));
    REQUIRE(rebooted.init() == err_t::ERR_OK);

    CHECK(rebooted.is_contact_stored(peer.node_id()));
}

TEST_CASE("init fails when the saved identity is damaged") {
    fake::reset_all();
    event_log_t events;
    save_an_identity(events);

    SUBCASE("node ID") {
        corrupt_config_file(8);
    }
    SUBCASE("seed") {
        corrupt_config_file(20);
    }
    SUBCASE("public key") {
        corrupt_config_file(52);
    }
    SUBCASE("handshake counter below the starting value") {
        fake::filesystem_t           filesystem;
        const std::array<uint8_t, 8> zero{};
        filesystem.write(bhop::types::file_t::CONFIG, zero, 0);
    }

    node_t node(make_config(events, false));
    CHECK(node.init() == err_t::ERR_INVALID_CREDENTIALS);

    // The node is not usable and has released the platform again
    CHECK_FALSE(node.get_our_node_id().has_value());
    CHECK_FALSE(fake::transport_t::is_initialized);
}

TEST_CASE("nothing works before init") {
    fake::reset_all();
    event_log_t  events;
    node_t       node(make_config(events));
    const peer_t peer(PEER_SEED_BYTE);

    CHECK(node.open(peer.node_id()) == err_t::ERR_INVALID_STATE);
    CHECK(node.close(peer.node_id()) == err_t::ERR_INVALID_STATE);
    CHECK(node.add_contact(peer.node_id()) == err_t::ERR_INVALID_STATE);
    CHECK(node.delete_contact(peer.node_id()) == err_t::ERR_INVALID_STATE);
    CHECK_FALSE(node.is_contact_stored(peer.node_id()));

    const auto result = node.send(peer.node_id(), MESSAGE_TO_PEER);
    REQUIRE_FALSE(result.has_value());
    CHECK(result.error() == err_t::ERR_INVALID_STATE);

    CHECK_FALSE(node.get_num_contacts().has_value());
    CHECK_FALSE(node.get_our_node_id().has_value());
    CHECK_FALSE(node.get_debug_counter().has_value());
}

TEST_CASE("getters stop working after deinit") {
    fake::reset_all();
    event_log_t events;
    node_t      node(make_config(events));
    REQUIRE(node.init() == err_t::ERR_OK);
    REQUIRE(node.get_our_node_id().has_value());

    REQUIRE(node.deinit() == err_t::ERR_OK);

    CHECK_FALSE(node.get_our_node_id().has_value());
    CHECK_FALSE(node.get_num_contacts().has_value());
}

TEST_CASE("contacts") {
    fake::reset_all();
    event_log_t events;
    node_t      node(make_config(events));
    REQUIRE(node.init() == err_t::ERR_OK);
    const peer_t peer(PEER_SEED_BYTE);

    SUBCASE("a new node has no contacts") {
        CHECK(node.get_num_contacts().value() == 0u);
        CHECK_FALSE(node.is_contact_stored(peer.node_id()));
    }
    SUBCASE("add") {
        CHECK(node.add_contact(peer.node_id()) == err_t::ERR_OK);
        CHECK(node.is_contact_stored(peer.node_id()));
        CHECK(node.get_num_contacts().value() == 1u);
        CHECK(node.add_contact(peer.node_id()) == err_t::ERR_CONTACT_ALREADY_EXISTS);
    }
    SUBCASE("delete") {
        REQUIRE(node.add_contact(peer.node_id()) == err_t::ERR_OK);
        CHECK(node.delete_contact(peer.node_id()) == err_t::ERR_OK);
        CHECK_FALSE(node.is_contact_stored(peer.node_id()));
        CHECK(node.delete_contact(peer.node_id()) == err_t::ERR_CONTACT_NOT_EXIST);
    }
    SUBCASE("the list has a maximum size") {
        for (uint32_t i = 0; i < bhop::config::MAX_CONTACTS; i++) {
            REQUIRE(node.add_contact(make_numbered_id(i)) == err_t::ERR_OK);
            REQUIRE(node.get_num_contacts().value() == (i + 1));
        }
        CHECK(node.add_contact(peer.node_id()) == err_t::ERR_CONTACT_LIST_FULL);
        CHECK(node.get_num_contacts().value() == bhop::config::MAX_CONTACTS);
    }
}

TEST_CASE("a node cannot be its own contact or peer") {
    fake::reset_all();
    event_log_t events;
    node_t      node(make_config(events));
    REQUIRE(node.init() == err_t::ERR_OK);
    const auto own_id = node.get_our_node_id().value();

    CHECK(node.add_contact(own_id) == err_t::ERR_INVALID_ARG);
    CHECK(node.delete_contact(own_id) == err_t::ERR_INVALID_ARG);
    CHECK(node.open(own_id) == err_t::ERR_INVALID_ARG);
    CHECK(node.close(own_id) == err_t::ERR_INVALID_ARG);
    CHECK_FALSE(node.is_contact_stored(own_id));

    const auto result = node.send(own_id, MESSAGE_TO_PEER);
    REQUIRE_FALSE(result.has_value());
    CHECK(result.error() == err_t::ERR_INVALID_ARG);
}

TEST_CASE("open, send and close only work with contacts") {
    fake::reset_all();
    event_log_t events;
    node_t      node(make_config(events));
    REQUIRE(node.init() == err_t::ERR_OK);
    const peer_t stranger(PEER_SEED_BYTE);

    CHECK(node.get_num_contacts().value() == 0);
    CHECK(node.open(stranger.node_id()) == err_t::ERR_CONTACT_NOT_EXIST);
    CHECK(node.close(stranger.node_id()) == err_t::ERR_CONTACT_NOT_EXIST);

    const auto result = node.send(stranger.node_id(), MESSAGE_TO_PEER);
    REQUIRE_FALSE(result.has_value());
    CHECK(result.error() == err_t::ERR_CONTACT_NOT_EXIST);

    CHECK(fake::transport_t::sent_count == 0u);
}

TEST_CASE("open starts a handshake with a contact") {
    fake::reset_all();
    event_log_t events;
    node_t      node(make_config(events));
    REQUIRE(node.init() == err_t::ERR_OK);

    const peer_t peer(PEER_SEED_BYTE);
    REQUIRE(node.add_contact(peer.node_id()) == err_t::ERR_OK);

    REQUIRE(node.open(peer.node_id()) == err_t::ERR_OK);
    REQUIRE(fake::transport_t::sent_count == 1u);

    const auto packet = fake::transport_t::sent_packet(0);
    CHECK(packet.size() == 146u);
    CHECK(packet[offset::FRAME_BYTE] == bhop::constants::HANDSHAKE_INITIATE_PACKET_FRAME_BYTE);
    CHECK(fake::transport_t::sent_count == 1u);

    SUBCASE("a second open reports that the session is pending") {
        CHECK(node.open(peer.node_id()) == err_t::ERR_SESSION_PENDING);
        CHECK(fake::transport_t::sent_count == 1u);
    }
}

TEST_CASE("send to a contact without a session starts a handshake") {
    fake::reset_all();
    event_log_t events;
    node_t      node(make_config(events));
    REQUIRE(node.init() == err_t::ERR_OK);

    const peer_t peer(PEER_SEED_BYTE);
    REQUIRE(node.add_contact(peer.node_id()) == err_t::ERR_OK);

    const auto result = node.send(peer.node_id(), MESSAGE_TO_PEER);
    REQUIRE_FALSE(result.has_value());
    CHECK(result.error() == err_t::ERR_SESSION_PENDING);

    REQUIRE(fake::transport_t::sent_count == 1u);
    CHECK(fake::transport_t::sent_packet(0)[offset::FRAME_BYTE] ==
          bhop::constants::HANDSHAKE_INITIATE_PACKET_FRAME_BYTE);
}

TEST_CASE("send refuses an empty message") {
    fake::reset_all();
    event_log_t events;
    node_t      node(make_config(events));
    REQUIRE(node.init() == err_t::ERR_OK);

    const peer_t peer(PEER_SEED_BYTE);
    REQUIRE(node.add_contact(peer.node_id()) == err_t::ERR_OK);

    const auto result = node.send(peer.node_id(), {});
    REQUIRE_FALSE(result.has_value());
    CHECK(result.error() == err_t::ERR_INVALID_SIZE);
}

TEST_CASE("close") {
    fake::reset_all();
    event_log_t events;
    node_t      node(make_config(events));

    REQUIRE(node.init() == err_t::ERR_OK);
    const peer_t peer(PEER_SEED_BYTE);
    REQUIRE(node.add_contact(peer.node_id()) == err_t::ERR_OK);

    SUBCASE("without a session") {
        CHECK(node.close(peer.node_id()) == err_t::ERR_SESSION_NOT_EXIST_WITH_PEER);
    }
    SUBCASE("a pending session cannot be closed politely") {
        REQUIRE(node.open(peer.node_id()) == err_t::ERR_OK);
        CHECK(node.close(peer.node_id()) == err_t::ERR_SESSION_PENDING);
        CHECK(events.count == 0u);
    }
    SUBCASE("a pending session can be dropped by force") {
        REQUIRE(node.open(peer.node_id()) == err_t::ERR_OK);
        CHECK(node.close(peer.node_id(), true) == err_t::ERR_OK);

        REQUIRE(events.count_of(bhop::active::event_t::SESSION_FAILED_TO_OPEN) == 1u);
        REQUIRE(events.last_of(bhop::active::event_t::SESSION_FAILED_TO_OPEN) != nullptr);
        CHECK(events.last_of(bhop::active::event_t::SESSION_FAILED_TO_OPEN)->peer == peer.node_id());
    }
}

TEST_CASE("deleting a contact drops its session") {
    fake::reset_all();
    event_log_t events;
    node_t      node(make_config(events));

    REQUIRE(node.init() == err_t::ERR_OK);
    const peer_t peer(PEER_SEED_BYTE);

    REQUIRE(node.add_contact(peer.node_id()) == err_t::ERR_OK);
    REQUIRE(node.open(peer.node_id()) == err_t::ERR_OK);

    CHECK(node.delete_contact(peer.node_id()) == err_t::ERR_OK);

    CHECK(events.count_of(bhop::active::event_t::SESSION_FAILED_TO_OPEN) == 1u);
    CHECK_FALSE(node.is_contact_stored(peer.node_id()));
}

TEST_CASE("deinit drops every session") {
    fake::reset_all();
    event_log_t events;
    node_t      node(make_config(events));

    REQUIRE(node.init() == err_t::ERR_OK);
    const peer_t peer(PEER_SEED_BYTE);

    REQUIRE(node.add_contact(peer.node_id()) == err_t::ERR_OK);
    REQUIRE(node.open(peer.node_id()) == err_t::ERR_OK);

    REQUIRE(node.deinit() == err_t::ERR_OK);

    CHECK(events.count_of(bhop::active::event_t::SESSION_FAILED_TO_OPEN) == 1u);
    CHECK(fake::timers_t::count == 0u);
}

// packet reception

TEST_CASE("a packet for someone else is relayed") {
    fake::reset_all();
    event_log_t events;
    node_t      node(make_config(events));

    REQUIRE(node.init() == err_t::ERR_OK);
    const auto packet = helpers::make_foreign_packet(STARTING_HOP_COUNT, 1);

    fake::transport_t::inject(packet.span());
    CHECK(fake::timers_t::count == 1u);

    fake::timers_t::fire_all();
    REQUIRE(fake::transport_t::sent_count == 1u);

    const auto sent = fake::transport_t::sent_packet(0);
    CHECK(sent[0] == (STARTING_HOP_COUNT - 1));
    CHECK(std::memcmp(sent.data() + 1, packet.bytes.data() + 1, packet.size - 1) == 0);
}

TEST_CASE("a packet that was already heard is dropped") {
    fake::reset_all();
    event_log_t events;
    node_t      node(make_config(events));
    REQUIRE(node.init() == err_t::ERR_OK);

    fake::transport_t::inject(helpers::make_foreign_packet(STARTING_HOP_COUNT, 1).span());
    CHECK(fake::timers_t::count == 1u);
    CHECK(node.get_debug_counter().value() == 0u);

    fake::transport_t::inject(helpers::make_foreign_packet(STARTING_HOP_COUNT, 1).span());
    CHECK(fake::timers_t::count == 1u);
    CHECK(node.get_debug_counter().value() == 1u);
}

TEST_CASE("a packet with a hop count of 0 is not relayed") {
    fake::reset_all();
    event_log_t events;
    node_t      node(make_config(events));
    REQUIRE(node.init() == err_t::ERR_OK);

    fake::transport_t::inject(helpers::make_foreign_packet(0x00, 1).span());
    CHECK(fake::timers_t::count == 0u);
}

TEST_CASE("packets with a bad size are counted but not relayed") {
    fake::reset_all();
    event_log_t events;
    node_t      node(make_config(events));
    REQUIRE(node.init() == err_t::ERR_OK);

    SUBCASE("shorter than 2 bytes") {
        fake::transport_t::inject(helpers::make_foreign_packet(STARTING_HOP_COUNT, 1, 1).span());
    }
    SUBCASE("larger than the MTU") {
        const std::array<uint8_t, bhop::config::TRANSPORT_MTU_BYTES + 1> too_big{0x05, 0x01};
        fake::transport_t::inject(too_big);
    }

    CHECK(fake::timers_t::count == 0u);
    CHECK(node.get_debug_counter().value() == 1u);
}

TEST_CASE("a handshake from a contact is answered and not relayed") {
    fake::reset_all();
    event_log_t events;
    node_t      node(make_config(events));
    REQUIRE(node.init() == err_t::ERR_OK);

    const auto our_id = node.get_our_node_id().value();
    peer_t     peer(PEER_SEED_BYTE);
    REQUIRE(node.add_contact(peer.node_id()) == err_t::ERR_OK);

    fake::transport_t::inject(peer.build_initiation(our_id, 1).span());
    CHECK(fake::transport_t::sent_count == 1u);

    REQUIRE(fake::transport_t::sent_count == 1u);
    const auto response = fake::transport_t::sent_packet(0);
    CHECK(response.size() == 146u);
    CHECK(response[offset::FRAME_BYTE] == bhop::constants::HANDSHAKE_RESPONSE_PACKET_FRAME_BYTE);
    CHECK(node.get_debug_counter().value() == 0u);

    SUBCASE("the session is now pending: nothing can be sent on it yet") {
        const auto result = node.send(peer.node_id(), MESSAGE_TO_PEER);
        REQUIRE_FALSE(result.has_value());
        CHECK(result.error() == err_t::ERR_SESSION_PENDING);
        CHECK(fake::transport_t::sent_count == 1u);
    }
}

TEST_CASE("a handshake from someone who is not a contact is relayed") {
    fake::reset_all();
    event_log_t events;
    node_t      node(make_config(events));
    REQUIRE(node.init() == err_t::ERR_OK);

    const auto our_id = node.get_our_node_id().value();
    peer_t     stranger(PEER_SEED_BYTE);

    fake::transport_t::inject(stranger.build_initiation(our_id, 1).span());
    CHECK(fake::transport_t::sent_count == 0u);
    CHECK(fake::timers_t::count == 1u);
}

TEST_CASE("a handshake that fails its checks is relayed and counted") {
    fake::reset_all();
    event_log_t events;
    node_t      node(make_config(events));
    REQUIRE(node.init() == err_t::ERR_OK);

    const auto our_id = node.get_our_node_id().value();
    peer_t     peer(PEER_SEED_BYTE);
    REQUIRE(node.add_contact(peer.node_id()) == err_t::ERR_OK);

    auto packet = peer.build_initiation(our_id, 1);
    packet.bytes[offset::HS_SIG_R] ^= 0xFF; // damage the signature

    fake::transport_t::inject(packet.span());

    CHECK(fake::transport_t::sent_count == 0u);
    CHECK(fake::timers_t::count == 1u);
    CHECK(node.get_debug_counter().value() == 1u);
}

TEST_CASE("every public call takes and releases the mutex exactly once") {
    fake::reset_all();
    event_log_t events;
    node_t      node(make_config(events));
    REQUIRE(node.init() == err_t::ERR_OK);

    const auto our_id = node.get_our_node_id().value();
    peer_t     peer(PEER_SEED_BYTE);

    REQUIRE(node.add_contact(peer.node_id()) == err_t::ERR_OK);
    REQUIRE(node.open(peer.node_id()) == err_t::ERR_OK);

    [[maybe_unused]] auto ret = node.send(peer.node_id(), MESSAGE_TO_PEER);
    REQUIRE(node.close(peer.node_id(), true) == err_t::ERR_OK);

    (void)node.is_contact_stored(peer.node_id());
    (void)node.get_num_contacts();
    (void)node.get_debug_counter();

    fake::transport_t::inject(peer.build_initiation(our_id, 1).span());
    REQUIRE(node.delete_contact(peer.node_id()) == err_t::ERR_OK);

    CHECK(fake::mutex_t::depth == 0u);
    // Taking a non recursive mutex twice would deadlock
    CHECK(fake::mutex_t::max_depth == 1u);
    CHECK(fake::mutex_t::take_count == fake::mutex_t::give_count);
}
