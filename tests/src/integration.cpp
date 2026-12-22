// Integration tests: two active nodes (A, B) and one passive node (P), with OpenSSL crypto.
//
//        A <------> P <------> B          A and B cannot hear each other, every packet goes through P
//
// A few tests add a direct A <-> B link to get a second path.
//
// How a test works:
//   - network_t builds the world and the three nodes. A and B know each other as contacts.
//   - The test calls the public API of a node (open, send, close, ...).
//   - world.run_for(ms) moves the virtual clock forward and runs every timer and every packet delivery
//     that falls in that time, in order. Nothing happens while the test is not inside run_for().
//   - Then the test looks at what came out: events of each node, packets each node put on the air,
//     timers it needed.
//
// Everything is seeded: a failing run can be repeated with the same seed. The seed sweep prints the seed.
//
// Timing used below: a relay waits up to 5 s, so one hop through P costs at most ~5 s.
// A handshake (two hops) fits in 20 s, a message with its confirmation fits in 30 s.

#include "sim_world.hpp"

#include <array>
#include <cstring>


namespace {

    namespace offset = helpers::offset;
    using err_t      = bhop::types::error_t;
    using reason_t   = bhop::types::close_reason_t;

    using bhop::active::event_t;

    // Names for the nodes of the three node tests
    constexpr uint32_t NODE_A = 0;
    constexpr uint32_t NODE_P = 1;
    constexpr uint32_t NODE_B = 2;

    constexpr uint32_t SECOND = 1000;

    constexpr std::array<uint8_t, 5> HELLO = {1, 2, 3, 4, 5};
    constexpr std::array<uint8_t, 3> OTHER = {9, 8, 7};

    // Frame bytes (type in the high nibble, version 1 in the low nibble)
    constexpr uint8_t DATA       = 0x01;
    constexpr uint8_t INITIATION = 0x11;
    constexpr uint8_t RESPONSE   = 0x21;
    constexpr uint8_t ACK        = 0x31;
    constexpr uint8_t CLOSE      = 0x41;

    struct network_t {
        sim::world_t world;

        sim::active_harness_t  active_node_a;
        sim::active_harness_t  active_node_b;
        sim::passive_harness_t passive_node;

        explicit network_t(uint32_t seed, bool a_hears_b = false, bool b_knows_a = true)
            : world(seed), active_node_a(world, NODE_A), active_node_b(world, NODE_B), passive_node(world, NODE_P) {
            world.set_link(NODE_A, NODE_P, true);
            world.set_link(NODE_P, NODE_B, true);
            if (a_hears_b) {
                world.set_link(NODE_A, NODE_B, true);
            }
            active_node_a.add_contact(active_node_b.id());
            if (b_knows_a) {
                active_node_b.add_contact(active_node_a.id());
            }
        }
    };

    // Every lock was released, and no node ever took its mutex twice in a row (that would deadlock a real one)
    void check_locking(network_t& network) {
        const auto check = [](const sim::mutex_state_t& lock) {
            CHECK(lock.depth == 0u);
            CHECK(lock.max_depth <= 1u);
            CHECK(lock.takes == lock.gives);
        };
        check(network.active_node_a.lock);
        check(network.passive_node.lock);
        check(network.active_node_b.lock);
    }

    // No node needed more timers at once than the config promises the platform will provide
    void check_timer_budget(network_t& network) {
        CHECK(network.world.peak_timers(NODE_A) <= bhop::config::MAX_TIMERS_PER_ACTIVE_NODES);
        CHECK(network.world.peak_timers(NODE_B) <= bhop::config::MAX_TIMERS_PER_ACTIVE_NODES);
        CHECK(network.world.peak_timers(NODE_P) <= bhop::config::MAX_TIMERS_PER_PASSIVE_NODES);
    }

    // A opens a session to B and sends one message. When this returns both ends have an established session.
    void establish(network_t& network) {
        REQUIRE(network.active_node_a.node->open(network.active_node_b.id()) == err_t::ERR_OK);
        network.world.run_for(20 * SECOND);
        REQUIRE(network.active_node_a.events.count_of(event_t::SESSION_OPENED) == 1u);

        REQUIRE(network.active_node_a.node->send(network.active_node_b.id(), HELLO).has_value());
        network.world.run_for(30 * SECOND);
        REQUIRE(network.active_node_b.events.has_message_received(HELLO));
        REQUIRE(network.active_node_a.events.count_of(event_t::MESSAGE_SENT) == 1u);
    }

    // Drops every confirmation that is on its way to A
    bool drop_acks_for_a(void*, uint32_t, uint32_t to, std::span<const uint8_t> packet) {
        return to == NODE_A && packet[offset::FRAME_BYTE] == ACK;
    }

} // namespace

// start up

TEST_CASE("the nodes start with their own identity and their contacts") {
    network_t network(1);

    CHECK(network.active_node_a.id() != network.active_node_b.id());
    CHECK(network.active_node_a.node->is_contact_stored(network.active_node_b.id()));
    CHECK(network.active_node_b.node->is_contact_stored(network.active_node_a.id()));
    CHECK(network.active_node_a.node->get_num_contacts().value() == 1u);

    // Nothing is sent before somebody asks for it
    CHECK(network.world.count_tx(NODE_A) == 0u);
    CHECK(network.world.count_tx(NODE_B) == 0u);
    CHECK(network.world.count_tx(NODE_P) == 0u);
}

// handshake

TEST_CASE("a session opens across the passive relay") {
    network_t network(1);
    REQUIRE(network.active_node_a.node->open(network.active_node_b.id()) == err_t::ERR_OK);

    network.world.run_for(20 * SECOND);

    REQUIRE(network.active_node_a.events.count_of(event_t::SESSION_OPENED) == 1u);
    CHECK(network.active_node_a.events.last_of(event_t::SESSION_OPENED)->peer == network.active_node_b.id());

    SUBCASE("every packet crossed the relay exactly once") {
        CHECK(network.world.count_tx(NODE_A, INITIATION) == 1u);
        CHECK(network.world.count_tx(NODE_B, RESPONSE) == 1u);
        CHECK(network.world.count_tx(NODE_P, INITIATION) == 1u);
        CHECK(network.world.count_tx(NODE_P, RESPONSE) == 1u);

        // Nobody sent anything else: the echo of a node's own packet is not relayed again
        CHECK(network.world.count_tx(NODE_A) == 1u);
        CHECK(network.world.count_tx(NODE_B) == 1u);
        CHECK(network.world.count_tx(NODE_P) == 2u);
    }
    SUBCASE("the relay lowered the hop count by one and changed nothing else") {
        const auto original = network.world.find_tx(NODE_A, INITIATION);
        const auto relayed  = network.world.find_tx(NODE_P, INITIATION);
        REQUIRE(original.has_value());
        REQUIRE(relayed.has_value());
        REQUIRE(relayed->size == original->size);

        CHECK(relayed->bytes[offset::HOP_COUNT] + 1 == original->bytes[offset::HOP_COUNT]);
        CHECK(std::memcmp(relayed->bytes.data() + 1, original->bytes.data() + 1, original->size - 1) == 0);
    }
    SUBCASE("a node that hears the relay of its own packet drops it") {
        CHECK(network.active_node_a.node->get_debug_counter().value() >= 1u);
        CHECK(network.active_node_b.node->get_debug_counter().value() >= 1u);
    }

    check_locking(network);
    check_timer_budget(network);
}

TEST_CASE("a handshake fails when the path is cut, and works once the path is back") {
    network_t network(1);
    network.world.set_link(NODE_P, NODE_B, false);
    REQUIRE(network.active_node_a.node->open(network.active_node_b.id()) == err_t::ERR_OK);

    network.world.run_for(bhop::config::HANDSHAKE_TIMEOUT_MS + (10 * SECOND));

    REQUIRE(network.active_node_a.events.count_of(event_t::SESSION_FAILED_TO_OPEN) == 1u);
    CHECK(network.active_node_a.events.last_of(event_t::SESSION_FAILED_TO_OPEN)->peer == network.active_node_b.id());
    CHECK(network.active_node_b.events.count == 0u);
    CHECK(network.world.count_tx(NODE_P, INITIATION) == 1u); // P did its part

    network.world.set_link(NODE_P, NODE_B, true);
    REQUIRE(network.active_node_a.node->open(network.active_node_b.id()) == err_t::ERR_OK);
    network.world.run_for(20 * SECOND);

    CHECK(network.active_node_a.events.count_of(event_t::SESSION_OPENED) == 1u);
}

TEST_CASE("a handshake with a node that has not added us as a contact fails") {
    network_t network(1, false, false);
    REQUIRE(network.active_node_a.node->open(network.active_node_b.id()) == err_t::ERR_OK);

    network.world.run_for(bhop::config::HANDSHAKE_TIMEOUT_MS + (10 * SECOND));

    CHECK(network.active_node_a.events.count_of(event_t::SESSION_FAILED_TO_OPEN) == 1u);
    CHECK(network.active_node_b.events.count == 0u);
    CHECK(network.world.count_tx(NODE_B, RESPONSE) == 0u);
}

TEST_CASE("send on a contact without a session starts the handshake by itself") {
    network_t network(1);

    const auto first = network.active_node_a.node->send(network.active_node_b.id(), HELLO);
    REQUIRE_FALSE(first.has_value());
    CHECK(first.error() == err_t::ERR_SESSION_PENDING);

    network.world.run_for(20 * SECOND);
    CHECK(network.active_node_a.events.count_of(event_t::SESSION_OPENED) == 1u);

    CHECK(network.active_node_a.node->send(network.active_node_b.id(), HELLO).has_value());
}

TEST_CASE("when both nodes open a session at the same time, one session comes out (spec 7.6)") {
    network_t network(1);
    REQUIRE(network.active_node_a.node->open(network.active_node_b.id()) == err_t::ERR_OK);
    REQUIRE(network.active_node_b.node->open(network.active_node_a.id()) == err_t::ERR_OK);

    network.world.run_for(30 * SECOND);

    // The node with the lower ID stays the initiator, so it is the one that can send first
    const bool a_is_lower = std::memcmp(network.active_node_a.id().data(),
                                        network.active_node_b.id().data(),
                                        bhop::constants::NODE_ID_LEN_BYTES) < 0;
    auto&      lower      = a_is_lower ? network.active_node_a : network.active_node_b;
    auto&      higher     = a_is_lower ? network.active_node_b : network.active_node_a;

    REQUIRE(lower.node->send(higher.id(), HELLO).has_value());
    network.world.run_for(30 * SECOND);
    CHECK(higher.events.has_message_received(HELLO));

    // The first packet under the new keys made the other side's session real too
    REQUIRE(higher.node->send(lower.id(), OTHER).has_value());
    network.world.run_for(30 * SECOND);
    CHECK(lower.events.has_message_received(OTHER));

    check_locking(network);
}

// messages

TEST_CASE("a message crosses the relay and is confirmed") {
    network_t network(1);
    establish(network);

    CHECK(network.active_node_b.events.count_of(event_t::MESSAGE_RECEIVED) == 1u);
    CHECK(network.active_node_b.events.last_of(event_t::MESSAGE_RECEIVED)->peer == network.active_node_a.id());

    REQUIRE(network.active_node_a.events.count_of(event_t::MESSAGE_SENT) == 1u);
    CHECK(network.active_node_a.events.last_of(event_t::MESSAGE_SENT)->peer == network.active_node_b.id());
    CHECK(network.active_node_a.events.last_of(event_t::MESSAGE_SENT)->msg_id == 0u);

    // P relayed the data packet once
    CHECK(network.world.count_tx(NODE_P, DATA) == 1u);

    // B sent up to the configured number of identical confirmation copies. P relayed only the first
    // one: it has heard the others already (spec 9)
    CHECK(network.world.count_tx(NODE_B, ACK) >= 1u);
    CHECK(network.world.count_tx(NODE_B, ACK) <= bhop::config::NUM_OF_MESSAGE_ACK_PACKET_COPIES);
    CHECK(network.world.count_tx(NODE_P, ACK) == 1u);

    check_locking(network);
}

TEST_CASE("messages go both ways") {
    network_t network(1);
    establish(network);

    REQUIRE(network.active_node_b.node->send(network.active_node_a.id(), OTHER).has_value());
    network.world.run_for(30 * SECOND);

    CHECK(network.active_node_a.events.has_message_received(OTHER));
    CHECK(network.active_node_b.events.count_of(event_t::MESSAGE_SENT) == 1u);
}

TEST_CASE("a burst of messages all arrive and are all confirmed") {
    network_t network(1);
    establish(network);

    constexpr uint32_t                        COUNT = 8;
    std::array<std::array<uint8_t, 4>, COUNT> messages{};
    for (uint32_t i = 0; i < COUNT; i++) {
        messages[i] = {static_cast<uint8_t>(i),
                       static_cast<uint8_t>(i + 1),
                       static_cast<uint8_t>(i + 2),
                       static_cast<uint8_t>(i + 3)};
        REQUIRE(network.active_node_a.node->send(network.active_node_b.id(), messages[i]).has_value());
    }

    network.world.run_for(60 * SECOND);

    for (uint32_t i = 0; i < COUNT; i++) {
        CAPTURE(i);
        CHECK(network.active_node_b.events.has_message_received(messages[i]));
    }
    CHECK(network.active_node_a.events.count_of(event_t::MESSAGE_SENT) == COUNT + 1); // plus the one from establish()
    CHECK(network.active_node_a.events.count_of(event_t::MESSAGE_SEND_FAILED) == 0u);

    check_locking(network);
    check_timer_budget(network);
}

TEST_CASE("with two paths between the nodes a message is delivered once") {
    network_t network(1, true);
    establish(network);

    CHECK(network.active_node_b.events.count_of(event_t::MESSAGE_RECEIVED) == 1u);
    CHECK(network.active_node_a.events.count_of(event_t::MESSAGE_SENT) == 1u);

    // B heard the same packets twice (direct and through P) and dropped the second copy
    CHECK(network.active_node_b.node->get_debug_counter().value() >= 1u);
}

TEST_CASE("a message that is not confirmed is reported failed, and the session stays") {
    network_t network(1);
    establish(network);
    network.world.set_link(NODE_P, NODE_B, false);

    const auto result = network.active_node_a.node->send(network.active_node_b.id(), OTHER);
    REQUIRE(result.has_value());
    network.world.run_for(bhop::config::MESSAGE_ACK_TIMEOUT_MS + (10 * SECOND));

    REQUIRE(network.active_node_a.events.count_of(event_t::MESSAGE_SEND_FAILED) == 1u);
    CHECK(network.active_node_a.events.last_of(event_t::MESSAGE_SEND_FAILED)->msg_id == result.value());
    CHECK_FALSE(network.active_node_b.events.has_message_received(OTHER));
    CHECK(network.active_node_a.events.count_of(event_t::SESSION_CLOSED) == 0u);
    CHECK(network.active_node_a.node->send(network.active_node_b.id(), OTHER).has_value());
}

TEST_CASE("unconfirmed does not mean undelivered (spec 9)") {
    network_t network(1);
    REQUIRE(network.active_node_a.node->open(network.active_node_b.id()) == err_t::ERR_OK);
    network.world.run_for(20 * SECOND);
    REQUIRE(network.active_node_a.events.count_of(event_t::SESSION_OPENED) == 1u);

    // The message gets through, every confirmation is lost on the way back
    network.world.set_drop_filter(drop_acks_for_a);
    REQUIRE(network.active_node_a.node->send(network.active_node_b.id(), HELLO).has_value());
    network.world.run_for(bhop::config::MESSAGE_ACK_TIMEOUT_MS + (10 * SECOND));

    CHECK(network.active_node_b.events.has_message_received(HELLO));
    CHECK(network.active_node_a.events.count_of(event_t::MESSAGE_SENT) == 0u);
    CHECK(network.active_node_a.events.count_of(event_t::MESSAGE_SEND_FAILED) == 1u);
    CHECK(network.world.dropped() >= 1u);
}

// closing and timeouts

TEST_CASE("closing a session tells the other side, and a new session can be opened") {
    network_t network(1);
    establish(network);

    REQUIRE(network.active_node_a.node->close(network.active_node_b.id()) == err_t::ERR_OK);
    network.world.run_for(20 * SECOND);

    CHECK(network.active_node_a.events.count_of(event_t::SESSION_CLOSED) == 1u);
    REQUIRE(network.active_node_b.events.count_of(event_t::SESSION_CLOSED) == 1u);
    CHECK(network.active_node_b.events.last_of(event_t::SESSION_CLOSED)->peer == network.active_node_a.id());
    CHECK(network.active_node_b.events.last_of(event_t::SESSION_CLOSED)->reason == reason_t::CLOSED_BY_USER);

    REQUIRE(network.active_node_a.node->open(network.active_node_b.id()) == err_t::ERR_OK);
    network.world.run_for(20 * SECOND);
    CHECK(network.active_node_a.events.count_of(event_t::SESSION_OPENED) == 2u);

    REQUIRE(network.active_node_a.node->send(network.active_node_b.id(), OTHER).has_value());
    network.world.run_for(30 * SECOND);
    CHECK(network.active_node_b.events.has_message_received(OTHER));
}

TEST_CASE("an idle session is closed on both sides") {
    network_t network(1);
    establish(network);

    network.world.run_for(bhop::config::SESSION_IDLE_TIMEOUT_MS + (60 * SECOND));

    // Whichever side times out first tells the other. Both applications hear it once.
    REQUIRE(network.active_node_a.events.count_of(event_t::SESSION_CLOSED) == 1u);
    REQUIRE(network.active_node_b.events.count_of(event_t::SESSION_CLOSED) == 1u);
    CHECK(network.active_node_a.events.last_of(event_t::SESSION_CLOSED)->reason == reason_t::IDLE_TIMEOUT);
    CHECK(network.active_node_b.events.last_of(event_t::SESSION_CLOSED)->reason == reason_t::IDLE_TIMEOUT);
    CHECK(network.world.count_tx(NODE_P, CLOSE) >= 1u);

    check_locking(network);
}

// the relay, as a mesh would use it

TEST_CASE("a packet is flooded: every node relays it once, nobody echoes it") {
    network_t network(1);

    // A packet for nobody, heard by P only
    const auto packet = helpers::make_foreign_packet(0x05, 7);
    network.world.inject(NODE_P, packet.span());

    network.world.run_for(30 * SECOND);

    // P relays it, A and B (which hear P) relay it once each, and when P hears them again it drops them
    CHECK(network.world.count_tx(NODE_P) == 1u);
    CHECK(network.world.count_tx(NODE_A) == 1u);
    CHECK(network.world.count_tx(NODE_B) == 1u);

    SUBCASE("the hop count goes down by one at every hop") {
        CHECK(network.world.find_tx(NODE_P, DATA)->bytes[offset::HOP_COUNT] == 0x04);
        CHECK(network.world.find_tx(NODE_A, DATA)->bytes[offset::HOP_COUNT] == 0x03);
        CHECK(network.world.find_tx(NODE_B, DATA)->bytes[offset::HOP_COUNT] == 0x03);
    }

    check_locking(network);
    check_timer_budget(network);
}

TEST_CASE("a packet with a hop count of 1 is relayed once and then stops") {
    network_t network(1);

    network.world.inject(NODE_P, helpers::make_foreign_packet(0x01, 7).span());
    network.world.run_for(30 * SECOND);

    CHECK(network.world.count_tx(NODE_P) == 1u);
    CHECK(network.world.find_tx(NODE_P, DATA)->bytes[offset::HOP_COUNT] == 0x00);
    CHECK(network.world.count_tx(NODE_A) == 0u);
    CHECK(network.world.count_tx(NODE_B) == 0u);
}

TEST_CASE("a packet with a hop count of 0 is not relayed at all") {
    network_t network(1);

    network.world.inject(NODE_P, helpers::make_foreign_packet(0x00, 7).span());
    network.world.run_for(30 * SECOND);

    CHECK(network.world.count_tx(NODE_P) == 0u);
    CHECK(network.world.count_tx(NODE_A) == 0u);
    CHECK(network.world.count_tx(NODE_B) == 0u);
}

// replays

TEST_CASE("a replayed data packet is not delivered twice") {
    network_t network(1);
    establish(network);
    const auto captured = network.world.find_tx(NODE_A, DATA);
    REQUIRE(captured.has_value());

    SUBCASE("while the duplicate cache still remembers it") {
        const uint32_t counter_before = network.active_node_b.node->get_debug_counter().value();

        network.world.inject(NODE_B, captured->span());
        network.world.run_for(30 * SECOND);

        CHECK(network.active_node_b.node->get_debug_counter().value() >= counter_before + 1);
    }
    SUBCASE("after the duplicate cache has forgotten it, the receive window catches it") {
        network.world.run_for(bhop::config::DEDUPE_CACHE_ENTRY_TIMEOUT_MS + (10 * SECOND));

        network.world.inject(NODE_B, captured->span());
        network.world.run_for(30 * SECOND);
    }

    CHECK(network.active_node_b.events.count_of(event_t::MESSAGE_RECEIVED) == 1u);
}

TEST_CASE("a replayed handshake is not answered") {
    network_t network(1);
    establish(network);
    const auto captured = network.world.find_tx(NODE_A, INITIATION);
    REQUIRE(captured.has_value());
    REQUIRE(network.world.count_tx(NODE_B, RESPONSE) == 1u);

    // Long enough for the duplicate cache and the handshake rate limit to have forgotten it
    network.world.run_for(bhop::config::DEDUPE_CACHE_ENTRY_TIMEOUT_MS + (10 * SECOND));
    network.world.inject(NODE_B, captured->span());
    network.world.run_for(30 * SECOND);

    // Its handshake counter is not above the one B saved, so B refuses it
    CHECK(network.world.count_tx(NODE_B, RESPONSE) == 1u);
}

// reboot

TEST_CASE("a node that was power cycled keeps its identity and can open a new session") {
    network_t network(1);
    establish(network);
    const auto id_before = network.active_node_a.id();

    network.active_node_a.shutdown();
    network.world.run_for(20 * SECOND);
    // Shutting down closes the session, B is told
    CHECK(network.active_node_b.events.count_of(event_t::SESSION_CLOSED) == 1u);

    network.active_node_a.boot(false);
    CHECK(network.active_node_a.id() == id_before);
    CHECK(network.active_node_a.node->is_contact_stored(network.active_node_b.id()));

    // The handshake counter came back from flash. If it had started over, B would refuse the handshake.
    REQUIRE(network.active_node_a.node->open(network.active_node_b.id()) == err_t::ERR_OK);
    network.world.run_for(20 * SECOND);
    CHECK(network.active_node_a.events.count_of(event_t::SESSION_OPENED) == 2u);

    REQUIRE(network.active_node_a.node->send(network.active_node_b.id(), OTHER).has_value());
    network.world.run_for(30 * SECOND);
    CHECK(network.active_node_b.events.has_message_received(OTHER));
    CHECK(network.active_node_a.events.count_of(event_t::MESSAGE_SENT) == 2u);
}

// many different runs

TEST_CASE("handshake and messages in both directions work for 25 different seeds") {
    for (uint32_t seed = 1; seed <= 25; seed++) {
        CAPTURE(seed); // a failure shows which seed to rerun

        network_t network(seed);
        establish(network);

        REQUIRE(network.active_node_b.node->send(network.active_node_a.id(), OTHER).has_value());
        network.world.run_for(30 * SECOND);

        CHECK(network.active_node_a.events.has_message_received(OTHER));
        CHECK(network.active_node_b.events.count_of(event_t::MESSAGE_SENT) == 1u);
        check_locking(network);
        check_timer_budget(network);
    }
}
