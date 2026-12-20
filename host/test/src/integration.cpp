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

    namespace off  = helpers::off;
    using err_t    = bhop::types::error_t;
    using reason_t = bhop::types::close_reason_t;

    using bhop::active::event_t;
    using sim::NODE_A;
    using sim::NODE_B;
    using sim::NODE_P;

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

        sim::active_harness_t  a;
        sim::active_harness_t  b;
        sim::passive_harness_t p;

        explicit network_t(uint32_t seed, bool a_hears_b = false, bool b_knows_a = true)
            : world(seed), a(world, NODE_A), b(world, NODE_B), p(world, NODE_P) {
            world.set_link(NODE_A, NODE_P, true);
            world.set_link(NODE_P, NODE_B, true);
            if (a_hears_b) {
                world.set_link(NODE_A, NODE_B, true);
            }
            a.add_contact(b.id());
            if (b_knows_a) {
                b.add_contact(a.id());
            }
        }
    };

    // Every lock was released, and no node ever took its mutex twice in a row (that would deadlock a real one)
    void check_locking(network_t& net) {
        const auto check = [](const sim::mutex_state_t& lock) {
            CHECK(lock.depth == 0u);
            CHECK(lock.max_depth <= 1u);
            CHECK(lock.takes == lock.gives);
        };
        check(net.a.lock);
        check(net.p.lock);
        check(net.b.lock);
    }

    // No node needed more timers at once than the config promises the platform will provide
    void check_timer_budget(network_t& net) {
        CHECK(net.world.peak_timers(NODE_A) <= bhop::config::MAX_TIMERS_PER_ACTIVE_NODES);
        CHECK(net.world.peak_timers(NODE_B) <= bhop::config::MAX_TIMERS_PER_ACTIVE_NODES);
        CHECK(net.world.peak_timers(NODE_P) <= bhop::config::MAX_TIMERS_PER_PASSIVE_NODES);
    }

    // A opens a session to B and sends one message. When this returns both ends have an established session.
    void establish(network_t& net) {
        REQUIRE(net.a.node->open(net.b.id()) == err_t::ERR_OK);
        net.world.run_for(20 * SECOND);
        REQUIRE(net.a.events.count_of(event_t::SESSION_OPENED) == 1u);

        REQUIRE(net.a.node->send(net.b.id(), HELLO).has_value());
        net.world.run_for(30 * SECOND);
        REQUIRE(net.b.events.has_message_received(HELLO));
        REQUIRE(net.a.events.count_of(event_t::MESSAGE_SENT) == 1u);
    }

    // Drops every confirmation that is on its way to A
    bool drop_acks_for_a(void*, uint32_t, uint32_t to, std::span<const uint8_t> packet) {
        return to == NODE_A && packet[off::FRAME_BYTE] == ACK;
    }

} // namespace

// start up

TEST_CASE("the nodes start with their own identity and their contacts") {
    network_t net(1);

    CHECK(net.a.id() != net.b.id());
    CHECK(net.a.node->is_contact_stored(net.b.id()));
    CHECK(net.b.node->is_contact_stored(net.a.id()));
    CHECK(net.a.node->get_num_contacts().value() == 1u);

    // Nothing is sent before somebody asks for it
    CHECK(net.world.count_tx(NODE_A) == 0u);
    CHECK(net.world.count_tx(NODE_B) == 0u);
    CHECK(net.world.count_tx(NODE_P) == 0u);
}

// handshake

TEST_CASE("a session opens across the passive relay") {
    network_t net(1);
    REQUIRE(net.a.node->open(net.b.id()) == err_t::ERR_OK);

    net.world.run_for(20 * SECOND);

    REQUIRE(net.a.events.count_of(event_t::SESSION_OPENED) == 1u);
    CHECK(net.a.events.last_of(event_t::SESSION_OPENED)->peer == net.b.id());

    SUBCASE("every packet crossed the relay exactly once") {
        CHECK(net.world.count_tx(NODE_A, INITIATION) == 1u);
        CHECK(net.world.count_tx(NODE_B, RESPONSE) == 1u);
        CHECK(net.world.count_tx(NODE_P, INITIATION) == 1u);
        CHECK(net.world.count_tx(NODE_P, RESPONSE) == 1u);

        // Nobody sent anything else: the echo of a node's own packet is not relayed again
        CHECK(net.world.count_tx(NODE_A) == 1u);
        CHECK(net.world.count_tx(NODE_B) == 1u);
        CHECK(net.world.count_tx(NODE_P) == 2u);
    }
    SUBCASE("the relay lowered the hop count by one and changed nothing else") {
        const auto original = net.world.find_tx(NODE_A, INITIATION);
        const auto relayed  = net.world.find_tx(NODE_P, INITIATION);
        REQUIRE(original.has_value());
        REQUIRE(relayed.has_value());
        REQUIRE(relayed->size == original->size);

        CHECK(relayed->bytes[off::HOP_COUNT] + 1 == original->bytes[off::HOP_COUNT]);
        CHECK(std::memcmp(relayed->bytes.data() + 1, original->bytes.data() + 1, original->size - 1) == 0);
    }
    SUBCASE("a node that hears the relay of its own packet drops it") {
        CHECK(net.a.node->get_debug_counter().value() >= 1u);
        CHECK(net.b.node->get_debug_counter().value() >= 1u);
    }

    check_locking(net);
    check_timer_budget(net);
}

TEST_CASE("a handshake fails when the path is cut, and works once the path is back") {
    network_t net(1);
    net.world.set_link(NODE_P, NODE_B, false);
    REQUIRE(net.a.node->open(net.b.id()) == err_t::ERR_OK);

    net.world.run_for(bhop::config::HANDSHAKE_TIMEOUT_MS + (10 * SECOND));

    REQUIRE(net.a.events.count_of(event_t::SESSION_FAILED_TO_OPEN) == 1u);
    CHECK(net.a.events.last_of(event_t::SESSION_FAILED_TO_OPEN)->peer == net.b.id());
    CHECK(net.b.events.count == 0u);
    CHECK(net.world.count_tx(NODE_P, INITIATION) == 1u); // P did its part

    net.world.set_link(NODE_P, NODE_B, true);
    REQUIRE(net.a.node->open(net.b.id()) == err_t::ERR_OK);
    net.world.run_for(20 * SECOND);

    CHECK(net.a.events.count_of(event_t::SESSION_OPENED) == 1u);
}

TEST_CASE("a handshake with a node that has not added us as a contact fails") {
    network_t net(1, false, false);
    REQUIRE(net.a.node->open(net.b.id()) == err_t::ERR_OK);

    net.world.run_for(bhop::config::HANDSHAKE_TIMEOUT_MS + (10 * SECOND));

    CHECK(net.a.events.count_of(event_t::SESSION_FAILED_TO_OPEN) == 1u);
    CHECK(net.b.events.count == 0u);
    CHECK(net.world.count_tx(NODE_B, RESPONSE) == 0u);
}

TEST_CASE("send on a contact without a session starts the handshake by itself") {
    network_t net(1);

    const auto first = net.a.node->send(net.b.id(), HELLO);
    REQUIRE_FALSE(first.has_value());
    CHECK(first.error() == err_t::ERR_SESSION_PENDING);

    net.world.run_for(20 * SECOND);
    CHECK(net.a.events.count_of(event_t::SESSION_OPENED) == 1u);

    CHECK(net.a.node->send(net.b.id(), HELLO).has_value());
}

TEST_CASE("when both nodes open a session at the same time, one session comes out (spec 7.6)") {
    network_t net(1);
    REQUIRE(net.a.node->open(net.b.id()) == err_t::ERR_OK);
    REQUIRE(net.b.node->open(net.a.id()) == err_t::ERR_OK);

    net.world.run_for(30 * SECOND);

    // The node with the lower ID stays the initiator, so it is the one that can send first
    const bool a_is_lower = std::memcmp(net.a.id().data(), net.b.id().data(), bhop::constants::NODE_ID_LEN_BYTES) < 0;
    auto&      lower      = a_is_lower ? net.a : net.b;
    auto&      higher     = a_is_lower ? net.b : net.a;

    REQUIRE(lower.node->send(higher.id(), HELLO).has_value());
    net.world.run_for(30 * SECOND);
    CHECK(higher.events.has_message_received(HELLO));

    // The first packet under the new keys made the other side's session real too
    REQUIRE(higher.node->send(lower.id(), OTHER).has_value());
    net.world.run_for(30 * SECOND);
    CHECK(lower.events.has_message_received(OTHER));

    check_locking(net);
}

// messages

TEST_CASE("a message crosses the relay and is confirmed") {
    network_t net(1);
    establish(net);

    CHECK(net.b.events.count_of(event_t::MESSAGE_RECEIVED) == 1u);
    CHECK(net.b.events.last_of(event_t::MESSAGE_RECEIVED)->peer == net.a.id());

    REQUIRE(net.a.events.count_of(event_t::MESSAGE_SENT) == 1u);
    CHECK(net.a.events.last_of(event_t::MESSAGE_SENT)->peer == net.b.id());
    CHECK(net.a.events.last_of(event_t::MESSAGE_SENT)->msg_id == 0u);

    // P relayed the data packet once
    CHECK(net.world.count_tx(NODE_P, DATA) == 1u);

    // B sent up to the configured number of identical confirmation copies. P relayed only the first
    // one: it has heard the others already (spec 9)
    CHECK(net.world.count_tx(NODE_B, ACK) >= 1u);
    CHECK(net.world.count_tx(NODE_B, ACK) <= bhop::config::NUM_OF_MESSAGE_ACK_PACKET_COPIES);
    CHECK(net.world.count_tx(NODE_P, ACK) == 1u);

    check_locking(net);
}

TEST_CASE("messages go both ways") {
    network_t net(1);
    establish(net);

    REQUIRE(net.b.node->send(net.a.id(), OTHER).has_value());
    net.world.run_for(30 * SECOND);

    CHECK(net.a.events.has_message_received(OTHER));
    CHECK(net.b.events.count_of(event_t::MESSAGE_SENT) == 1u);
}

TEST_CASE("a burst of messages all arrive and are all confirmed") {
    network_t net(1);
    establish(net);

    constexpr uint32_t                        COUNT = 8;
    std::array<std::array<uint8_t, 4>, COUNT> messages{};
    for (uint32_t i = 0; i < COUNT; i++) {
        messages[i] = {static_cast<uint8_t>(i),
                       static_cast<uint8_t>(i + 1),
                       static_cast<uint8_t>(i + 2),
                       static_cast<uint8_t>(i + 3)};
        REQUIRE(net.a.node->send(net.b.id(), messages[i]).has_value());
    }

    net.world.run_for(60 * SECOND);

    for (uint32_t i = 0; i < COUNT; i++) {
        CAPTURE(i);
        CHECK(net.b.events.has_message_received(messages[i]));
    }
    CHECK(net.a.events.count_of(event_t::MESSAGE_SENT) == COUNT + 1); // plus the one from establish()
    CHECK(net.a.events.count_of(event_t::MESSAGE_SEND_FAILED) == 0u);

    check_locking(net);
    check_timer_budget(net);
}

TEST_CASE("with two paths between the nodes a message is delivered once") {
    network_t net(1, true);
    establish(net);

    CHECK(net.b.events.count_of(event_t::MESSAGE_RECEIVED) == 1u);
    CHECK(net.a.events.count_of(event_t::MESSAGE_SENT) == 1u);

    // B heard the same packets twice (direct and through P) and dropped the second copy
    CHECK(net.b.node->get_debug_counter().value() >= 1u);
}

TEST_CASE("a message that is not confirmed is reported failed, and the session stays") {
    network_t net(1);
    establish(net);
    net.world.set_link(NODE_P, NODE_B, false);

    const auto result = net.a.node->send(net.b.id(), OTHER);
    REQUIRE(result.has_value());
    net.world.run_for(bhop::config::MESSAGE_ACK_TIMEOUT_MS + (10 * SECOND));

    REQUIRE(net.a.events.count_of(event_t::MESSAGE_SEND_FAILED) == 1u);
    CHECK(net.a.events.last_of(event_t::MESSAGE_SEND_FAILED)->msg_id == result.value());
    CHECK_FALSE(net.b.events.has_message_received(OTHER));
    CHECK(net.a.events.count_of(event_t::SESSION_CLOSED) == 0u);
    CHECK(net.a.node->send(net.b.id(), OTHER).has_value());
}

TEST_CASE("unconfirmed does not mean undelivered (spec 9)") {
    network_t net(1);
    REQUIRE(net.a.node->open(net.b.id()) == err_t::ERR_OK);
    net.world.run_for(20 * SECOND);
    REQUIRE(net.a.events.count_of(event_t::SESSION_OPENED) == 1u);

    // The message gets through, every confirmation is lost on the way back
    net.world.set_drop_filter(drop_acks_for_a);
    REQUIRE(net.a.node->send(net.b.id(), HELLO).has_value());
    net.world.run_for(bhop::config::MESSAGE_ACK_TIMEOUT_MS + (10 * SECOND));

    CHECK(net.b.events.has_message_received(HELLO));
    CHECK(net.a.events.count_of(event_t::MESSAGE_SENT) == 0u);
    CHECK(net.a.events.count_of(event_t::MESSAGE_SEND_FAILED) == 1u);
    CHECK(net.world.dropped() >= 1u);
}

// closing and timeouts

TEST_CASE("closing a session tells the other side, and a new session can be opened") {
    network_t net(1);
    establish(net);

    REQUIRE(net.a.node->close(net.b.id()) == err_t::ERR_OK);
    net.world.run_for(20 * SECOND);

    CHECK(net.a.events.count_of(event_t::SESSION_CLOSED) == 1u);
    REQUIRE(net.b.events.count_of(event_t::SESSION_CLOSED) == 1u);
    CHECK(net.b.events.last_of(event_t::SESSION_CLOSED)->peer == net.a.id());
    CHECK(net.b.events.last_of(event_t::SESSION_CLOSED)->reason == reason_t::CLOSED_BY_USER);

    REQUIRE(net.a.node->open(net.b.id()) == err_t::ERR_OK);
    net.world.run_for(20 * SECOND);
    CHECK(net.a.events.count_of(event_t::SESSION_OPENED) == 2u);

    REQUIRE(net.a.node->send(net.b.id(), OTHER).has_value());
    net.world.run_for(30 * SECOND);
    CHECK(net.b.events.has_message_received(OTHER));
}

TEST_CASE("an idle session is closed on both sides") {
    network_t net(1);
    establish(net);

    net.world.run_for(bhop::config::SESSION_IDLE_TIMEOUT_MS + (60 * SECOND));

    // Whichever side times out first tells the other. Both applications hear it once.
    REQUIRE(net.a.events.count_of(event_t::SESSION_CLOSED) == 1u);
    REQUIRE(net.b.events.count_of(event_t::SESSION_CLOSED) == 1u);
    CHECK(net.a.events.last_of(event_t::SESSION_CLOSED)->reason == reason_t::IDLE_TIMEOUT);
    CHECK(net.b.events.last_of(event_t::SESSION_CLOSED)->reason == reason_t::IDLE_TIMEOUT);
    CHECK(net.world.count_tx(NODE_P, CLOSE) >= 1u);

    check_locking(net);
}

// the relay, as a mesh would use it

TEST_CASE("a packet is flooded: every node relays it once, nobody echoes it") {
    network_t net(1);

    // A packet for nobody, heard by P only
    const auto packet = helpers::make_foreign_packet(0x05, 7);
    net.world.inject(NODE_P, packet.span());

    net.world.run_for(30 * SECOND);

    // P relays it, A and B (which hear P) relay it once each, and when P hears them again it drops them
    CHECK(net.world.count_tx(NODE_P) == 1u);
    CHECK(net.world.count_tx(NODE_A) == 1u);
    CHECK(net.world.count_tx(NODE_B) == 1u);

    SUBCASE("the hop count goes down by one at every hop") {
        CHECK(net.world.find_tx(NODE_P, DATA)->bytes[off::HOP_COUNT] == 0x04);
        CHECK(net.world.find_tx(NODE_A, DATA)->bytes[off::HOP_COUNT] == 0x03);
        CHECK(net.world.find_tx(NODE_B, DATA)->bytes[off::HOP_COUNT] == 0x03);
    }

    check_locking(net);
    check_timer_budget(net);
}

TEST_CASE("a packet with a hop count of 1 is relayed once and then stops") {
    network_t net(1);

    net.world.inject(NODE_P, helpers::make_foreign_packet(0x01, 7).span());
    net.world.run_for(30 * SECOND);

    CHECK(net.world.count_tx(NODE_P) == 1u);
    CHECK(net.world.find_tx(NODE_P, DATA)->bytes[off::HOP_COUNT] == 0x00);
    CHECK(net.world.count_tx(NODE_A) == 0u);
    CHECK(net.world.count_tx(NODE_B) == 0u);
}

TEST_CASE("a packet with a hop count of 0 is not relayed at all") {
    network_t net(1);

    net.world.inject(NODE_P, helpers::make_foreign_packet(0x00, 7).span());
    net.world.run_for(30 * SECOND);

    CHECK(net.world.count_tx(NODE_P) == 0u);
    CHECK(net.world.count_tx(NODE_A) == 0u);
    CHECK(net.world.count_tx(NODE_B) == 0u);
}

// replays

TEST_CASE("a replayed data packet is not delivered twice") {
    network_t net(1);
    establish(net);
    const auto captured = net.world.find_tx(NODE_A, DATA);
    REQUIRE(captured.has_value());

    SUBCASE("while the duplicate cache still remembers it") {
        const uint32_t counter_before = net.b.node->get_debug_counter().value();

        net.world.inject(NODE_B, captured->span());
        net.world.run_for(30 * SECOND);

        CHECK(net.b.node->get_debug_counter().value() >= counter_before + 1);
    }
    SUBCASE("after the duplicate cache has forgotten it, the receive window catches it") {
        net.world.run_for(bhop::config::DEDUPE_CACHE_ENTRY_TIMEOUT_MS + (10 * SECOND));

        net.world.inject(NODE_B, captured->span());
        net.world.run_for(30 * SECOND);
    }

    CHECK(net.b.events.count_of(event_t::MESSAGE_RECEIVED) == 1u);
}

TEST_CASE("a replayed handshake is not answered") {
    network_t net(1);
    establish(net);
    const auto captured = net.world.find_tx(NODE_A, INITIATION);
    REQUIRE(captured.has_value());
    REQUIRE(net.world.count_tx(NODE_B, RESPONSE) == 1u);

    // Long enough for the duplicate cache and the handshake rate limit to have forgotten it
    net.world.run_for(bhop::config::DEDUPE_CACHE_ENTRY_TIMEOUT_MS + (10 * SECOND));
    net.world.inject(NODE_B, captured->span());
    net.world.run_for(30 * SECOND);

    // Its handshake counter is not above the one B saved, so B refuses it
    CHECK(net.world.count_tx(NODE_B, RESPONSE) == 1u);
}

// reboot

TEST_CASE("a node that was power cycled keeps its identity and can open a new session") {
    network_t net(1);
    establish(net);
    const auto id_before = net.a.id();

    net.a.shutdown();
    net.world.run_for(20 * SECOND);
    // Shutting down closes the session, B is told
    CHECK(net.b.events.count_of(event_t::SESSION_CLOSED) == 1u);

    net.a.boot(false);
    CHECK(net.a.id() == id_before);
    CHECK(net.a.node->is_contact_stored(net.b.id()));

    // The handshake counter came back from flash. If it had started over, B would refuse the handshake.
    REQUIRE(net.a.node->open(net.b.id()) == err_t::ERR_OK);
    net.world.run_for(20 * SECOND);
    CHECK(net.a.events.count_of(event_t::SESSION_OPENED) == 2u);

    REQUIRE(net.a.node->send(net.b.id(), OTHER).has_value());
    net.world.run_for(30 * SECOND);
    CHECK(net.b.events.has_message_received(OTHER));
    CHECK(net.a.events.count_of(event_t::MESSAGE_SENT) == 2u);
}

// many different runs

TEST_CASE("handshake and messages in both directions work for 25 different seeds") {
    for (uint32_t seed = 1; seed <= 25; seed++) {
        CAPTURE(seed); // a failure shows which seed to rerun

        network_t net(seed);
        establish(net);

        REQUIRE(net.b.node->send(net.a.id(), OTHER).has_value());
        net.world.run_for(30 * SECOND);

        CHECK(net.a.events.has_message_received(OTHER));
        CHECK(net.b.events.count_of(event_t::MESSAGE_SENT) == 1u);
        check_locking(net);
        check_timer_budget(net);
    }
}
