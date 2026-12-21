// Tests for utils/timer.hpp (node_timer_t)

#include "platform.hpp"

#include "utils/timer.hpp"

#include <array>


namespace {

    using active_timer_t  = bhop::node_timer_t<fake::mutex_t, fake::timers_t, fake::transport_t, true>;
    using passive_timer_t = bhop::node_timer_t<fake::mutex_t, fake::timers_t, fake::transport_t, false>;

    struct active_fixture_t {
        fake::mutex_t     mutex;
        fake::timers_t    timers;
        fake::transport_t transport;
        active_timer_t    node_timer{mutex, timers, transport};
    };

    struct passive_fixture_t {
        fake::mutex_t     mutex;
        fake::timers_t    timers;
        fake::transport_t transport;
        passive_timer_t   node_timer{mutex, timers, transport};
    };

    // packet[i] == i, except byte 0 which is the hop byte
    consteval auto make_packet(uint8_t hop_byte) {
        std::array<uint8_t, 20> packet{};
        for (std::size_t i = 0; i < packet.size(); i++) {
            packet[i] = static_cast<uint8_t>(i);
        }
        packet[0] = hop_byte;
        return packet;
    }

    void count_callback(void* ctx, fake::timers_t::timer_handle_t) {
        ++*static_cast<int*>(ctx);
    }

} // namespace

TEST_CASE("relay_pending_packet sends a copy, with the hop count lowered, when the timer fires") {
    fake::reset_all();
    passive_fixture_t fixture;
    auto              packet = make_packet(0xA5); // reserved bits 0xA, hop count 5

    REQUIRE(fixture.node_timer.relay_pending_packet(packet, 1234));
    CHECK(fake::timers_t::count == 1u);
    CHECK(fake::timers_t::last_timeout_ms == 1234u);
    CHECK(fake::transport_t::sent_count == 0u);

    // The buffer the packet came from can be reused as soon as the call returns
    packet.fill(0xFF);
    fake::timers_t::fire_all();
    REQUIRE(fake::transport_t::sent_count == 1u);

    const auto sent = fake::transport_t::sent_packet(0);
    REQUIRE(sent.size() == 20u);
    CHECK(sent[0] == 0xA4); // only the hop count changed, reserved bits are kept
    for (std::size_t i = 1; i < sent.size(); i++) {
        CHECK(sent[i] == i);
    }
}

TEST_CASE("the relay callback takes the mutex while it transmits") {
    fake::reset_all();
    passive_fixture_t fixture;

    REQUIRE(fixture.node_timer.relay_pending_packet(make_packet(0x05), 10));
    REQUIRE(fake::mutex_t::take_count == 0u);

    fake::timers_t::fire_all();

    CHECK(fake::mutex_t::take_count == 1u);
    CHECK(fake::mutex_t::give_count == 1u);
    CHECK_FALSE(fake::mutex_t::is_locked());
}

TEST_CASE("the timer slot is free again after the packet was sent") {
    fake::reset_all();
    passive_fixture_t fixture;

    REQUIRE(fixture.node_timer.relay_pending_packet(make_packet(0x05), 10));
    fake::timers_t::fire_all();

    CHECK(fake::timers_t::count == 0u);
}

TEST_CASE("relay_pending_packet rejects packets with a bad size") {
    fake::reset_all();
    passive_fixture_t fixture;

    SUBCASE("shorter than 2 bytes") {
        const std::array<uint8_t, 1> too_short = {0x05};
        CHECK_FALSE(fixture.node_timer.relay_pending_packet(too_short, 10));
        CHECK_FALSE(fixture.node_timer.relay_pending_packet(std::span<const uint8_t>{}, 10));
    }
    SUBCASE("2 bytes is the smallest valid packet") {
        const std::array<uint8_t, 2> smallest = {0x05, 0x01};
        CHECK(fixture.node_timer.relay_pending_packet(smallest, 10));
    }
    SUBCASE("exactly the MTU is fine") {
        std::array<uint8_t, bhop::config::TRANSPORT_MTU_BYTES> biggest{};
        biggest[0] = 0x05;
        CHECK(fixture.node_timer.relay_pending_packet(biggest, 10));
    }
    SUBCASE("larger than the MTU") {
        std::array<uint8_t, bhop::config::TRANSPORT_MTU_BYTES + 1> too_big{};
        too_big[0] = 0x05;
        CHECK_FALSE(fixture.node_timer.relay_pending_packet(too_big, 10));
    }
}

TEST_CASE("relay_pending_packet fails when every slot is in use") {
    fake::reset_all();
    passive_fixture_t fixture;

    for (uint32_t i = 0; i < bhop::config::MAX_PENDING_PACKETS_TO_RELAY; i++) {
        REQUIRE(fixture.node_timer.relay_pending_packet(make_packet(0x05), 10));
    }
    CHECK_FALSE(fixture.node_timer.relay_pending_packet(make_packet(0x05), 10));

    SUBCASE("a slot is free again once its packet was sent") {
        REQUIRE(fake::timers_t::fire_first());
        CHECK(fixture.node_timer.relay_pending_packet(make_packet(0x05), 10));
    }
}

TEST_CASE("cancel_all stops every pending relay") {
    fake::reset_all();
    passive_fixture_t fixture;

    REQUIRE(fixture.node_timer.relay_pending_packet(make_packet(0x05), 10));
    REQUIRE(fixture.node_timer.relay_pending_packet(make_packet(0x06), 10));
    REQUIRE(fake::timers_t::count == 2u);

    fixture.node_timer.cancel_all();

    CHECK(fake::timers_t::count == 0u);
    fake::timers_t::fire_all();
    CHECK(fake::transport_t::sent_count == 0u);
}

TEST_CASE("destroying the node timer cancels pending relays") {
    fake::reset_all();
    {
        passive_fixture_t fixture;
        REQUIRE(fixture.node_timer.relay_pending_packet(make_packet(0x05), 10));
        REQUIRE(fake::timers_t::count == 1u);
    }
    CHECK(fake::timers_t::count == 0u);
}

TEST_CASE("start_session_timer starts a timer for a session") {
    fake::reset_all();
    active_fixture_t fixture;

    int        fired  = 0;
    const auto handle = fixture.node_timer.start_session_timer(0, count_callback, &fired, 500);

    CHECK(fake::timers_t::is_active(handle));
    CHECK(fake::timers_t::last_timeout_ms == 500u);
    CHECK(fired == 0);

    CHECK(fake::timers_t::fire(handle));
    fixture.node_timer.free_session_timer_handle(handle);
    CHECK(fired == 1);
}

TEST_CASE("starting a session timer again replaces the previous one") {
    fake::reset_all();
    active_fixture_t fixture;

    int        fired = 0;
    const auto first = fixture.node_timer.start_session_timer(0, count_callback, &fired, 500);
    CHECK(fake::timers_t::last_timeout_ms == 500);
    CHECK(fake::timers_t::count == 1u);

    const auto second = fixture.node_timer.start_session_timer(0, count_callback, &fired, 900);
    CHECK(fake::timers_t::last_timeout_ms == 900);
    CHECK(fake::timers_t::count == 1u);

    // Both now refer to the same timer
    CHECK(fake::timers_t::is_active(first));
    CHECK(fake::timers_t::is_active(second));
    CHECK(fake::timers_t::count == 1u);
}

TEST_CASE("sessions have independent timers") {
    fake::reset_all();
    active_fixture_t fixture;

    int        fired   = 0;
    const auto timer_0 = fixture.node_timer.start_session_timer(0, count_callback, &fired, 500);
    const auto timer_1 = fixture.node_timer.start_session_timer(1, count_callback, &fired, 500);
    REQUIRE(fake::timers_t::count == 2u);

    fixture.node_timer.end_session_timer(0);

    CHECK_FALSE(fake::timers_t::is_active(timer_0));
    CHECK(fake::timers_t::is_active(timer_1));
}

TEST_CASE("end_session_timer on a session without a timer does nothing") {
    fake::reset_all();
    active_fixture_t fixture;

    fixture.node_timer.end_session_timer(3);

    CHECK(fake::timers_t::count == 0u);
}

TEST_CASE("free_session_timer_handle forgets the handle without cancelling the timer") {
    fake::reset_all();
    active_fixture_t fixture;

    int        fired  = 0;
    const auto handle = fixture.node_timer.start_session_timer(0, count_callback, &fired, 500);
    fixture.node_timer.free_session_timer_handle(0);

    CHECK(fake::timers_t::is_active(handle));

    // The node timer no longer knows about it, so ending the session timer is a no-op
    fixture.node_timer.end_session_timer(0);
    CHECK(fake::timers_t::is_active(handle));
}

TEST_CASE("cancel_all on an active node stops session timers and pending relays") {
    fake::reset_all();
    active_fixture_t fixture;

    int fired = 0;
    (void)fixture.node_timer.start_session_timer(0, count_callback, &fired, 500);
    (void)fixture.node_timer.start_session_timer(1, count_callback, &fired, 500);
    REQUIRE(fake::timers_t::count == 2u);

    REQUIRE(fixture.node_timer.relay_pending_packet(make_packet(0x05), 10));
    REQUIRE(fake::timers_t::count == 3u);

    fixture.node_timer.cancel_all();
    CHECK(fake::timers_t::count == 0u);
}
