// utils/timer.hpp: pending relay storage and per session timer slots

#define DOCTEST_CONFIG_NO_EXCEPTIONS_BUT_WITH_ALL_ASSERTS
#include "doctest.h"
#include "test/platform.hpp"

#include <set>
#include <ranges>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <algorithm>


namespace {

    struct rig_t {
        fake::env_t               environment;
        fake::timer_t             timer{0};
        fake::transport_t         transport{0};
        fake::mutex_t             mutex{0};
        fake::active_node_timer_t node_timer{mutex, timer, transport};

        static fake::world_t& node_world() {
            return fake::world(0);
        }
    };

    constexpr uint32_t MAX_PENDING = fake::cfg::MAX_PENDING_PACKETS_TO_RELAY;

    fake::vec_bytes_t filled_packet(uint8_t value, std::size_t size = 60) {
        return fake::vec_bytes_t(size, value);
    }

    struct fire_counter_t {
        int      calls       = 0;
        uint32_t last_handle = 0;
    };

    [[maybe_unused]] void count_fire(void* ctx, uint32_t handle) {
        auto* counter = static_cast<fire_counter_t*>(ctx);
        counter->calls++;
        counter->last_handle = handle;
    }

} // namespace

TEST_CASE("timer: a relayed packet is transmitted verbatim once its timer fires, and not before") {
    rig_t      rig;
    const auto packet = filled_packet(0x42, 100);
    CHECK(rig.node_timer.relay_pending_packet(packet, 200));
    CHECK(rig_t::node_world().sent.empty());
    CHECK(rig_t::node_world().requested_timeouts == std::vector<uint32_t>{200});
    CHECK(rig_t::node_world().fire_due(fake::system_t::now + 199) == 0);
    CHECK(rig_t::node_world().fire_due(fake::system_t::now + 200) == 1);
    REQUIRE(rig_t::node_world().sent.size() == 1U);
    CHECK(rig_t::node_world().sent[0] == packet);
}

TEST_CASE("timer: the packet is copied when scheduled, the caller's buffer may change afterwards") {
    rig_t      rig;
    auto       packet = filled_packet(0x42, 80);
    const auto copy   = packet;
    CHECK(rig.node_timer.relay_pending_packet(packet, 10));
    std::ranges::fill(packet, uint8_t{0});
    rig_t::node_world().fire_all();
    REQUIRE(rig_t::node_world().sent.size() == 1U);
    CHECK(rig_t::node_world().sent[0] == copy);
}

TEST_CASE("timer: a packet larger than the MTU is refused and nothing is scheduled") {
    rig_t rig;
    CHECK_FALSE(rig.node_timer.relay_pending_packet(filled_packet(1, fake::cfg::MAX_PACKET_SIZE + 1), 10));
    CHECK(rig_t::node_world().pending() == 0U);
    CHECK(rig_t::node_world().requested_timeouts.empty());
}

TEST_CASE("timer: a packet of exactly the MTU is accepted intact") {
    rig_t      rig;
    const auto packet = filled_packet(7, fake::cfg::MAX_PACKET_SIZE);
    CHECK(rig.node_timer.relay_pending_packet(packet, 10));
    rig_t::node_world().fire_all();
    REQUIRE(rig_t::node_world().sent.size() == 1U);
    CHECK(rig_t::node_world().sent[0] == packet);
}

TEST_CASE("timer: exactly MAX_PENDING_PACKETS_TO_RELAY can be pending, the next is refused") {
    rig_t rig;
    for (const auto idx : std::views::iota(0U, MAX_PENDING)) {
        CHECK(rig.node_timer.relay_pending_packet(filled_packet(static_cast<uint8_t>(idx)), 10));
    }
    CHECK_FALSE(rig.node_timer.relay_pending_packet(filled_packet(0xFF), 10));
    CHECK(rig_t::node_world().pending() == MAX_PENDING);
    CHECK(rig_t::node_world().requested_timeouts.size() == MAX_PENDING); // no timer was created for the refused one
}

TEST_CASE("timer: every pending packet is transmitted, each exactly once") {
    rig_t rig;
    for (const auto idx : std::views::iota(0U, MAX_PENDING)) {
        CHECK(rig.node_timer.relay_pending_packet(filled_packet(static_cast<uint8_t>(idx + 1)), 10 + idx));
    }
    rig_t::node_world().fire_all();
    REQUIRE(rig_t::node_world().sent.size() == MAX_PENDING);

    std::set<uint8_t> seen;
    for (const auto& sent : rig_t::node_world().sent) {
        seen.insert(sent[0]);
    }
    CHECK(seen.size() == MAX_PENDING);
    rig_t::node_world().fire_all();
    CHECK(rig_t::node_world().sent.size() == MAX_PENDING); // nothing left to send
}

TEST_CASE("timer: slots are freed once their packet is sent and can be reused indefinitely") {
    rig_t rig;
    for ([[maybe_unused]] const auto round : std::views::iota(0, 5)) {
        for (const auto idx : std::views::iota(0U, MAX_PENDING)) {
            CHECK(rig.node_timer.relay_pending_packet(filled_packet(static_cast<uint8_t>(idx)), 5));
        }
        rig_t::node_world().fire_all();
    }
    CHECK(rig_t::node_world().sent.size() == MAX_PENDING * 5);
}

TEST_CASE("timer: a freed slot lets exactly one more packet in") {
    rig_t rig;
    for (const auto idx : std::views::iota(0U, MAX_PENDING)) {
        CHECK(rig.node_timer.relay_pending_packet(filled_packet(1), 10 + idx));
    }
    CHECK_FALSE(rig.node_timer.relay_pending_packet(filled_packet(2), 10));
    rig_t::node_world().fire_due(fake::system_t::now + 10); // one fires
    CHECK(rig.node_timer.relay_pending_packet(filled_packet(3), 10));
    CHECK_FALSE(rig.node_timer.relay_pending_packet(filled_packet(4), 10));
}

TEST_CASE("timer: firing the same timer twice (a misbehaving backend) transmits only once") {
    rig_t rig;
    CHECK(rig.node_timer.relay_pending_packet(filled_packet(1), 10));
    const auto pending_timer = rig_t::node_world().timers.at(0);
    pending_timer.callback(pending_timer.ctx, pending_timer.handle);
    pending_timer.callback(pending_timer.ctx, pending_timer.handle);
    CHECK(rig_t::node_world().sent.size() == 1U);
}

TEST_CASE("timer: a callback fired with a handle it does not own is ignored") {
    rig_t rig;
    CHECK(rig.node_timer.relay_pending_packet(filled_packet(1), 10));
    const auto pending_timer = rig_t::node_world().timers.at(0);
    pending_timer.callback(pending_timer.ctx, pending_timer.handle + 1000);
    CHECK(rig_t::node_world().sent.empty());
}

TEST_CASE("timer: cancel_all cancels every pending relay exactly once and frees every slot") {
    rig_t rig;
    for ([[maybe_unused]] const auto idx : std::views::iota(0U, MAX_PENDING)) {
        CHECK(rig.node_timer.relay_pending_packet(filled_packet(1), 100));
    }
    rig.node_timer.cancel_all();
    CHECK(rig_t::node_world().cancels == static_cast<int>(MAX_PENDING));
    CHECK(rig_t::node_world().bad_cancels == 0);
    CHECK(rig_t::node_world().pending() == 0U);
    rig.node_timer.cancel_all();
    CHECK(rig_t::node_world().cancels == static_cast<int>(MAX_PENDING)); // second call has nothing to cancel
    for ([[maybe_unused]] const auto idx : std::views::iota(0U, MAX_PENDING)) {
        CHECK(rig.node_timer.relay_pending_packet(filled_packet(2), 100));
    }
}

TEST_CASE("timer: the destructor cancels everything still pending") {
    [[maybe_unused]] const fake::env_t environment;
    fake::timer_t                      timer{0};
    fake::transport_t                  transport{0};
    fake::mutex_t                      mutex{0};
    {
        fake::active_node_timer_t node_timer(mutex, timer, transport);
        CHECK(node_timer.relay_pending_packet(filled_packet(1), 100));
        CHECK(node_timer.relay_pending_packet(filled_packet(2), 100));
        CHECK(fake::world(0).pending() == 2U);
    }
    CHECK(fake::world(0).pending() == 0U);
}

TEST_CASE("timer: a backend that fires the callback before register_callback returns must not leak the slot (race)") {
    rig_t rig;
    rig_t::node_world().sync_fire = true;
    // far more packets than slots: every one must still be relayed if slots are not leaked
    for (const auto idx : std::views::iota(0U, MAX_PENDING * 3)) {
        CHECK(rig.node_timer.relay_pending_packet(filled_packet(static_cast<uint8_t>(idx)), 0));
    }
    CHECK(rig_t::node_world().sent.size() == MAX_PENDING * 3);
}

// Session timers
TEST_CASE("timer: starting a session timer registers it with the timeout and context, and it fires the callback") {
    rig_t          rig;
    fire_counter_t counter;
    CHECK_NOTHROW(rig.node_timer.start_session_timer(0, count_fire, &counter, 1234));
    CHECK(rig_t::node_world().requested_timeouts == std::vector<uint32_t>{1234});
    CHECK(rig_t::node_world().pending() == 1U);
    rig_t::node_world().fire_all();
    CHECK(counter.calls == 1);
}

TEST_CASE("timer: starting a session timer replaces the previous one for that session") {
    rig_t          rig;
    fire_counter_t first;
    fire_counter_t second;
    CHECK_NOTHROW(rig.node_timer.start_session_timer(1, count_fire, &first, 100));
    CHECK_NOTHROW(rig.node_timer.start_session_timer(1, count_fire, &second, 200));
    CHECK(rig_t::node_world().pending() == 1U);
    CHECK(rig_t::node_world().bad_cancels == 0);
    rig_t::node_world().fire_all();
    CHECK(first.calls == 0);
    CHECK(second.calls == 1);
}

TEST_CASE("timer: session timers are independent per session") {
    rig_t          rig;
    fire_counter_t first;
    fire_counter_t second;
    CHECK_NOTHROW(rig.node_timer.start_session_timer(0, count_fire, &first, 100));
    CHECK_NOTHROW(rig.node_timer.start_session_timer(1, count_fire, &second, 100));
    rig.node_timer.end_session_timer(0);
    CHECK(rig_t::node_world().pending() == 1U);
    rig_t::node_world().fire_all();
    CHECK(first.calls == 0);
    CHECK(second.calls == 1);
}

TEST_CASE("timer: every session index up to MAX_ACTIVE_SESSIONS - 1 has a slot, so starting a timer cannot fail") {
    rig_t                       rig;
    std::vector<fire_counter_t> counters(fake::cfg::MAX_ACTIVE_SESSIONS);
    for (const auto idx : std::views::iota(0U, fake::cfg::MAX_ACTIVE_SESSIONS)) {
        (void)idx;
        CHECK_NOTHROW(
            rig.node_timer.start_session_timer(static_cast<uint8_t>(idx), count_fire, &counters[idx], 50 + idx));
    }
    CHECK(rig_t::node_world().pending() == fake::cfg::MAX_ACTIVE_SESSIONS);
    rig_t::node_world().fire_all();
    for (const auto& counter : counters) {
        CHECK(counter.calls == 1);
    }
}

TEST_CASE("timer: ending a session timer cancels it, and a second end does nothing more") {
    rig_t          rig;
    fire_counter_t counter;
    (void)counter;
    CHECK_NOTHROW(rig.node_timer.start_session_timer(0, count_fire, &counter, 100));
    rig.node_timer.end_session_timer(0);
    CHECK(rig_t::node_world().pending() == 0U);
    CHECK(rig_t::node_world().cancels == 1);
    rig.node_timer.end_session_timer(0);
    CHECK(rig_t::node_world().cancels == 1);
    CHECK(rig_t::node_world().bad_cancels == 0);
}

TEST_CASE("timer: ending a session timer that was never started is harmless") {
    rig_t rig;
    rig.node_timer.end_session_timer(3);
    CHECK(rig_t::node_world().cancels == 0);
}

TEST_CASE("timer: cancel_all after ending a session timer does not cancel the stale handle again") {
    rig_t          rig;
    fire_counter_t counter;
    (void)counter;
    CHECK_NOTHROW(rig.node_timer.start_session_timer(0, count_fire, &counter, 100));
    rig.node_timer.end_session_timer(0);
    rig.node_timer.cancel_all();
    CHECK(rig_t::node_world().bad_cancels == 0);
    CHECK(rig_t::node_world().cancels == 1);
}

TEST_CASE("timer: cancel_all cancels live session timers") {
    rig_t          rig;
    fire_counter_t first;
    fire_counter_t second;
    CHECK_NOTHROW(rig.node_timer.start_session_timer(0, count_fire, &first, 100));
    CHECK_NOTHROW(rig.node_timer.start_session_timer(2, count_fire, &second, 100));
    rig.node_timer.cancel_all();
    CHECK(rig_t::node_world().pending() == 0U);
    rig_t::node_world().fire_all();
    CHECK(first.calls == 0);
    CHECK(second.calls == 0);
}

TEST_CASE("timer: a session timer that already fired is not cancelled again by a later restart") {
    rig_t          rig;
    fire_counter_t counter;
    (void)counter;
    CHECK_NOTHROW(rig.node_timer.start_session_timer(0, count_fire, &counter, 100));
    rig_t::node_world().fire_all(); // one shot timer is consumed by the backend
    CHECK_NOTHROW(rig.node_timer.start_session_timer(0, count_fire, &counter, 100));
    CHECK(rig_t::node_world().bad_cancels == 0); // the library must not ask the backend to cancel a dead handle
}
