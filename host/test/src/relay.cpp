// Spec section 6 step 7: hop count handling and the random relay delay

#define DOCTEST_CONFIG_NO_EXCEPTIONS_BUT_WITH_ALL_ASSERTS
#include "doctest.hpp"
#include "test/platform.hpp"

#include <set>
#include <span>
#include <array>
#include <ranges>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <algorithm>


namespace {

    struct rig_t {
        fake::env_t                               environment;
        fake::timer_t                             timer{0};
        fake::transport_t                         transport{0};
        fake::mutex_t                             mutex{0};
        fake::passive_node_timer_t                node_timer{mutex, timer, transport};
        bhop::dedupe::cache_t<fake::system_t, 64> cache;

        void relay(fake::vec_bytes_t& packet) {
            bhop::utils::relay_packet<fake::rng_t>(std::span<uint8_t>(packet.data(), packet.size()), node_timer, cache);
        }
        static fake::world_t& node_world() {
            return fake::world(0);
        }
        static void flush() {
            node_world().fire_all();
        }
    };

    fake::build_opts_t opts_with_hop(uint8_t hop_count, uint8_t reserved_bits = 0) {
        fake::build_opts_t opts;
        opts.hop           = hop_count;
        opts.reserved_bits = reserved_bits;
        return opts;
    }

    fake::types::packet_id_t id_in_packet(const fake::vec_bytes_t& packet) {
        fake::types::packet_id_t packet_id{};
        std::ranges::copy_n(packet.begin() + 1, packet_id.size(), packet_id.begin());
        return packet_id;
    }

} // namespace

TEST_CASE("relay spec 6.7: the hop count is lowered by exactly one") {
    for (const auto hop : std::views::iota(1, 11)) {
        rig_t rig;
        auto  packet = fake::data_packet(20, opts_with_hop(static_cast<uint8_t>(hop)));
        rig.relay(packet);
        rig_t::flush();
        REQUIRE(rig_t::node_world().sent.size() == 1U);
        CHECK(fake::hop_of(rig_t::node_world().sent[0]) == hop - 1);
    }
}

TEST_CASE("relay spec 6.7: nothing but the hop count changes") {
    rig_t      rig;
    const auto original = fake::data_packet(60, opts_with_hop(7));
    auto       packet   = original;
    rig.relay(packet);
    rig_t::flush();
    REQUIRE(rig_t::node_world().sent.size() == 1U);
    const auto& out = rig_t::node_world().sent[0];
    REQUIRE(out.size() == original.size());
    for (const auto idx : std::views::iota(1uz, out.size())) {
        CHECK(out[idx] == original[idx]);
    }
}

TEST_CASE("relay spec 5.1: reserved bits of byte 0 are passed on unchanged") {
    for (const auto bits : std::views::iota(0, 16)) {
        rig_t rig;
        auto  packet = fake::data_packet(20, opts_with_hop(5, static_cast<uint8_t>(bits)));
        rig.relay(packet);
        rig_t::flush();
        REQUIRE(rig_t::node_world().sent.size() == 1U);
        CHECK(rig_t::node_world().sent[0][0] == static_cast<uint8_t>((bits << 4) | 4));
    }
}

TEST_CASE("relay spec 6.7: a packet with hop count 0 is dropped, nothing is scheduled") {
    rig_t rig;
    auto  packet = fake::data_packet(20, opts_with_hop(0));
    rig.relay(packet);
    CHECK(rig_t::node_world().pending() == 0U);
    rig_t::flush();
    CHECK(rig_t::node_world().sent.empty());
}

TEST_CASE("relay spec 5.1: reserved bits cannot make a hop count of 0 look relayable") {
    rig_t rig;
    auto  packet = fake::data_packet(20, opts_with_hop(0, 0xF));
    rig.relay(packet);
    rig_t::flush();
    CHECK(rig_t::node_world().sent.empty());
}

TEST_CASE("relay spec 6.7: hop count 1 is relayed as 0, which the next node can use but not forward") {
    rig_t rig;
    auto  packet = fake::data_packet(20, opts_with_hop(1));
    rig.relay(packet);
    rig_t::flush();
    REQUIRE(rig_t::node_world().sent.size() == 1U);
    CHECK(fake::hop_of(rig_t::node_world().sent[0]) == 0);
}

TEST_CASE("relay spec 6.7: the delay is within 0 to 250 ms for any random value") {
    constexpr std::array<uint32_t, 8> RANDOM_VALUES = {
        0, 1, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF, 0xFFFFFFFE, 0x00FFFFFF, 0xDEADBEEF};

    rig_t rig;
    for (const uint32_t value : RANDOM_VALUES) {
        fake::rng_t::push_u32(value);
        auto packet = fake::data_packet(20, opts_with_hop(5));
        rig.relay(packet);
    }
    for (const uint32_t delay_ms : rig_t::node_world().requested_timeouts) {
        CHECK(delay_ms <= fake::cfg::PROPAGATION_DELAY_MAX_MS);
        CHECK(delay_ms >= fake::cfg::PROPAGATION_DELAY_MIN_MS);
    }
}

TEST_CASE("relay spec 6.7: the delay spans the whole interval, both ends reachable") {
    rig_t rig;
    fake::rng_t::push_u32(0);
    auto first = fake::data_packet(20, opts_with_hop(5));
    rig.relay(first);
    fake::rng_t::push_u32(0xFFFFFFFF);
    auto second = fake::data_packet(21, opts_with_hop(5));
    rig.relay(second);
    REQUIRE(rig_t::node_world().requested_timeouts.size() == 2U);
    CHECK(rig_t::node_world().requested_timeouts[0] == fake::cfg::PROPAGATION_DELAY_MIN_MS);
    CHECK(rig_t::node_world().requested_timeouts[1] == fake::cfg::PROPAGATION_DELAY_MAX_MS);
}

TEST_CASE("relay spec 6.7: the delay is roughly uniform, the midpoint random value gives the middle of the range") {
    rig_t rig;
    fake::rng_t::push_u32(0x80000000);
    auto packet = fake::data_packet(20, opts_with_hop(5));
    rig.relay(packet);
    REQUIRE(rig_t::node_world().requested_timeouts.size() == 1U);
    CHECK(rig_t::node_world().requested_timeouts[0] >= 124U);
    CHECK(rig_t::node_world().requested_timeouts[0] <= 126U);
}

TEST_CASE("relay spec 6.7: delays over many random draws stay in range and are not constant") {
    rig_t              rig;
    std::set<uint32_t> seen;
    for (const auto idx : std::views::iota(0, 200)) {
        auto packet = fake::data_packet(20, opts_with_hop(5));
        packet[11]  = static_cast<uint8_t>(idx); // vary content so it is a distinct packet
        rig.relay(packet);
        if (rig_t::node_world().pending() == fake::cfg::MAX_PENDING_PACKETS_TO_RELAY) {
            rig_t::flush();
        }
    }
    for (const uint32_t delay_ms : rig_t::node_world().requested_timeouts) {
        CHECK(delay_ms <= 250U);
        seen.insert(delay_ms);
    }
    CHECK(seen.size() > 20U);
}

TEST_CASE("relay spec 6.7: the packet is not sent before its delay has elapsed") {
    rig_t rig;
    fake::rng_t::push_u32(0x80000000);
    auto packet = fake::data_packet(20, opts_with_hop(5));
    rig.relay(packet);
    const uint32_t delay_ms = rig_t::node_world().requested_timeouts.at(0);
    REQUIRE(delay_ms > 0U);
    CHECK(rig_t::node_world().fire_due(fake::system_t::now + delay_ms - 1) == 0);
    CHECK(rig_t::node_world().sent.empty());
    CHECK(rig_t::node_world().fire_due(fake::system_t::now + delay_ms) == 1);
    CHECK(rig_t::node_world().sent.size() == 1U);
}

TEST_CASE("relay: the scheduled copy is independent of the receive buffer, which the transport reuses") {
    rig_t rig;
    auto  packet   = fake::data_packet(40, opts_with_hop(5));
    auto  expected = packet;
    expected[0]    = 4;
    rig.relay(packet);
    std::ranges::fill(packet, uint8_t{0xEE}); // transport reuses its buffer
    rig_t::flush();
    REQUIRE(rig_t::node_world().sent.size() == 1U);
    CHECK(rig_t::node_world().sent[0] == expected);
}

TEST_CASE("relay spec 6: a relayed packet still passes the stateless checks of the next node") {
    rig_t rig;
    auto  packet = fake::handshake_packet(true, opts_with_hop(9, 0x5));
    rig.relay(packet);
    rig_t::flush();
    REQUIRE(rig_t::node_world().sent.size() == 1U);

    bhop::dedupe::cache_t<fake::system_t, 8> next_cache;
    uint32_t                                 drop_counter = 0;
    const auto&                              out          = rig_t::node_world().sent[0];
    CHECK_FALSE(bhop::utils::drop_or_cache_packet<fake::sha256_t>(
        std::span<const uint8_t>(out.data(), out.size()), next_cache, drop_counter));
}

TEST_CASE("relay spec 6.7: each packet type is relayed with its size intact") {
    rig_t                                rig;
    const std::vector<fake::vec_bytes_t> packets = {fake::data_packet(1, opts_with_hop(5)),
                                                    fake::data_packet(194, opts_with_hop(5)),
                                                    fake::handshake_packet(true, opts_with_hop(5)),
                                                    fake::handshake_packet(false, opts_with_hop(5)),
                                                    fake::ack_packet(opts_with_hop(5)),
                                                    fake::close_packet(opts_with_hop(5))};
    for (const auto idx : std::views::iota(0uz, packets.size())) {
        auto packet = packets[idx];
        packet[11]  = static_cast<uint8_t>(idx);
        rig.relay(packet);
    }
    rig_t::flush();
    REQUIRE(rig_t::node_world().sent.size() == packets.size());

    // packets leave in delay order, not queue order, so compare the sizes as sets
    std::multiset<std::size_t> wanted;
    std::multiset<std::size_t> got;
    for (const auto& packet : packets) {
        wanted.insert(packet.size());
    }
    for (const auto& packet : rig_t::node_world().sent) {
        got.insert(packet.size());
    }
    CHECK(wanted == got);
}

TEST_CASE("relay: a truncated packet is ignored without crashing") {
    rig_t             rig;
    fake::vec_bytes_t tiny(10, 0);
    rig.relay(tiny);
    fake::vec_bytes_t none;
    rig.relay(none);
    CHECK(rig_t::node_world().pending() == 0U);
}

TEST_CASE("relay: when the relay queue is full the packet is dropped and its ID is forgotten so a later copy can be "
          "relayed") {
    rig_t rig;

    // fill the queue
    std::vector<fake::vec_bytes_t> held;
    for (const auto idx : std::views::iota(0U, fake::cfg::MAX_PENDING_PACKETS_TO_RELAY)) {
        auto packet = fake::data_packet(20, opts_with_hop(5));
        packet[11]  = static_cast<uint8_t>(idx);
        fake::fix_packet_id(packet);
        rig.cache.insert_packet(id_in_packet(packet));
        rig.relay(packet);
        held.push_back(packet);
    }
    CHECK(rig_t::node_world().pending() == fake::cfg::MAX_PENDING_PACKETS_TO_RELAY);

    auto extra = fake::data_packet(20, opts_with_hop(5));
    extra[11]  = 0xEE;
    fake::fix_packet_id(extra);
    rig.cache.insert_packet(id_in_packet(extra));
    rig.relay(extra);
    CHECK(rig_t::node_world().pending() == fake::cfg::MAX_PENDING_PACKETS_TO_RELAY);
    CHECK_FALSE(rig.cache.is_packet_present(id_in_packet(extra))); // forgotten: it was never relayed
    for (const auto& queued : held) {
        CHECK(rig.cache.is_packet_present(id_in_packet(queued))); // the queued ones are untouched
    }

    // once the queue drains a later copy gets relayed
    rig_t::flush();
    auto again = extra;
    rig.cache.insert_packet(id_in_packet(again));
    rig.relay(again);
    rig_t::flush();
    CHECK(rig_t::node_world().sent.size() == fake::cfg::MAX_PENDING_PACKETS_TO_RELAY + 1U);
}
