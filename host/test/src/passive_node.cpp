// Passive node (spec section 2): relays only. Driven entirely through the public API and the fake radio.

#define DOCTEST_CONFIG_NO_EXCEPTIONS_BUT_WITH_ALL_ASSERTS
#include "doctest.hpp"
#include "test/platform.hpp"

#include <set>
#include <array>
#include <tuple>
#include <ranges>
#include <utility>
#include <algorithm>


namespace {

    constexpr std::size_t MAX_PENDING = bhop::config::MAX_PENDING_PACKETS_TO_RELAY;

    struct rig_t {
        fake::env_t          environment;
        fake::passive_node_t node;

        // NOLINTNEXTLINE(readability-convert-member-functions-to-static)
        [[nodiscard]] fake::world_t& node_world() const {
            return fake::world(0);
        }

        rig_t() {
            REQUIRE(node.init(fake::make_passive_cfg(0)) == bhop::types::error_t::ERR_OK);
        }

        void receive(fake::vec_bytes_t pkt) const {
            node_world().inject(std::move(pkt));
        }

        [[nodiscard]] uint32_t debug_count() const {
            return node.get_debug_counter().value();
        }

        void flush() const {
            node_world().fire_all();
        }
    };

    fake::build_opts_t unique_opts(uint8_t sender_fill, uint8_t hop_count = 10) {
        fake::build_opts_t opts;
        opts.sender = fake::id_of(sender_fill);
        opts.hop    = hop_count;
        return opts;
    }

    template<typename container_t>
    container_t with_byte(container_t container, std::size_t index, uint8_t value) {
        container[index] = value;
        return container;
    }

    template<typename container_t>
    container_t with_xor(container_t container, std::size_t index, uint8_t mask) {
        container[index] = static_cast<uint8_t>(container[index] ^ mask);
        return container;
    }

} // namespace

TEST_CASE("passive: init, double init, deinit lifecycle") {
    [[maybe_unused]] const fake::env_t environment;
    fake::passive_node_t               node;
    CHECK(node.deinit() == bhop::types::error_t::ERR_INVALID_STATE);
    CHECK(node.init(fake::make_passive_cfg(0)) == bhop::types::error_t::ERR_OK);
    CHECK(node.init(fake::make_passive_cfg(0)) == bhop::types::error_t::ERR_INVALID_STATE);
    CHECK(node.deinit() == bhop::types::error_t::ERR_OK);
    CHECK(node.deinit() == bhop::types::error_t::ERR_INVALID_STATE);
    CHECK(node.init(fake::make_passive_cfg(0)) == bhop::types::error_t::ERR_OK); // can be brought back up
}

TEST_CASE("passive: init and deinit bring each platform piece up and down exactly once") {
    [[maybe_unused]] const fake::env_t environment;
    {
        fake::passive_node_t node;
        REQUIRE(node.init(fake::make_passive_cfg(0)) == bhop::types::error_t::ERR_OK);
        const fake::world_t& node_world = fake::world(0);
        CHECK(node_world.transport_inits == 1);
        CHECK(node_world.timer_inits == 1);
        CHECK(node_world.mutex_inits == 1);
        CHECK(node_world.rx_cb != nullptr);
        REQUIRE(node.deinit() == bhop::types::error_t::ERR_OK);
        CHECK(node_world.transport_deinits == 1);
        CHECK(node_world.timer_deinits == 1);
        CHECK(node_world.mutex_deinits == 1);
        CHECK(node_world.rx_cb == nullptr);
    }
    CHECK(fake::world(0).transport_deinits == 1); // destructor must not tear down twice
}

TEST_CASE("passive: destruction while initialized tears everything down") {
    [[maybe_unused]] const fake::env_t environment;
    {
        fake::passive_node_t node;
        REQUIRE(node.init(fake::make_passive_cfg(0)) == bhop::types::error_t::ERR_OK);
    }
    CHECK(fake::world(0).transport_deinits == 1);
    CHECK(fake::world(0).mutex_deinits == 1);
    CHECK(fake::world(0).rx_cb == nullptr);
}

TEST_CASE("passive: debug counter is unavailable until init and after deinit, and starts at 0") {
    [[maybe_unused]] const fake::env_t environment;
    fake::passive_node_t               node;
    CHECK(node.get_debug_counter() == std::nullopt);
    REQUIRE(node.init(fake::make_passive_cfg(0)) == bhop::types::error_t::ERR_OK);
    CHECK(node.get_debug_counter() == 0U);
    std::ignore = node.deinit();
    CHECK(node.get_debug_counter() == std::nullopt);
}

TEST_CASE("passive spec 2: relays a packet it has not seen, with the hop count lowered, after a delay") {
    rig_t      rig;
    const auto pkt = data_packet(50, unique_opts(1, 7));
    rig.receive(pkt);
    CHECK(rig.node_world().sent.empty()); // not immediately
    REQUIRE(rig.node_world().pending() == 1U);
    rig.flush();
    REQUIRE(rig.node_world().sent.size() == 1U);
    CHECK(rig.node_world().sent[0] == with_byte(pkt, 0, 6));
}

TEST_CASE("passive spec 6.7: the relay delay is within 0 to 250 ms") {
    rig_t rig;
    for (const auto fill : std::views::iota(uint8_t{1}, uint8_t{10})) {
        rig.receive(data_packet(20, unique_opts(fill)));
    }
    REQUIRE(rig.node_world().requested_timeouts.size() == 9U);
    for (const auto delay : rig.node_world().requested_timeouts) {
        CHECK(delay <= 250U);
    }
}

TEST_CASE("passive spec 6.7: scripted extremes of the random source give 0 ms and 250 ms") {
    rig_t rig;
    fake::rng_t::push_u32(0);
    rig.receive(data_packet(20, unique_opts(1)));
    fake::rng_t::push_u32(0xFFFFFFFF);
    rig.receive(data_packet(20, unique_opts(2)));
    REQUIRE(rig.node_world().requested_timeouts.size() == 2U);
    CHECK(rig.node_world().requested_timeouts[0] == 0U);
    CHECK(rig.node_world().requested_timeouts[1] == 250U);
}

TEST_CASE("passive spec 2: relays whatever the target is, it has no identity") {
    rig_t rig;
    for (const uint8_t target_fill : {uint8_t{0x00}, uint8_t{0x01}, uint8_t{0x7F}, uint8_t{0xFF}}) {
        fake::build_opts_t opts = unique_opts(target_fill);
        opts.target             = fake::id_of(target_fill);
        rig.receive(data_packet(20, opts));
    }
    rig.flush();
    CHECK(rig.node_world().sent.size() == 4U);
}

TEST_CASE("passive spec 6.7: every packet type is relayed") {
    rig_t rig;
    rig.receive(data_packet(30, unique_opts(1)));
    rig.receive(handshake_packet(true, unique_opts(2)));
    rig.receive(handshake_packet(false, unique_opts(3)));
    rig.receive(ack_packet(unique_opts(4)));
    rig.receive(close_packet(unique_opts(5)));
    rig.flush();
    CHECK(rig.node_world().sent.size() == 5U);
}

TEST_CASE("passive spec 6.1: a duplicate is relayed once and counted, before and after the first copy went out") {
    rig_t      rig;
    const auto pkt = data_packet(30, unique_opts(1));
    rig.receive(pkt);
    rig.receive(pkt); // while the first is still pending
    CHECK(rig.debug_count() == 1U);
    rig.flush();
    rig.receive(pkt); // after it was sent
    rig.flush();
    CHECK(rig.node_world().sent.size() == 1U);
    CHECK(rig.debug_count() == 2U);
}

TEST_CASE("passive spec 6.1: the same packet arriving with other hop counts is still a duplicate") {
    rig_t      rig;
    const auto pkt = data_packet(30, unique_opts(1, 8));
    rig.receive(pkt);
    rig.receive(with_byte(pkt, 0, 3));
    rig.flush();
    CHECK(rig.node_world().sent.size() == 1U);
}

TEST_CASE("passive spec 6: a packet is relayed again after its cache entry lifetime (120 s) ran out") {
    rig_t      rig;
    const auto pkt = data_packet(30, unique_opts(1));
    rig.receive(pkt);
    rig.flush();
    fake::system_t::now += 119'000U;
    rig.receive(pkt);
    rig.flush();
    CHECK(rig.node_world().sent.size() == 1U);
    fake::system_t::now += 2'000U;
    rig.receive(pkt);
    rig.flush();
    CHECK(rig.node_world().sent.size() == 2U);
}

TEST_CASE("passive spec 6.7: hop count 0 is cached and not relayed, a second copy is a duplicate") {
    rig_t      rig;
    const auto pkt = data_packet(30, unique_opts(1, 0));
    rig.receive(pkt);
    CHECK(rig.node_world().pending() == 0U);
    CHECK(rig.debug_count() == 0U);
    rig.receive(pkt);
    CHECK(rig.debug_count() == 1U);
    rig.flush();
    CHECK(rig.node_world().sent.empty());
}

TEST_CASE("passive spec 5.1: hop counts up to the maximum are relayed, above it are dropped and counted") {
    rig_t rig;
    rig.receive(data_packet(30, unique_opts(1, 10)));
    CHECK(rig.debug_count() == 0U);
    rig.receive(data_packet(30, unique_opts(2, 11)));
    CHECK(rig.debug_count() == 1U);
    rig.receive(data_packet(30, unique_opts(3, 15)));
    CHECK(rig.debug_count() == 2U);
    rig.flush();
    REQUIRE(rig.node_world().sent.size() == 1U);
    CHECK(fake::hop_of(rig.node_world().sent[0]) == 9);
}

TEST_CASE("passive spec 5.1: reserved bits of byte 0 are carried through a relay") {
    rig_t              rig;
    fake::build_opts_t opts = unique_opts(1, 5);
    opts.reserved_bits      = 0xA;
    rig.receive(data_packet(30, opts));
    rig.flush();
    REQUIRE(rig.node_world().sent.size() == 1U);
    CHECK(rig.node_world().sent[0][0] == 0xA4);
}

TEST_CASE("passive spec 5.1: a non zero reserved byte at offset 10 is ignored and relayed untouched") {
    rig_t              rig;
    fake::build_opts_t opts = unique_opts(1);
    opts.reserved_byte      = 0x77;
    rig.receive(data_packet(30, opts));
    rig.flush();
    REQUIRE(rig.node_world().sent.size() == 1U);
    CHECK(rig.node_world().sent[0][10] == 0x77);
}

TEST_CASE("passive spec 11: each kind of bad packet is dropped silently, counted, and never relayed") {
    rig_t      rig;
    uint32_t   expected_drops = 0;
    const auto expect_dropped = [&rig, &expected_drops](fake::vec_bytes_t pkt) {
        rig.receive(std::move(pkt));
        CHECK(rig.debug_count() == ++expected_drops);
    };

    expect_dropped(fake::vec_bytes_t(10, uint8_t{1})); // shorter than a header
    {
        fake::build_opts_t opts = unique_opts(1); // unknown version
        opts.version            = 2;
        expect_dropped(data_packet(30, opts));
    }
    {
        fake::build_opts_t opts = unique_opts(2);
        opts.version            = 0;
        expect_dropped(data_packet(30, opts));
    }
    expect_dropped(build_packet(5, fake::payload_of_size(40), unique_opts(3))); // unassigned type
    expect_dropped(build_packet(15, fake::payload_of_size(40), unique_opts(4)));
    expect_dropped(data_packet(30, unique_opts(5, 11))); // hop count above the max
    {
        fake::build_opts_t opts = unique_opts(6); // wrong packet ID
        opts.valid_id           = false;
        expect_dropped(data_packet(30, opts));
    }
    expect_dropped(data_packet(0, unique_opts(7))); // empty data packet
    expect_dropped(build_packet(fake::type_byte(fake::type_t::HANDSHAKE_INITIATE),
                                fake::payload_of_size(100),
                                unique_opts(8))); // wrong handshake length
    expect_dropped(build_packet(
        fake::type_byte(fake::type_t::MESSAGE_ACK), fake::payload_of_size(30), unique_opts(9))); // wrong ack length
    expect_dropped(build_packet(
        fake::type_byte(fake::type_t::CLOSE), fake::payload_of_size(30), unique_opts(10))); // wrong close length

    CHECK(rig.node_world().pending() == 0U);
    rig.flush();
    CHECK(rig.node_world().sent.empty());
}

TEST_CASE("passive spec 6: bad packets are not cached, so they cannot block a good packet claiming the same ID") {
    rig_t             rig;
    const auto        real   = data_packet(40, unique_opts(1));
    fake::vec_bytes_t forged = data_packet(40, unique_opts(2));
    std::ranges::copy(real | std::views::drop(1) | std::views::take(8), forged.begin() + 1);
    rig.receive(forged);
    CHECK(rig.debug_count() == 1U);
    rig.receive(real);
    rig.flush();
    CHECK(rig.node_world().sent.size() == 1U);
}

TEST_CASE("passive spec 6: a packet that fails validation is not relayed even when it was heard before") {
    rig_t      rig;
    const auto pkt = with_xor(data_packet(40, unique_opts(1)), 30, 0xFF); // payload tampered after the ID was computed
    rig.receive(pkt);
    rig.receive(pkt);
    rig.flush();
    CHECK(rig.node_world().sent.empty());
    CHECK(rig.debug_count() == 2U);
}

TEST_CASE("passive spec 10: a packet larger than the MTU is never relayed") {
    rig_t rig;
    rig.receive(data_packet(bhop::config::MAX_PACKET_SIZE, unique_opts(1))); // 255 + 61 bytes
    rig.flush();
    CHECK(rig.node_world().sent.empty());
}

TEST_CASE("passive spec 10: a packet of exactly the MTU is relayed intact") {
    rig_t      rig;
    const auto pkt =
        data_packet(bhop::config::MAX_PACKET_SIZE - fake::consts::DATA_PACKET_METADATA_SIZE, unique_opts(1));
    REQUIRE(pkt.size() == bhop::config::MAX_PACKET_SIZE);
    rig.receive(pkt);
    rig.flush();
    REQUIRE(rig.node_world().sent.size() == 1U);
    CHECK(rig.node_world().sent[0].size() == pkt.size());
}

TEST_CASE("passive: at most MAX_PENDING_PACKETS_TO_RELAY relays wait at once, the overflow is dropped") {
    rig_t rig;
    for (const auto idx : std::views::iota(0uz, MAX_PENDING + 5)) {
        rig.receive(data_packet(20, unique_opts(static_cast<uint8_t>(idx + 1))));
    }
    CHECK(rig.node_world().pending() == MAX_PENDING);
    rig.flush();
    CHECK(rig.node_world().sent.size() == MAX_PENDING);
}

TEST_CASE("passive: a packet dropped for lack of relay space is relayed if it is heard again once there is room") {
    rig_t rig;
    for (const auto idx : std::views::iota(0uz, MAX_PENDING)) {
        rig.receive(data_packet(20, unique_opts(static_cast<uint8_t>(idx + 1))));
    }
    const auto late = data_packet(20, unique_opts(0xEE));
    rig.receive(late); // no room
    rig.flush();
    CHECK(rig.node_world().sent.size() == MAX_PENDING);
    rig.receive(late); // heard again, now there is room
    rig.flush();
    CHECK(rig.node_world().sent.size() == MAX_PENDING + 1);
}

TEST_CASE("passive: all of the node's mutex takes are matched by gives") {
    rig_t rig;
    rig.receive(data_packet(30, unique_opts(1)));
    rig.receive(data_packet(30, unique_opts(1)));
    rig.receive(fake::vec_bytes_t(5, uint8_t{0}));
    rig.flush();
    std::ignore = rig.node.get_debug_counter();
    CHECK(rig.node_world().depth == 0);
    CHECK(rig.node_world().takes == rig.node_world().gives);
    CHECK(rig.node_world().unbalanced == 0);
    CHECK(rig.node_world().takes > 0);
}

TEST_CASE("passive spec 10: reception holds the lock") {
    rig_t rig;
    rig.receive(data_packet(30, unique_opts(1)));
    CHECK(rig.node_world().takes >= 2); // at least init + the reception
    CHECK(rig.node_world().max_depth >= 1);
}

TEST_CASE("passive spec 10: a relay timer firing touches node state and must run under the lock (race)") {
    rig_t rig;
    rig.receive(data_packet(30, unique_opts(1)));
    rig.flush();
    REQUIRE(rig.node_world().sent_mutex_depth.size() == 1U);
    CHECK(rig.node_world().sent_mutex_depth[0] >= 1);
}

TEST_CASE("passive: a relay timer firing inside create_start_timer does not leak the relay slot (race)") {
    rig_t rig;
    rig.node_world().sync_fire = true;
    for (const auto idx : std::views::iota(0uz, MAX_PENDING * 2)) {
        rig.receive(data_packet(20, unique_opts(static_cast<uint8_t>(idx + 1))));
    }
    CHECK(rig.node_world().sent.size() == MAX_PENDING * 2);
}

TEST_CASE("passive: deinit cancels pending relays, forgets the cache and stops listening") {
    [[maybe_unused]] const fake::env_t environment;
    fake::passive_node_t               node;
    REQUIRE(node.init(fake::make_passive_cfg(0)) == bhop::types::error_t::ERR_OK);
    const auto pkt = data_packet(30, unique_opts(1));
    fake::world(0).inject(pkt);
    REQUIRE(fake::world(0).pending() == 1U);
    REQUIRE(node.deinit() == bhop::types::error_t::ERR_OK);
    CHECK(fake::world(0).pending() == 0U);
    fake::world(0).inject(pkt); // radio callback is gone
    CHECK(fake::world(0).sent.empty());

    // after a re-init the old cache must be gone and the same packet is new again
    REQUIRE(node.init(fake::make_passive_cfg(0)) == bhop::types::error_t::ERR_OK);
    fake::world(0).inject(pkt);
    fake::world(0).fire_all();
    CHECK(fake::world(0).sent.size() == 1U);
    CHECK(node.get_debug_counter() == 0U);
}

TEST_CASE("passive: wipes its cache storage on deinit") {
    [[maybe_unused]] const fake::env_t environment;
    fake::passive_node_t               node;
    REQUIRE(node.init(fake::make_passive_cfg(0)) == bhop::types::error_t::ERR_OK);
    const auto wipes_before = fake::system_t::wipe_calls;
    std::ignore             = node.deinit();
    CHECK(fake::system_t::wipe_calls > wipes_before);
}

TEST_CASE("passive: a node never transmits on its own") {
    rig_t rig;
    fake::system_t::now += 10U * 3600U * 1000U;
    rig.flush();
    CHECK(rig.node_world().sent.empty());
}
