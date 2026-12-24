// Tests for passive/node.hpp
// A passive node has no identity. All it does is drop repeats and relay everything else.

#include "platform.hpp"
#include "helpers.hpp"

#include "passive/node.hpp"


namespace {

    using config_t = bhop::passive::config_t<fake::transport_t, fake::timers_t, fake::mutex_t>;
    using node_t   = bhop::passive::
        node_t<fake::transport_t, fake::timers_t, fake::mutex_t, fake::rng_t, fake::sha256_t, fake::system_t>;
    using err_t = bhop::types::error_t;
    using helpers::make_foreign_packet;

    constexpr uint8_t HOP_5 = 0x05;

} // namespace

TEST_CASE("init and deinit") {
    fake::reset_all();
    node_t node(config_t{});

    SUBCASE("deinit before init fails") {
        CHECK(node.deinit() == err_t::ERR_INVALID_STATE);
    }
    SUBCASE("init works once") {
        CHECK(node.init() == err_t::ERR_OK);
        CHECK(node.init() == err_t::ERR_INVALID_STATE);
    }
    SUBCASE("init registers the packet callback and deinit removes it") {
        REQUIRE(node.init() == err_t::ERR_OK);
        CHECK(fake::transport_t::is_initialized);
        CHECK(fake::timers_t::is_initialized);

        CHECK(node.deinit() == err_t::ERR_OK);
        CHECK_FALSE(fake::transport_t::is_initialized);
        CHECK_FALSE(fake::timers_t::is_initialized);
        CHECK(node.deinit() == err_t::ERR_INVALID_STATE);
    }
    SUBCASE("can be initialised again after deinit") {
        REQUIRE(node.init() == err_t::ERR_OK);
        REQUIRE(node.deinit() == err_t::ERR_OK);
        CHECK(node.init() == err_t::ERR_OK);
    }
}

TEST_CASE("the mutex is set up for the whole life of the node") {
    fake::reset_all();
    {
        node_t node(config_t{});
        CHECK(fake::mutex_t::init_count == 1u);
        CHECK(fake::mutex_t::deinit_count == 0u);
    }
    CHECK(fake::mutex_t::deinit_count == 1u);
}

TEST_CASE("the debug counter") {
    fake::reset_all();
    node_t node(config_t{});

    SUBCASE("is not available before init") {
        CHECK_FALSE(node.get_debug_counter().has_value());
    }
    SUBCASE("starts at 0") {
        REQUIRE(node.init() == err_t::ERR_OK);
        REQUIRE(node.get_debug_counter().has_value());
        CHECK(node.get_debug_counter().value() == 0u);
    }
    SUBCASE("is reset by deinit") {
        REQUIRE(node.init() == err_t::ERR_OK);

        // Node sees the same packet twice, drops the second time and increments the debug counter
        fake::transport_t::inject(make_foreign_packet(HOP_5, 1).span());
        fake::transport_t::inject(make_foreign_packet(HOP_5, 1).span());
        REQUIRE(node.get_debug_counter().value() == 1u);

        REQUIRE(node.deinit() == err_t::ERR_OK);
        CHECK_FALSE(node.get_debug_counter().has_value());
        REQUIRE(node.init() == err_t::ERR_OK);
        CHECK(node.get_debug_counter().value() == 0u);
    }
}

TEST_CASE("a new packet is relayed after a delay with its hop count lowered") {
    fake::reset_all();
    node_t node(config_t{});
    REQUIRE(node.init() == err_t::ERR_OK);

    constexpr auto packet = make_foreign_packet(0xA5, 1); // reserved bits 0xA, hop count 5
    fake::transport_t::inject(packet.span());

    CHECK(fake::timers_t::count == 1u);
    CHECK(fake::transport_t::sent_count == 0u);

    fake::timers_t::fire_all();
    REQUIRE(fake::transport_t::sent_count == 1u);

    const auto sent = fake::transport_t::sent_packet(0);
    REQUIRE(sent.size() == packet.size);
    CHECK(sent[0] == 0xA4);
    CHECK(std::memcmp(sent.data() + 1, packet.bytes.data() + 1, packet.size - 1) == 0);
}

TEST_CASE("the relay delay is inside the configured interval") {
    fake::reset_all();
    node_t node(config_t{});
    REQUIRE(node.init() == err_t::ERR_OK);

    for (uint8_t tag = 0; tag < 10; tag++) {
        fake::transport_t::inject(make_foreign_packet(HOP_5, tag).span());
        CHECK(fake::timers_t::last_timeout_ms >= bhop::config::PROPAGATION_DELAY_MIN_MS);
        CHECK(fake::timers_t::last_timeout_ms <= bhop::config::PROPAGATION_DELAY_MAX_MS);
    }
}

TEST_CASE("a packet with a hop count of 0 is not relayed") {
    fake::reset_all();
    node_t node(config_t{});
    REQUIRE(node.init() == err_t::ERR_OK);

    fake::transport_t::inject(make_foreign_packet(0x00, 1).span());

    CHECK(fake::timers_t::count == 0u);
}

TEST_CASE("a packet that was already heard is dropped") {
    fake::reset_all();
    node_t node(config_t{});
    REQUIRE(node.init() == err_t::ERR_OK);

    fake::transport_t::inject(make_foreign_packet(HOP_5, 1).span());
    fake::transport_t::inject(make_foreign_packet(HOP_5, 1).span());

    CHECK(fake::timers_t::count == 1u);
    CHECK(node.get_debug_counter().value() == 1u);
}

TEST_CASE("the same packet with a different hop count is a repeat") {
    fake::reset_all();
    node_t node(config_t{});
    REQUIRE(node.init() == err_t::ERR_OK);

    fake::transport_t::inject(make_foreign_packet(0x09, 1).span());
    fake::transport_t::inject(make_foreign_packet(0x03, 1).span());

    // Only one pending packet timer should be started
    CHECK(fake::timers_t::count == 1u);
}

TEST_CASE("different packets are all relayed") {
    fake::reset_all();
    node_t node(config_t{});
    REQUIRE(node.init() == err_t::ERR_OK);

    fake::transport_t::inject(make_foreign_packet(HOP_5, 1).span());
    fake::transport_t::inject(make_foreign_packet(HOP_5, 2).span());

    CHECK(fake::timers_t::count == 2u);
}

TEST_CASE("a repeat is relayed again once the cache entry has expired") {
    fake::reset_all();
    node_t node(config_t{});
    REQUIRE(node.init() == err_t::ERR_OK);

    fake::transport_t::inject(make_foreign_packet(HOP_5, 1).span());
    fake::system_t::time_now_ms += bhop::config::DEDUPE_CACHE_ENTRY_TIMEOUT_MS;
    fake::transport_t::inject(make_foreign_packet(HOP_5, 1).span());

    CHECK(fake::timers_t::count == 2u);
}

TEST_CASE("packets with a bad size are counted and not relayed") {
    fake::reset_all();
    node_t node(config_t{});
    REQUIRE(node.init() == err_t::ERR_OK);

    SUBCASE("shorter than 2 bytes") {
        fake::transport_t::inject(make_foreign_packet(HOP_5, 1, 1).span());
    }
    SUBCASE("larger than the MTU") {
        const std::array<uint8_t, bhop::config::TRANSPORT_MTU_BYTES + 1> too_big{HOP_5, 0x01};
        fake::transport_t::inject(too_big);
    }

    CHECK(fake::timers_t::count == 0u);
    CHECK(node.get_debug_counter().value() == 1u);
}

TEST_CASE("a 2 byte packet is relayed") {
    fake::reset_all();
    node_t node(config_t{});
    REQUIRE(node.init() == err_t::ERR_OK);

    fake::transport_t::inject(make_foreign_packet(HOP_5, 1, 2).span());

    CHECK(fake::timers_t::count == 1u);
}

TEST_CASE("when every relay slot is busy the packet is dropped and can be relayed later") {
    fake::reset_all();
    node_t node(config_t{});
    REQUIRE(node.init() == err_t::ERR_OK);

    for (uint32_t i = 0; i < bhop::config::MAX_PENDING_PACKETS_TO_RELAY; i++) {
        fake::transport_t::inject(make_foreign_packet(HOP_5, static_cast<uint8_t>(i)).span());
    }
    REQUIRE(fake::timers_t::count == bhop::config::MAX_PENDING_PACKETS_TO_RELAY);

    // No slot left: this one should be dropped and not added to the cache
    const auto extra = make_foreign_packet(HOP_5, 100);
    fake::transport_t::inject(extra.span());
    CHECK(fake::timers_t::count == bhop::config::MAX_PENDING_PACKETS_TO_RELAY);

    // The node must have forgotten it, so hearing it again after a slot frees up relays it
    REQUIRE(fake::timers_t::fire_first());
    CHECK(fake::timers_t::count == (bhop::config::MAX_PENDING_PACKETS_TO_RELAY - 1));

    fake::transport_t::inject(extra.span());
    CHECK(fake::timers_t::count == bhop::config::MAX_PENDING_PACKETS_TO_RELAY);
    CHECK(fake::transport_t::sent_count == 1u);
}

TEST_CASE("deinit cancels pending relays") {
    fake::reset_all();
    node_t node(config_t{});
    REQUIRE(node.init() == err_t::ERR_OK);
    fake::transport_t::inject(make_foreign_packet(HOP_5, 1).span());
    REQUIRE(fake::timers_t::count == 1u);

    REQUIRE(node.deinit() == err_t::ERR_OK);

    CHECK(fake::timers_t::count == 0u);
    CHECK(fake::transport_t::sent_count == 0u);
}

TEST_CASE("every packet handled takes and releases the mutex once") {
    fake::reset_all();
    node_t node(config_t{});
    REQUIRE(node.init() == err_t::ERR_OK);
    fake::mutex_t::reset();

    fake::transport_t::inject(make_foreign_packet(HOP_5, 1).span());
    fake::transport_t::inject(make_foreign_packet(HOP_5, 1).span());

    CHECK(fake::mutex_t::take_count == 2u);
    CHECK(fake::mutex_t::give_count == 2u);
    CHECK(fake::mutex_t::max_depth == 1u);
}
