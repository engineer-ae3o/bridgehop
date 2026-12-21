// Tests for utils/relay.hpp
//   get_packet_id, drop_or_cache_packet, relay_packet

#include "platform.hpp"

#include "utils/relay.hpp"

#include <array>


namespace {

    using cache_t      = bhop::dedupe::cache_t<fake::system_t, 64>;
    using node_timer_t = bhop::node_timer_t<fake::mutex_t, fake::timers_t, fake::transport_t, false>;

    struct fixture_t {
        cache_t  cache;
        uint32_t debug_counter{};

        fake::mutex_t     mutex;
        fake::timers_t    timers;
        fake::transport_t transport;

        node_timer_t node_timer{mutex, timers, transport};

        bhop::types::sha256_salt_t salt{};

        constexpr fixture_t() {
            salt.fill(0x5A);
        }
    };

    // hop byte first, then 15 bytes that depend on `tag`
    consteval auto make_packet(uint8_t hop_byte, uint8_t tag) {
        std::array<uint8_t, 16> packet{};
        packet[0] = hop_byte;
        for (std::size_t i = 1; i < packet.size(); i++) {
            packet[i] = static_cast<uint8_t>(tag + i);
        }
        return packet;
    }

    // Same as make_packet(...) above, but allowed to run at runtime
    auto make_packet_runtime(uint8_t hop_byte, uint8_t tag) {
        std::array<uint8_t, 16> packet{};
        packet[0] = hop_byte;
        for (std::size_t i = 1; i < packet.size(); i++) {
            packet[i] = static_cast<uint8_t>(tag + i);
        }
        return packet;
    }

} // namespace

TEST_CASE("packet id is the first 8 bytes of SHA256(salt + packet from byte 1)") {
    fake::reset_all();
    fixture_t      fixture;
    constexpr auto packet = make_packet(0x05, 1);

    const auto packet_id = bhop::utils::get_packet_id<fake::sha256_t>(packet, fixture.salt);

    const auto digest =
        fake::sha256_t::get_hash(std::span<const uint8_t>{packet.data() + 1, packet.size() - 1}, fixture.salt);
    CHECK(std::memcmp(packet_id.data(), digest.data(), packet_id.size()) == 0);
}

TEST_CASE("packet id ignores byte 0 (hop count and reserved bits)") {
    fake::reset_all();
    fixture_t fixture;

    const auto id_hop_5   = bhop::utils::get_packet_id<fake::sha256_t>(make_packet(0x05, 1), fixture.salt);
    const auto id_hop_9   = bhop::utils::get_packet_id<fake::sha256_t>(make_packet(0x09, 1), fixture.salt);
    const auto id_reserve = bhop::utils::get_packet_id<fake::sha256_t>(make_packet(0xA5, 1), fixture.salt);

    CHECK(id_hop_5 == id_hop_9);
    CHECK(id_hop_5 == id_reserve);
}

TEST_CASE("packet id changes with any other byte and with the salt") {
    fake::reset_all();
    fixture_t fixture;
    auto      packet = make_packet(0x05, 1);

    const auto original = bhop::utils::get_packet_id<fake::sha256_t>(packet, fixture.salt);

    SUBCASE("frame byte") {
        *(packet.begin() + 1) ^= 0x01;
        CHECK(bhop::utils::get_packet_id<fake::sha256_t>(packet, fixture.salt) != original);
    }
    SUBCASE("last byte") {
        *(packet.end() - 1) ^= 0x01;
        CHECK(bhop::utils::get_packet_id<fake::sha256_t>(packet, fixture.salt) != original);
    }
    SUBCASE("salt") {
        fixture.salt[0] ^= 0x01;
        CHECK(bhop::utils::get_packet_id<fake::sha256_t>(packet, fixture.salt) != original);
    }
}

TEST_CASE("drop_or_cache_packet caches a new packet and drops a repeat") {
    fake::reset_all();
    fixture_t fixture;

    CHECK_FALSE(bhop::utils::drop_or_cache_packet<fake::sha256_t>(
        make_packet(0x05, 1), fixture.cache, fixture.debug_counter, fixture.salt));
    CHECK(fixture.cache.get_num_of_used_slots() == 1u);
    CHECK(fixture.debug_counter == 0u);

    CHECK(bhop::utils::drop_or_cache_packet<fake::sha256_t>(
        make_packet(0x05, 1), fixture.cache, fixture.debug_counter, fixture.salt));
    CHECK(fixture.cache.get_num_of_used_slots() == 1u);
    CHECK(fixture.debug_counter == 1u);
}

TEST_CASE("the same packet with a different hop count is a repeat") {
    fake::reset_all();
    fixture_t fixture;

    CHECK_FALSE(bhop::utils::drop_or_cache_packet<fake::sha256_t>(
        make_packet(0x09, 1), fixture.cache, fixture.debug_counter, fixture.salt));
    CHECK(bhop::utils::drop_or_cache_packet<fake::sha256_t>(
        make_packet(0x03, 1), fixture.cache, fixture.debug_counter, fixture.salt));
}

TEST_CASE("a different packet is not a repeat") {
    fake::reset_all();
    fixture_t fixture;

    CHECK_FALSE(bhop::utils::drop_or_cache_packet<fake::sha256_t>(
        make_packet(0x05, 1), fixture.cache, fixture.debug_counter, fixture.salt));
    CHECK_FALSE(bhop::utils::drop_or_cache_packet<fake::sha256_t>(
        make_packet(0x05, 2), fixture.cache, fixture.debug_counter, fixture.salt));
}

TEST_CASE("a packet is heard again after it has left the cache") {
    fake::reset_all();

    fixture_t      fixture;
    constexpr auto packet = make_packet(0x05, 1);

    CHECK_FALSE(
        bhop::utils::drop_or_cache_packet<fake::sha256_t>(packet, fixture.cache, fixture.debug_counter, fixture.salt));
    fake::system_t::time_now_ms += bhop::config::DEDUPE_CACHE_ENTRY_TIMEOUT_MS;
    CHECK_FALSE(
        bhop::utils::drop_or_cache_packet<fake::sha256_t>(packet, fixture.cache, fixture.debug_counter, fixture.salt));
}

TEST_CASE("relay_packet drops a packet whose hop count is 0") {
    fake::reset_all();

    fixture_t      fixture;
    constexpr auto packet = make_packet(0x00, 1);

    bhop::utils::relay_packet<fake::sha256_t, fake::rng_t>(packet, fixture.node_timer, fixture.cache, fixture.salt);
    CHECK(fake::timers_t::count == 0u);
}

TEST_CASE("relay_packet ignores the reserved bits when checking the hop count") {
    fake::reset_all();

    fixture_t      fixture;
    constexpr auto packet = make_packet(0xA0, 1); // reserved bits set, hop count 0

    bhop::utils::relay_packet<fake::sha256_t, fake::rng_t>(packet, fixture.node_timer, fixture.cache, fixture.salt);
    CHECK(fake::timers_t::count == 0u);
}

TEST_CASE("relay_packet sends the packet later with the hop count lowered by one") {
    fake::reset_all();

    fixture_t      fixture;
    constexpr auto packet = make_packet(0x03, 1);
    bhop::utils::relay_packet<fake::sha256_t, fake::rng_t>(packet, fixture.node_timer, fixture.cache, fixture.salt);

    // Nothing is sent until the delay is over
    CHECK(fake::timers_t::count == 1u);
    CHECK(fake::transport_t::sent_count == 0u);

    fake::timers_t::fire_all();
    REQUIRE(fake::transport_t::sent_count == 1u);

    const auto sent = fake::transport_t::sent_packet(0);
    REQUIRE(sent.size() == packet.size());
    CHECK(sent[0] == 0x02);
    CHECK(std::memcmp(sent.data() + 1, packet.data() + 1, packet.size() - 1) == 0);
}

TEST_CASE("relay delay is inside the configured interval") {
    fake::reset_all();
    fixture_t fixture;

    SUBCASE("lowest random value gives the minimum delay") {
        fake::rng_t::use_fixed  = true;
        fake::rng_t::fixed_byte = 0x00;
        bhop::utils::relay_packet<fake::sha256_t, fake::rng_t>(
            make_packet(0x05, 1), fixture.node_timer, fixture.cache, fixture.salt);
        CHECK(fake::timers_t::last_timeout_ms == bhop::config::PROPAGATION_DELAY_MIN_MS);
    }
    SUBCASE("highest random value gives the maximum delay") {
        fake::rng_t::use_fixed  = true;
        fake::rng_t::fixed_byte = 0xFF;
        bhop::utils::relay_packet<fake::sha256_t, fake::rng_t>(
            make_packet(0x05, 1), fixture.node_timer, fixture.cache, fixture.salt);
        CHECK(fake::timers_t::last_timeout_ms == bhop::config::PROPAGATION_DELAY_MAX_MS);
    }
    SUBCASE("any random value stays inside") {
        for (uint8_t tag = 0; tag < 10; tag++) {
            bhop::utils::relay_packet<fake::sha256_t, fake::rng_t>(
                make_packet_runtime(0x05, tag), fixture.node_timer, fixture.cache, fixture.salt);
            CHECK(fake::timers_t::last_timeout_ms >= bhop::config::PROPAGATION_DELAY_MIN_MS);
            CHECK(fake::timers_t::last_timeout_ms <= bhop::config::PROPAGATION_DELAY_MAX_MS);
        }
    }
}

TEST_CASE("when no timer is free the packet is removed from the cache and dropped") {
    fake::reset_all();
    fixture_t fixture;

    // Use up every relay slot
    for (uint32_t i = 0; i < bhop::config::MAX_PENDING_PACKETS_TO_RELAY; i++) {
        const auto packet = make_packet_runtime(0x05, static_cast<uint8_t>(i));
        REQUIRE_FALSE(bhop::utils::drop_or_cache_packet<fake::sha256_t>(
            packet, fixture.cache, fixture.debug_counter, fixture.salt));
        bhop::utils::relay_packet<fake::sha256_t, fake::rng_t>(packet, fixture.node_timer, fixture.cache, fixture.salt);
    }
    REQUIRE(fake::timers_t::count == bhop::config::MAX_PENDING_PACKETS_TO_RELAY);

    // One more
    constexpr auto extra    = make_packet(0x05, 100);
    const auto     extra_id = bhop::utils::get_packet_id<fake::sha256_t>(extra, fixture.salt);
    REQUIRE_FALSE(
        bhop::utils::drop_or_cache_packet<fake::sha256_t>(extra, fixture.cache, fixture.debug_counter, fixture.salt));
    REQUIRE(fixture.cache.is_packet_present(extra_id));

    bhop::utils::relay_packet<fake::sha256_t, fake::rng_t>(extra, fixture.node_timer, fixture.cache, fixture.salt);

    CHECK(fake::timers_t::count == bhop::config::MAX_PENDING_PACKETS_TO_RELAY);
    CHECK_FALSE(fixture.cache.is_packet_present(extra_id));
}
