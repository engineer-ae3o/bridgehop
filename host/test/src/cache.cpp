// Tests for utils/cache.hpp (dedupe cache)

#include "platform.hpp"

#include "utils/cache.hpp"


namespace {

    // Small on purpose so "full" is easy to reach
    using small_cache_t = bhop::dedupe::cache_t<fake::system_t, 4>;

    constexpr uint32_t TIMEOUT_MS = bhop::config::DEDUPE_CACHE_ENTRY_TIMEOUT_MS;

    consteval bhop::types::packet_id_t make_packet_id(uint8_t fill) {
        bhop::types::packet_id_t node_id{};
        node_id.fill(fill);
        return node_id;
    }

} // namespace

TEST_CASE("a new cache is empty") {
    fake::reset_all();
    small_cache_t cache;

    CHECK(cache.get_num_of_used_slots() == 0u);
    CHECK_FALSE(cache.is_packet_present(make_packet_id(1)));
}

TEST_CASE("an inserted packet is found, others are not") {
    fake::reset_all();
    small_cache_t cache;

    cache.insert_packet(make_packet_id(1));

    CHECK(cache.is_packet_present(make_packet_id(1)));
    CHECK_FALSE(cache.is_packet_present(make_packet_id(2)));
    CHECK(cache.get_num_of_used_slots() == 1u);
}

TEST_CASE("remove_packet") {
    fake::reset_all();
    small_cache_t cache;
    cache.insert_packet(make_packet_id(1));

    SUBCASE("removes a packet that is there") {
        CHECK(cache.remove_packet(make_packet_id(1)));
        CHECK_FALSE(cache.is_packet_present(make_packet_id(1)));
        CHECK(cache.get_num_of_used_slots() == 0u);
    }
    SUBCASE("returns false for a packet that is not there") {
        CHECK_FALSE(cache.remove_packet(make_packet_id(2)));
        CHECK(cache.get_num_of_used_slots() == 1u);
    }
    SUBCASE("returns false the second time") {
        CHECK(cache.remove_packet(make_packet_id(1)));
        CHECK_FALSE(cache.remove_packet(make_packet_id(1)));
    }
}

TEST_CASE("an entry lives for exactly the timeout") {
    fake::reset_all();
    small_cache_t cache;

    fake::system_t::time_now_ms = 1000;
    cache.insert_packet(make_packet_id(1));

    fake::system_t::time_now_ms = 1000 + TIMEOUT_MS - 1;
    CHECK(cache.is_packet_present(make_packet_id(1)));

    fake::system_t::time_now_ms = 1000 + TIMEOUT_MS;
    CHECK_FALSE(cache.is_packet_present(make_packet_id(1)));
    CHECK(cache.get_num_of_used_slots() == 0u);
}

TEST_CASE("when full, the oldest entry is evicted") {
    fake::reset_all();
    small_cache_t cache;

    fake::system_t::time_now_ms = 100;
    cache.insert_packet(make_packet_id(1));
    fake::system_t::time_now_ms = 200;
    cache.insert_packet(make_packet_id(2));
    fake::system_t::time_now_ms = 300;
    cache.insert_packet(make_packet_id(3));
    fake::system_t::time_now_ms = 400;
    cache.insert_packet(make_packet_id(4));
    REQUIRE(cache.get_num_of_used_slots() == 4u);

    fake::system_t::time_now_ms = 500;
    cache.insert_packet(make_packet_id(5));

    CHECK(cache.get_num_of_used_slots() == 4u);
    CHECK_FALSE(cache.is_packet_present(make_packet_id(1)));
    CHECK(cache.is_packet_present(make_packet_id(2)));
    CHECK(cache.is_packet_present(make_packet_id(3)));
    CHECK(cache.is_packet_present(make_packet_id(4)));
    CHECK(cache.is_packet_present(make_packet_id(5)));
}

TEST_CASE("an expired slot is reused before a live entry is evicted") {
    fake::reset_all();
    small_cache_t cache;

    fake::system_t::time_now_ms = 100;
    cache.insert_packet(make_packet_id(1));
    fake::system_t::time_now_ms = 200;
    cache.insert_packet(make_packet_id(2));
    fake::system_t::time_now_ms = 300;
    cache.insert_packet(make_packet_id(3));
    fake::system_t::time_now_ms = 400;
    cache.insert_packet(make_packet_id(4));

    // Packet 1 has expired, the other three have not
    fake::system_t::time_now_ms = 100 + TIMEOUT_MS;
    cache.insert_packet(make_packet_id(5));

    CHECK_FALSE(cache.is_packet_present(make_packet_id(1)));
    CHECK(cache.is_packet_present(make_packet_id(2)));
    CHECK(cache.is_packet_present(make_packet_id(3)));
    CHECK(cache.is_packet_present(make_packet_id(4)));
    CHECK(cache.is_packet_present(make_packet_id(5)));
}

TEST_CASE("erase empties the cache") {
    fake::reset_all();
    small_cache_t cache;
    cache.insert_packet(make_packet_id(1));
    cache.insert_packet(make_packet_id(2));

    cache.erase();

    CHECK(cache.get_num_of_used_slots() == 0u);
    CHECK_FALSE(cache.is_packet_present(make_packet_id(1)));
}

TEST_CASE("a clock value of 0 still works (0 marks an empty slot)") {
    fake::reset_all();
    small_cache_t cache;

    fake::system_t::time_now_ms = 0;
    cache.insert_packet(make_packet_id(1));

    CHECK(cache.is_packet_present(make_packet_id(1)));
    CHECK(cache.get_num_of_used_slots() == 1u);
}

TEST_CASE("the default size is DEDUPE_CACHE_SIZE") {
    fake::reset_all();
    bhop::dedupe::cache_t<fake::system_t> cache;

    for (uint32_t i = 0; i < bhop::config::DEDUPE_CACHE_SIZE + 1; i++) {
        bhop::types::packet_id_t packet_id{};
        packet_id[0] = static_cast<uint8_t>(i);
        packet_id[1] = static_cast<uint8_t>(i >> 8);
        cache.insert_packet(packet_id);
    }

    CHECK(cache.get_num_of_used_slots() == bhop::config::DEDUPE_CACHE_SIZE);
}
