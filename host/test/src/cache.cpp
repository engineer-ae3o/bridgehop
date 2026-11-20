// Spec section 6: duplicate cache (entry lifetime, eviction of the oldest entry, 32 and 64 bit ticks)

#define DOCTEST_CONFIG_NO_EXCEPTIONS_BUT_WITH_ALL_ASSERTS
#include "doctest.hpp"
#include "test/platform.hpp"

#include <memory>
#include <ranges>
#include <cstddef>
#include <cstdint>


namespace {

    using packet_id_t = fake::types::packet_id_t;

    template<std::size_t slot_count>
    using cache_t = bhop::dedupe::cache_t<fake::system_t, slot_count>;

    template<std::size_t slot_count>
    using cache64_t = bhop::dedupe::cache_t<fake::system64_t, slot_count>;

    constexpr uint32_t LIFETIME_MS = fake::cfg::DEDUPE_CACHE_ENTRY_TIMEOUT_MS;

    packet_id_t id_filled(int value) {
        packet_id_t result{};
        result.fill(static_cast<uint8_t>(value));
        return result;
    }

} // namespace

TEST_CASE("cache: starts empty") {
    [[maybe_unused]] const fake::env_t environment;
    cache_t<4>                         cache;

    CHECK_FALSE(cache.is_packet_present(id_filled(1)));
    CHECK(cache.get_num_of_used_slots() == 0U);
}

TEST_CASE("cache: inserted IDs are found and others are not") {
    [[maybe_unused]] const fake::env_t environment;
    cache_t<8>                         cache;

    cache.insert_packet(id_filled(1));
    cache.insert_packet(id_filled(2));
    CHECK(cache.is_packet_present(id_filled(1)));
    CHECK(cache.is_packet_present(id_filled(2)));
    CHECK_FALSE(cache.is_packet_present(id_filled(3)));
    CHECK(cache.get_num_of_used_slots() == 2U);
}

TEST_CASE("cache: an ID differing in a single byte is a different ID") {
    [[maybe_unused]] const fake::env_t environment;
    cache_t<8>                         cache;

    const auto original = id_filled(5);
    cache.insert_packet(original);

    auto last_byte_flipped = original;
    last_byte_flipped[7] ^= 1;
    CHECK_FALSE(cache.is_packet_present(last_byte_flipped));

    auto first_byte_flipped = original;
    first_byte_flipped[0] ^= 1;
    CHECK_FALSE(cache.is_packet_present(first_byte_flipped));
}

TEST_CASE("cache spec 6: entries live for 120 seconds since first heard") {
    [[maybe_unused]] const fake::env_t environment;
    cache_t<8>                         cache;

    cache.insert_packet(id_filled(1));
    fake::system_t::now += LIFETIME_MS - 1;
    CHECK(cache.is_packet_present(id_filled(1)));
    fake::system_t::now += 2; // now 120001 ms after insertion
    CHECK_FALSE(cache.is_packet_present(id_filled(1)));
    CHECK(cache.get_num_of_used_slots() == 0U);
}

TEST_CASE("cache spec 6: looking an ID up does not extend its lifetime") {
    [[maybe_unused]] const fake::env_t environment;
    cache_t<8>                         cache;

    cache.insert_packet(id_filled(1));
    fake::system_t::now += 100'000;
    CHECK(cache.is_packet_present(id_filled(1)));
    fake::system_t::now += 21'000; // 121 s after the first hearing, 21 s after the last lookup
    CHECK_FALSE(cache.is_packet_present(id_filled(1)));
}

TEST_CASE("cache spec 6: entries age independently") {
    [[maybe_unused]] const fake::env_t environment;
    cache_t<8>                         cache;

    cache.insert_packet(id_filled(1));
    fake::system_t::now += 60'000;
    cache.insert_packet(id_filled(2));
    fake::system_t::now += 61'000; // 1 is 121 s old, 2 is 61 s old
    CHECK_FALSE(cache.is_packet_present(id_filled(1)));
    CHECK(cache.is_packet_present(id_filled(2)));
}

TEST_CASE("cache spec 6: when full, the oldest entry is evicted") {
    [[maybe_unused]] const fake::env_t environment;
    cache_t<4>                         cache;

    for (const auto value : std::views::iota(1, 5)) {
        cache.insert_packet(id_filled(value));
        fake::system_t::now += 10;
    }
    cache.insert_packet(id_filled(5));
    CHECK_FALSE(cache.is_packet_present(id_filled(1)));
    for (const auto value : std::views::iota(2, 6)) {
        CHECK(cache.is_packet_present(id_filled(value)));
    }
    CHECK(cache.get_num_of_used_slots() == 4U);
}

TEST_CASE("cache spec 6: eviction keeps picking the oldest, wherever it sits in storage") {
    [[maybe_unused]] const fake::env_t environment;
    cache_t<4>                         cache;

    for (const auto value : std::views::iota(1, 5)) {
        cache.insert_packet(id_filled(value));
        fake::system_t::now += 10;
    }
    // evict 1, then 2, then 3, then 4, in age order, each replacement being the newest
    for (const auto newest : std::views::iota(5, 9)) {
        cache.insert_packet(id_filled(newest));
        fake::system_t::now += 10;
        CHECK_FALSE(cache.is_packet_present(id_filled(newest - 4)));
        for (const auto survivor : std::views::iota(newest - 3, newest + 1)) {
            CHECK(cache.is_packet_present(id_filled(survivor)));
        }
    }
}

TEST_CASE("cache spec 6: eviction is by age, not insertion slot, after a removal leaves a hole") {
    [[maybe_unused]] const fake::env_t environment;
    cache_t<3>                         cache;

    cache.insert_packet(id_filled(1));
    fake::system_t::now += 10;
    cache.insert_packet(id_filled(2));
    fake::system_t::now += 10;
    cache.insert_packet(id_filled(3));
    fake::system_t::now += 10;
    CHECK(cache.remove_packet(id_filled(1))); // hole in the first slot
    cache.insert_packet(id_filled(4));        // fills the hole, newest
    fake::system_t::now += 10;
    cache.insert_packet(id_filled(5)); // full: must evict 2 (oldest), not whatever sits in slot 0
    CHECK_FALSE(cache.is_packet_present(id_filled(2)));
    CHECK(cache.is_packet_present(id_filled(3)));
    CHECK(cache.is_packet_present(id_filled(4)));
    CHECK(cache.is_packet_present(id_filled(5)));
}

TEST_CASE("cache: expired slots are reused before anything live is evicted") {
    [[maybe_unused]] const fake::env_t environment;
    cache_t<2>                         cache;

    cache.insert_packet(id_filled(1));
    fake::system_t::now += 70'000;
    cache.insert_packet(id_filled(2));
    fake::system_t::now += 51'000; // 1 expired, 2 alive
    cache.insert_packet(id_filled(3));
    CHECK(cache.is_packet_present(id_filled(2)));
    CHECK(cache.is_packet_present(id_filled(3)));
    CHECK_FALSE(cache.is_packet_present(id_filled(1)));
}

TEST_CASE("cache: remove_packet") {
    [[maybe_unused]] const fake::env_t environment;
    cache_t<4>                         cache;

    cache.insert_packet(id_filled(1));
    cache.insert_packet(id_filled(2));
    CHECK(cache.remove_packet(id_filled(1)));
    CHECK_FALSE(cache.is_packet_present(id_filled(1)));
    CHECK(cache.is_packet_present(id_filled(2)));
    CHECK(cache.get_num_of_used_slots() == 1U);
    CHECK_FALSE(cache.remove_packet(id_filled(1))); // already gone
    CHECK_FALSE(cache.remove_packet(id_filled(9))); // never there
}

TEST_CASE("cache: removing an expired entry reports false") {
    [[maybe_unused]] const fake::env_t environment;
    cache_t<4>                         cache;

    cache.insert_packet(id_filled(1));
    fake::system_t::now += LIFETIME_MS + 1;
    CHECK_FALSE(cache.remove_packet(id_filled(1)));
}

TEST_CASE("cache: a freed slot can be reused without evicting anyone") {
    [[maybe_unused]] const fake::env_t environment;
    cache_t<3>                         cache;

    cache.insert_packet(id_filled(1));
    cache.insert_packet(id_filled(2));
    cache.insert_packet(id_filled(3));
    CHECK(cache.remove_packet(id_filled(2)));
    cache.insert_packet(id_filled(4));
    CHECK(cache.is_packet_present(id_filled(1)));
    CHECK(cache.is_packet_present(id_filled(3)));
    CHECK(cache.is_packet_present(id_filled(4)));
    CHECK(cache.get_num_of_used_slots() == 3U);
}

TEST_CASE("cache: erase forgets everything and wipes the storage") {
    [[maybe_unused]] const fake::env_t environment;
    cache_t<4>                         cache;

    cache.insert_packet(id_filled(1));
    cache.insert_packet(id_filled(2));
    const auto wipes_before = fake::system_t::wipe_calls;
    cache.erase();
    CHECK(fake::system_t::wipe_calls > wipes_before);
    CHECK_FALSE(cache.is_packet_present(id_filled(1)));
    CHECK_FALSE(cache.is_packet_present(id_filled(2)));
    CHECK(cache.get_num_of_used_slots() == 0U);
}

TEST_CASE("cache: a tick of 0 is reserved, an entry inserted at tick 0 is still an entry (edge)") {
    [[maybe_unused]] const fake::env_t environment;
    fake::system_t::now = 0;
    cache_t<4> cache;

    cache.insert_packet(id_filled(1));
    CHECK(cache.is_packet_present(id_filled(1)));
    CHECK(cache.get_num_of_used_slots() == 1U);
}

TEST_CASE("cache: entries survive the 32 bit tick wrapping around") {
    [[maybe_unused]] const fake::env_t environment;
    fake::system_t::now = 0xFFFFFFF0U;
    cache_t<4> cache;

    cache.insert_packet(id_filled(1));
    fake::system_t::now += 0x20; // wraps to 0x10
    CHECK(fake::system_t::now == 0x10U);
    CHECK(cache.is_packet_present(id_filled(1)));
    fake::system_t::now += LIFETIME_MS;
    CHECK_FALSE(cache.is_packet_present(id_filled(1)));
}

TEST_CASE("cache: eviction still picks the oldest across a 32 bit tick wrap") {
    [[maybe_unused]] const fake::env_t environment;
    fake::system_t::now = 0xFFFFFFF0U;
    cache_t<3> cache;

    cache.insert_packet(id_filled(1));
    fake::system_t::now += 5;
    cache.insert_packet(id_filled(2));
    fake::system_t::now += 5;
    cache.insert_packet(id_filled(3)); // tick 0xFFFFFFFA
    fake::system_t::now += 20;         // wraps
    cache.insert_packet(id_filled(4));
    CHECK_FALSE(cache.is_packet_present(id_filled(1)));
    CHECK(cache.is_packet_present(id_filled(2)));
    CHECK(cache.is_packet_present(id_filled(3)));
    CHECK(cache.is_packet_present(id_filled(4)));
}

TEST_CASE("cache: works with 64 bit ticks, including values above 2^32") {
    [[maybe_unused]] const fake::env_t environment;
    fake::system64_t::now = 0x1'0000'0000ULL + 5;
    cache64_t<4> cache;

    cache.insert_packet(id_filled(1));
    fake::system64_t::now += LIFETIME_MS - 1;
    CHECK(cache.is_packet_present(id_filled(1)));
    fake::system64_t::now += 2;
    CHECK_FALSE(cache.is_packet_present(id_filled(1)));
}

TEST_CASE("cache: the default sized cache holds DEDUPE_CACHE_SIZE live entries") {
    [[maybe_unused]] const fake::env_t environment;
    const auto                         cache = std::make_unique<bhop::dedupe::cache_t<fake::system_t>>();

    for (const auto idx : std::views::iota(0U, fake::cfg::DEDUPE_CACHE_SIZE)) {
        packet_id_t entry{};
        entry[0] = static_cast<uint8_t>(idx);
        entry[1] = static_cast<uint8_t>(idx >> 8);
        entry[7] = 1;
        cache->insert_packet(entry);
    }
    CHECK(cache->get_num_of_used_slots() == fake::cfg::DEDUPE_CACHE_SIZE);

    packet_id_t first{};
    first[7] = 1;
    CHECK(cache->is_packet_present(first));
}
