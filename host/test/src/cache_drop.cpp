// Spec section 6 steps 1-4 and 5.1 rules: which packets are dropped, which are cached

#define DOCTEST_CONFIG_NO_EXCEPTIONS_BUT_WITH_ALL_ASSERTS
#include "doctest.hpp"
#include "test/platform.hpp"

#include <span>
#include <ranges>
#include <vector>
#include <utility>
#include <cstddef>
#include <cstdint>
#include <algorithm>


namespace {

    using cache_t = bhop::dedupe::cache_t<fake::system_t, 64>;

    template<typename cache_type_t>
    bool dropped(const fake::vec_bytes_t& packet, cache_type_t& cache, uint32_t& drop_counter) {
        return bhop::utils::drop_or_cache_packet<fake::sha256_t>(
            std::span<const uint8_t>(packet.data(), packet.size()), cache, drop_counter);
    }

    fake::types::packet_id_t id_in_packet(const fake::vec_bytes_t& packet) {
        fake::types::packet_id_t packet_id{};
        std::ranges::copy_n(packet.begin() + 1, packet_id.size(), packet_id.begin());
        return packet_id;
    }

    // Distinct packet per fill value so IDs differ
    fake::build_opts_t unique_opts(uint8_t fill) {
        fake::build_opts_t opts;
        opts.sender = fake::id_of(fill);
        return opts;
    }

} // namespace

TEST_CASE("drop: every valid packet type is accepted and cached") {
    [[maybe_unused]] const fake::env_t environment;
    cache_t                            cache;
    uint32_t                           drop_counter = 0;

    const std::vector<fake::vec_bytes_t> good = {
        fake::data_packet(1, unique_opts(1)),
        fake::data_packet(194, unique_opts(2)),
        fake::handshake_packet(true, unique_opts(3)),
        fake::handshake_packet(false, unique_opts(4)),
        fake::ack_packet(unique_opts(5)),
        fake::close_packet(unique_opts(6)),
    };
    for (const auto& packet : good) {
        CHECK_FALSE(dropped(packet, cache, drop_counter));
        CHECK(cache.is_packet_present(id_in_packet(packet)));
    }
    CHECK(drop_counter == 0U);
}

TEST_CASE("drop spec 6.1: a repeated packet is dropped and counted, for every type") {
    [[maybe_unused]] const fake::env_t environment;
    cache_t                            cache;
    uint32_t                           drop_counter = 0;

    const std::vector<fake::vec_bytes_t> good           = {fake::data_packet(10, unique_opts(1)),
                                                           fake::handshake_packet(true, unique_opts(2)),
                                                           fake::ack_packet(unique_opts(3)),
                                                           fake::close_packet(unique_opts(4))};
    uint32_t                             expected_drops = 0;
    for (const auto& packet : good) {
        CHECK_FALSE(dropped(packet, cache, drop_counter));
        CHECK(dropped(packet, cache, drop_counter));
        CHECK(drop_counter == ++expected_drops);
    }
}

TEST_CASE("drop spec 6.1: the same packet with a different hop count is still a duplicate") {
    [[maybe_unused]] const fake::env_t environment;
    cache_t                            cache;
    uint32_t                           drop_counter = 0;

    const auto packet = fake::data_packet(10);
    CHECK_FALSE(dropped(packet, cache, drop_counter));
    for (const auto hop : std::views::iota(0, 11)) {
        auto variant = packet;
        variant[0]   = static_cast<uint8_t>(hop);
        CHECK(dropped(variant, cache, drop_counter));
    }
    CHECK(drop_counter == 11U);
}

TEST_CASE("drop spec 6.1: the same packet with different reserved bits in byte 0 is still a duplicate") {
    [[maybe_unused]] const fake::env_t environment;
    cache_t                            cache;
    uint32_t                           drop_counter = 0;

    auto packet = fake::data_packet(10);
    CHECK_FALSE(dropped(packet, cache, drop_counter));
    packet[0] |= 0xF0;
    CHECK(dropped(packet, cache, drop_counter));
}

TEST_CASE("drop spec 5.1: packets shorter than a header are dropped and counted") {
    [[maybe_unused]] const fake::env_t environment;
    cache_t                            cache;
    uint32_t                           drop_counter = 0;

    const auto full = fake::data_packet(10);
    for (const auto length : std::views::iota(0uz, fake::consts::HEADER_PACKET_SIZE)) {
        const fake::vec_bytes_t shortened(full.begin(), full.begin() + static_cast<std::ptrdiff_t>(length));
        CHECK(dropped(shortened, cache, drop_counter));
    }
    CHECK(drop_counter == fake::consts::HEADER_PACKET_SIZE);
}

TEST_CASE("drop spec 5.1: only version 1 is accepted, anything else is dropped and not cached") {
    [[maybe_unused]] const fake::env_t environment;
    cache_t                            cache;
    uint32_t                           drop_counter = 0;

    for (const auto version : std::views::iota(0, 16)) {
        auto opts         = unique_opts(static_cast<uint8_t>(version + 1));
        opts.version      = static_cast<uint8_t>(version);
        const auto packet = fake::data_packet(10, opts);
        CHECK(dropped(packet, cache, drop_counter) == (version != 1));
        CHECK(cache.is_packet_present(id_in_packet(packet)) == (version == 1));
    }
    CHECK(drop_counter == 15U);
}

TEST_CASE("drop spec 5.1: unassigned packet types 5 to 15 are dropped and not cached") {
    [[maybe_unused]] const fake::env_t environment;
    cache_t                            cache;
    uint32_t                           drop_counter = 0;

    for (const auto type : std::views::iota(5, 16)) {
        const auto packet = fake::build_packet(
            static_cast<uint8_t>(type), fake::payload_of_size(40), unique_opts(static_cast<uint8_t>(type)));
        CHECK(dropped(packet, cache, drop_counter));
        CHECK_FALSE(cache.is_packet_present(id_in_packet(packet)));
    }
    CHECK(drop_counter == 11U);
}

TEST_CASE("drop spec 5.1: hop counts 0 to the maximum are accepted, above the maximum are dropped") {
    [[maybe_unused]] const fake::env_t environment;
    cache_t                            cache;
    uint32_t                           drop_counter = 0;

    for (const auto hop : std::views::iota(0, 16)) {
        auto opts              = unique_opts(static_cast<uint8_t>(hop + 1));
        opts.hop               = static_cast<uint8_t>(hop);
        const auto packet      = fake::data_packet(10, opts);
        const bool should_drop = std::cmp_greater(hop, fake::cfg::MAX_HOPS_PER_PACKET);
        CHECK(dropped(packet, cache, drop_counter) == should_drop);
        CHECK(cache.is_packet_present(id_in_packet(packet)) == !should_drop);
    }
}

TEST_CASE("drop spec 5.1: reserved bits of byte 0 are ignored on receipt") {
    [[maybe_unused]] const fake::env_t environment;
    cache_t                            cache;
    uint32_t                           drop_counter = 0;

    for (const auto bits : std::views::iota(0, 16)) {
        auto opts          = unique_opts(static_cast<uint8_t>(bits + 1));
        opts.reserved_bits = static_cast<uint8_t>(bits);
        opts.hop           = 10;
        // hop 10 with junk reserved bits is not hop 10 + 16*bits
        CHECK_FALSE(dropped(fake::data_packet(10, opts), cache, drop_counter));
    }
    // and they must not rescue an out of range hop count
    auto out_of_range          = unique_opts(99);
    out_of_range.reserved_bits = 0xF;
    out_of_range.hop           = 11;
    CHECK(dropped(fake::data_packet(10, out_of_range), cache, drop_counter));
    CHECK(drop_counter == 1U);
}

TEST_CASE("drop spec 5.1: the reserved byte at offset 10 is ignored on receipt but covered by the packet ID") {
    [[maybe_unused]] const fake::env_t environment;
    cache_t                            cache;
    uint32_t                           drop_counter = 0;

    auto opts          = unique_opts(1);
    opts.reserved_byte = 0x5A; // ID computed over it by the builder
    CHECK_FALSE(dropped(fake::data_packet(10, opts), cache, drop_counter));

    // Flip it after the ID was computed: the ID no longer matches
    auto tampered = fake::data_packet(10, unique_opts(2));
    tampered[10]  = 0x01;
    CHECK(dropped(tampered, cache, drop_counter));
    CHECK(drop_counter == 1U);
}

TEST_CASE("drop spec 6.3: a wrong packet ID is dropped and never cached") {
    [[maybe_unused]] const fake::env_t environment;
    cache_t                            cache;
    uint32_t                           drop_counter = 0;

    auto opts         = unique_opts(1);
    opts.valid_id     = false;
    const auto packet = fake::data_packet(10, opts); // ID left as zeros
    CHECK(dropped(packet, cache, drop_counter));
    CHECK_FALSE(cache.is_packet_present(id_in_packet(packet)));
}

TEST_CASE("drop spec 6.3: flipping any bit from offset 1 to the end invalidates the packet") {
    [[maybe_unused]] const fake::env_t environment;

    const auto base = fake::data_packet(30, unique_opts(1));
    for (const auto offset : std::views::iota(1uz, base.size())) {
        cache_t  cache; // fresh cache each time so the duplicate rule cannot hide a failure
        uint32_t drop_counter = 0;
        auto     flipped      = base;
        flipped[offset] ^= 0x01;
        CHECK(dropped(flipped, cache, drop_counter));
    }
}

TEST_CASE("drop spec 5.1: the hop count byte is not covered by the packet ID") {
    [[maybe_unused]] const fake::env_t environment;

    for (const uint8_t byte_zero : {uint8_t{0}, uint8_t{3}, uint8_t{10}, uint8_t{0xF0}, uint8_t{0xA7}}) {
        cache_t  cache;
        uint32_t drop_counter = 0;
        auto     packet       = fake::data_packet(10, unique_opts(1));
        packet[0]             = byte_zero;
        const bool in_range   = (byte_zero & 0x0F) <= fake::cfg::MAX_HOPS_PER_PACKET;
        CHECK(dropped(packet, cache, drop_counter) == !in_range);
    }
}

TEST_CASE("drop spec 6: a packet claiming another packet's ID cannot poison the cache against the real one") {
    [[maybe_unused]] const fake::env_t environment;
    cache_t                            cache;
    uint32_t                           drop_counter = 0;

    const auto real   = fake::data_packet(40, unique_opts(1));
    auto       forged = fake::data_packet(40, unique_opts(2));
    std::ranges::copy(real | std::views::drop(1) | std::views::take(8), forged.begin() + 1); // claims the real ID
    CHECK(dropped(forged, cache, drop_counter));
    CHECK_FALSE(dropped(real, cache, drop_counter));
}

TEST_CASE("drop spec 5.3: a data packet with no ciphertext is dropped, a message cannot be empty") {
    [[maybe_unused]] const fake::env_t environment;
    cache_t                            cache;
    uint32_t                           drop_counter = 0;

    CHECK(dropped(fake::data_packet(0, unique_opts(1)), cache, drop_counter));
    CHECK_FALSE(dropped(fake::data_packet(1, unique_opts(2)), cache, drop_counter));
    CHECK_FALSE(dropped(fake::data_packet(fake::cfg::MAX_DATA_SIZE_PER_PACKET, unique_opts(3)), cache, drop_counter));
}

TEST_CASE("drop spec 5.2: handshakes are exactly 179 bytes") {
    [[maybe_unused]] const fake::env_t environment;
    cache_t                            cache;
    uint32_t                           drop_counter = 0;

    for (const bool initiator : {true, false}) {
        const auto packet_type =
            fake::type_byte(initiator ? fake::type_t::HANDSHAKE_INITIATE : fake::type_t::HANDSHAKE_RESPOND);
        for (const std::size_t payload_size : {0uz, 1uz, 135uz, 137uz, 200uz}) {
            const auto packet =
                fake::build_packet(packet_type,
                                   fake::payload_of_size(payload_size),
                                   unique_opts(static_cast<uint8_t>(payload_size + (initiator ? 0 : 100))));
            CHECK(dropped(packet, cache, drop_counter));
        }
        CHECK_FALSE(dropped(fake::handshake_packet(initiator, unique_opts(initiator ? 1 : 2)), cache, drop_counter));
    }
}

TEST_CASE("drop spec 5.4 / 5.5: acks and closes are exactly 60 bytes") {
    [[maybe_unused]] const fake::env_t environment;
    cache_t                            cache;
    uint32_t                           drop_counter = 0;

    for (const auto packet_type : {fake::type_t::MESSAGE_ACK, fake::type_t::CLOSE}) {
        const uint8_t type_value = fake::type_byte(packet_type);
        for (const std::size_t payload_size : {0uz, 16uz, 18uz, 40uz}) {
            const auto packet = fake::build_packet(
                type_value,
                fake::payload_of_size(payload_size),
                unique_opts(static_cast<uint8_t>(static_cast<uint8_t>(payload_size) + (10U * type_value))));
            CHECK(dropped(packet, cache, drop_counter));
        }
        CHECK_FALSE(dropped(
            fake::build_packet(type_value, fake::payload_of_size(17), unique_opts(type_value)), cache, drop_counter));
    }
}

TEST_CASE("drop spec 11: each drop increments the debug counter once, an accept never does") {
    [[maybe_unused]] const fake::env_t environment;
    cache_t                            cache;
    uint32_t                           drop_counter = 0;

    CHECK_FALSE(dropped(fake::data_packet(5, unique_opts(1)), cache, drop_counter));
    CHECK(drop_counter == 0U);
    CHECK(dropped(fake::data_packet(5, unique_opts(1)), cache, drop_counter)); // duplicate
    CHECK(drop_counter == 1U);

    auto bad_version    = unique_opts(2);
    bad_version.version = 3;
    CHECK(dropped(fake::data_packet(5, bad_version), cache, drop_counter));
    CHECK(drop_counter == 2U);

    CHECK(dropped(fake::vec_bytes_t(10, 0), cache, drop_counter)); // too short
    CHECK(drop_counter == 3U);
}

TEST_CASE("drop spec 6: an entry that aged out of the cache is accepted again") {
    [[maybe_unused]] const fake::env_t environment;
    cache_t                            cache;
    uint32_t                           drop_counter = 0;

    const auto packet = fake::data_packet(10);
    CHECK_FALSE(dropped(packet, cache, drop_counter));
    CHECK(dropped(packet, cache, drop_counter));
    fake::system_t::now += fake::cfg::DEDUPE_CACHE_ENTRY_TIMEOUT_MS + 1;
    CHECK_FALSE(dropped(packet, cache, drop_counter));
}

TEST_CASE("drop spec 6: an evicted entry is accepted again") {
    [[maybe_unused]] const fake::env_t       environment;
    bhop::dedupe::cache_t<fake::system_t, 2> cache;
    uint32_t                                 drop_counter = 0;

    const auto first  = fake::data_packet(10, unique_opts(1));
    const auto second = fake::data_packet(10, unique_opts(2));
    const auto third  = fake::data_packet(10, unique_opts(3));

    CHECK_FALSE(dropped(first, cache, drop_counter));
    fake::system_t::now += 10;
    CHECK_FALSE(dropped(second, cache, drop_counter));
    fake::system_t::now += 10;
    CHECK_FALSE(dropped(third, cache, drop_counter)); // evicts first
    CHECK_FALSE(dropped(first, cache, drop_counter)); // forgotten, so heard as new
    CHECK(dropped(third, cache, drop_counter));
}

TEST_CASE("drop spec 6: validation is the same for packets that the node itself would relay or process") {
    // the function must not depend on the sender/target values, any 16 byte IDs are fine, including all zero
    [[maybe_unused]] const fake::env_t environment;
    cache_t                            cache;
    uint32_t                           drop_counter = 0;

    fake::build_opts_t opts;
    opts.sender = fake::id_of(0x00);
    opts.target = fake::id_of(0xFF);
    CHECK_FALSE(dropped(fake::data_packet(10, opts), cache, drop_counter));
    opts.sender = opts.target = fake::id_of(0x00);
    CHECK_FALSE(dropped(fake::data_packet(11, opts), cache, drop_counter));
}
