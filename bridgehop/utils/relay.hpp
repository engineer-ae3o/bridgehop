#pragma once


#include "utils/constants.hpp"
#include "utils/platform.hpp"
#include "utils/packet.hpp"
#include "utils/timer.hpp"
#include "utils/cache.hpp"

#include <span>
#include <cstring>
#include <cstdint>


namespace bhop::utils {

    // Following the rules of the protocol, decide whether or not a packet
    // should be dropped dead in its tracks or we are to cache its ID
    // Returns true if we are to drop the packet. False if the packet
    // has its ID cached and is to be processed further.
    template<platform::sha256 sha256_t, platform::system system_t, std::size_t N>
    [[nodiscard]] inline bool drop_or_cache_packet(std::span<const uint8_t>      packet,
                                                   dedupe::cache_t<system_t, N>& cache,
                                                   uint32_t&                     debug_counter) {
        const auto* header = packet::get_header_of(packet);
        if (header == nullptr) {
            // The packet's length is less than a header's length. Invalid payload. Drop
            debug_counter++;
            return true;
        }

        // Derive the ID of the packet for validation of said packet's ID.
        // A packet contains a header then payload as one contiguous byte packet.
        // A header contains the hop count byte, frame byte, sender ID prefix and
        // target ID prefix. The payload follows immediately.
        // This means we can move the span pointer by the size of the hop count safely.
        constexpr uint32_t size_to_skip = sizeof(uint8_t);

        types::sha256_digest_t digest;
        sha256_t::hash(packet.subspan(size_to_skip), digest);

        // The packet ID is the first 8 bytes of the SHA256 of the entire payload excluding the hop count byte
        types::packet_id_t derived_packet_id;
        std::memcpy(derived_packet_id.data(), digest.data(), derived_packet_id.size());

        // Check if we've seen this packet before
        if (cache.is_packet_present(derived_packet_id)) {
            // Packet is in the dedupe cache (we've seen it before). Drop
            debug_counter++;
            return true;
        }

        // Cache the packet ID only after the above have been validated
        cache.insert_packet(derived_packet_id);

        return false;
    }

    template<platform::sha256    sha256_t,
             platform::rng       rng_t,
             platform::mutex     mutex_t,
             platform::timer     timers_t,
             platform::transport transport_t,
             bool                is_active_node,
             platform::system    system,
             std::size_t         N>
    inline void relay_packet(std::span<uint8_t>                                            packet,
                             node_timer_t<mutex_t, timers_t, transport_t, is_active_node>& node_timer,
                             dedupe::cache_t<system, N>&                                   cache) {
        auto* header = packet::get_header_of(packet);
        if (header == nullptr) {
            // Invalid header. Drop
            return;
        }

        if (((header->hop_count >> constants::HOP_COUNT_BIT_POS) & constants::HOP_COUNT_BIT_MASK) == 0) {
            // Packet's TTL (hop count) is 0. Drop
            return;
        }

        // Decrement the packet's hop count, write back to the header and then retransmit the packet
        // This immediate subtraction only works because the TTL is the lower nibble of the hop count byte
        header->hop_count--;

        // Get a random delay to retransmit the packet after
        uint32_t random = 0;
        rng_t::get(utils::get_byte_span(random));

        // Fold into the interval for retransmission of a packet
        constexpr uint32_t span = config::PROPAGATION_DELAY_MAX_MS - config::PROPAGATION_DELAY_MIN_MS + 1;
        const uint32_t     timeout_ms =
            config::PROPAGATION_DELAY_MIN_MS + static_cast<uint32_t>((static_cast<uint64_t>(random) * span) >> 32);

        // Register the retransmission callback to fire after the random delay
        if (!node_timer.relay_pending_packet(packet, timeout_ms)) {
            // Failed to register a timer for this packet.
            // Remove from our dedupe cache and drop.
            // Derive its packet ID so it can be dropped.
            types::sha256_digest_t digest;
            sha256_t::hash(packet.subspan(sizeof(uint8_t)), digest);

            types::packet_id_t derived_packet_id;
            std::memcpy(derived_packet_id.data(), digest.data(), derived_packet_id.size());

            (void)cache.remove_packet(derived_packet_id);
        }

        // The protocol spec says we may cancel a pending relay if we overhear the already pending packet from another node,
        // but this won't matter in practice since the re-received packet would get dropped due to the dedupe cache.
    }

} // namespace bhop::utils
