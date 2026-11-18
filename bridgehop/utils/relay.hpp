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
    template<platform::sha256 sha256, platform::system system, std::size_t N>
    [[nodiscard]] inline bool
    drop_or_cache_packet(std::span<const uint8_t> packet, dedupe::cache_t<system, N>& cache, uint32_t& debug_counter) {
        const auto* header = packet::get_header_of(packet);
        if (header == nullptr) {
            // The packet's length is less than a header's length. Invalid payload. Drop
            debug_counter++;
            return true;
        }

        // Check if we've seen this packet before
        if (cache.is_packet_present(header->packet_id)) {
            // Packet is in the dedupe cache (we've seen it before). Drop
            debug_counter++;
            return true;
        }

        // Extract the version and TTL and validate them
        const uint8_t version   = (header->frame >> constants::VERSION_BIT_POS) & constants::VERSION_BIT_MASK;
        const uint8_t hop_count = (header->hop_count >> constants::HOP_COUNT_BIT_POS) & constants::HOP_COUNT_BIT_MASK;
        if (version != constants::BRIDGEHOP_VERSION || hop_count > config::MAX_HOPS_PER_PACKET) {
            // Packet has an invalid/incompatible version and/or invalid hop count. Drop
            debug_counter++;
            return true;
        }

        // Extra safety check. Not required by the spec, but is safe to add
        // Validate the length of the packet for the different types where we know can only have a fixed size
        const auto type = static_cast<packet::type_t>((header->frame >> constants::PACKET_TYPE_BIT_POS) &
                                                      constants::PACKET_TYPE_BIT_MASK);
        switch (type) {
            case packet::type_t::MESSAGE_DATA:
                // Data packets are variable length and we can't fully validate that yet
                // But we can at least check that the packet size is greater the the metadata size
                if (packet.size() <= constants::DATA_PACKET_METADATA_SIZE) {
                    debug_counter++;
                    return true;
                }
                break;
                // Packet data are similar for these two
            case packet::type_t::HANDSHAKE_INITIATE:
                [[fallthrough]];
            case packet::type_t::HANDSHAKE_RESPOND:
                if (packet.size() != constants::HANDSHAKE_FULL_PACKET_SIZE) {
                    debug_counter++;
                    return true;
                }
                break;
            case packet::type_t::MESSAGE_ACK:
                if (packet.size() != constants::MESSAGE_ACK_FULL_PACKET_SIZE) {
                    debug_counter++;
                    return true;
                }
                break;
            case packet::type_t::CLOSE:
                if (packet.size() != constants::CLOSE_FULL_PACKET_SIZE) {
                    debug_counter++;
                    return true;
                }
                break;
            default:
                // Invalid or unknown packet type
                debug_counter++;
                return true;
        }

        // Rederive the ID of the packet for validation of said packet's ID
        // A valid packet contains a header then payload (body) as one contiguous byte packet. A valid
        // header contains the hop count, packet ID, frame byte, reserved byte, sender ID and target ID.
        // The payload follows immediately.
        // This means we can move the span pointer by the size of the hop count and packet ID safely
        constexpr uint32_t size_to_skip = sizeof(uint8_t) + sizeof(types::packet_id_t);

        types::sha256_digest_t digest;
        sha256::hash(packet.subspan(size_to_skip), digest);

        // The packet ID is the first 8 bytes of the SHA256 of the entire payload excluding the frame byte
        types::packet_id_t rederived_packet_id;
        std::memcpy(rederived_packet_id.data(), digest.data(), rederived_packet_id.size());

        // The packet ID we derived must match the one in the header
        if (header->packet_id != rederived_packet_id) {
            // The derived packet ID and the one in the packet's header don't match. Drop
            debug_counter++;
            return true;
        }

        // Cache the packet ID only after the above have been validated
        // Those are validated first because they're the only parts of the packet not encrypted
        // or authenticated cryptographically. So we can and should perform basic checks on them.
        cache.insert_packet(header->packet_id);

        return false;
    }

    template<platform::rng       rng,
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
        rng::get(utils::get_byte_span(random));

        // Fold into the interval for retransmission of a packet
        constexpr uint32_t span = config::PROPAGATION_DELAY_MAX_MS - config::PROPAGATION_DELAY_MIN_MS + 1;
        const uint32_t     timeout_ms =
            config::PROPAGATION_DELAY_MIN_MS + static_cast<uint32_t>((static_cast<uint64_t>(random) * span) >> 32);

        // Register the retransmission callback to fire after the random delay
        const bool ret = node_timer.relay_pending_packet(packet, timeout_ms);
        if (!ret) {
            // Failed to register a timer for this packet. Remove from our dedupe cache and drop
            (void)cache.remove_packet(header->packet_id);
        }

        // The protocol spec says we can cancel a pending relay if we overhear the already pending packet from another node,
        // but this won't matter in practice since the re-received packet would get dropped due to the dedupe cache.
    }

} // namespace bhop::utils
