#pragma once


#include "utils/constants.hpp"

#include <limits>
#include <cstdint>


namespace bhop::config {


    // This file contains configurable constants used by this implementation of BridgeHop.
    // These are the default values. They can be tuned to fit the needs of an application.
    // Read the spec before modifying any of these values.


    // Maximum hops per packet and dedupe cache parameters
    // NOTE: The maximum hop count is the same as the starting hop count on a given packet
    constexpr inline uint32_t MAX_HOPS_PER_PACKET           = 10;
    constexpr inline uint32_t DEDUPE_CACHE_SIZE             = 2048;
    constexpr inline uint32_t DEDUPE_CACHE_ENTRY_TIMEOUT_MS = 120 * 1000;

    // Maxmimum active sessions at any given point and maxmimum chunked packets allowed for a given message
    // NOTE: A session can is only capable of one message per direction (transfer and reception)
    constexpr inline uint32_t MAX_ACTIVE_SESSIONS    = 8;
    constexpr inline uint32_t MAX_CHUNKS_PER_MESSAGE = 16;

    // To be filled by the user for the maximum size of a packet allowed by the physical layer
    constexpr inline uint32_t MAX_PACKET_SIZE = 255;

    // The maximum message size allowed
    constexpr inline uint32_t MAX_DATA_SIZE_PER_PACKET = MAX_PACKET_SIZE - constants::DATA_PACKET_METADATA_SIZE;
    constexpr inline uint32_t MAX_MESSAGE_SIZE_BYTES   = MAX_CHUNKS_PER_MESSAGE * MAX_DATA_SIZE_PER_PACKET;

    // Maximum number of contacts that can be saved
    constexpr inline uint32_t MAX_CONTACTS = 500;

    // Before a packet is retransmitted, it is made to wait a random delay between this interval
    constexpr inline uint32_t PROPAGATION_DELAY_MIN_MS = 0;
    constexpr inline uint32_t PROPAGATION_DELAY_MAX_MS = 250;

    // Various timeouts for different states
    constexpr inline uint32_t HANDSHAKE_TIMEOUT_MS    = 60 * 1000;
    constexpr inline uint32_t SESSION_IDLE_TIMEOUT_MS = 60 * 60 * 1000;
    constexpr inline uint32_t REASSEMBLY_TIMEOUT_MS   = 45 * 1000;
    constexpr inline uint32_t MESSAGE_ACK_TIMEOUT_MS  = 120 * 1000;

    // Maximum number of pending packets a relay can have (directly affects how many timer handles will be needed)
    // And note that a relay (passive nodes and active nodes when a received packet is not addressed to it) is only
    // as good as the number of packets it can store and relay.
    constexpr inline uint32_t MAX_PENDING_PACKETS_TO_RELAY = 20;

    // Represents the number of timers the application should reserve for the different node builds
    constexpr inline uint32_t MAX_TIMERS_FOR_ACTIVE_NODES  = MAX_ACTIVE_SESSIONS + MAX_PENDING_PACKETS_TO_RELAY;
    constexpr inline uint32_t MAX_TIMERS_FOR_PASSIVE_NODES = MAX_PENDING_PACKETS_TO_RELAY;

    // Handshake rate limit: the minimum time that has to pass before another peer can send a handshake
    constexpr inline uint32_t MINIMUM_INTERVAL_PER_HANDSHAKE_ATTEMPT_MS = 5 * 1000;

    // When transmitting a message ack packet, it is copied and transmitted a given number of times;
    // each within a a random delay within this given range of the other.
    constexpr inline uint32_t NUM_OF_MESSAGE_ACK_PACKET_COPIES       = 3;
    constexpr inline uint32_t MESSAGE_ACK_PACKET_COPIES_DELAY_MIN_MS = 1 * 1000;
    constexpr inline uint32_t MESSAGE_ACK_PACKET_COPIES_DELAY_MAX_MS = 5 * 1000;


    // Do NOT modify
    static_assert(NUM_OF_MESSAGE_ACK_PACKET_COPIES > 0);
    static_assert(MAX_HOPS_PER_PACKET <= constants::HOP_COUNT_BIT_MASK);
    static_assert(MAX_CHUNKS_PER_MESSAGE <= std::numeric_limits<uint8_t>::max());

    static_assert(PROPAGATION_DELAY_MAX_MS > PROPAGATION_DELAY_MIN_MS);
    static_assert(MESSAGE_ACK_PACKET_COPIES_DELAY_MAX_MS > MESSAGE_ACK_PACKET_COPIES_DELAY_MIN_MS);

    static_assert(MAX_PACKET_SIZE >= constants::HANDSHAKE_FULL_PACKET_SIZE);
    static_assert(MAX_PACKET_SIZE >= constants::DATA_PACKET_METADATA_SIZE);
    static_assert(MAX_PACKET_SIZE >= constants::MESSAGE_ACK_FULL_PACKET_SIZE);
    static_assert(MAX_PACKET_SIZE >= constants::CLOSE_FULL_PACKET_SIZE);


} // namespace bhop::config
