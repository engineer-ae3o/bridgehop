#pragma once


#include "utils/constants.hpp"

#include <algorithm>
#include <limits>
#include <cstdint>


namespace bhop::config {


    // This file contains configurable constants used by this implementation of BridgeHop.
    // These are the default values. They can be tuned to fit the needs of an application.
    // Read the spec before modifying any of these values.


    // To be filled by the user for the maximum size of a packet allowed by the physical layer
    constexpr inline uint32_t TRANSPORT_MTU_BYTES = 255;

    // Starting hop count per packet and dedupe cache parameters
    constexpr inline uint32_t STARTING_HOP_COUNT            = 10;
    constexpr inline uint32_t DEDUPE_CACHE_SIZE             = 512;
    constexpr inline uint32_t DEDUPE_CACHE_ENTRY_TIMEOUT_MS = 120 * 1000;

    // Maxmimum active (open) sessions at any given point and maxmimum
    // messages that can be sent before receiving an ACK for any of the messages
    constexpr inline uint32_t MAX_ACTIVE_SESSIONS       = 8;
    constexpr inline uint32_t MAX_MESSAGES_SEND_ALLOWED = 16;

    // The maximum message size allowed
    constexpr inline uint32_t MAX_MESSAGE_SIZE_BYTES = TRANSPORT_MTU_BYTES - constants::DATA_PACKET_METADATA_SIZE;

    // Maximum number of contacts that can be saved
    constexpr inline uint32_t MAX_CONTACTS = 500;

    // Before a packet is retransmitted, it is made to wait a random delay between this interval
    constexpr inline uint32_t PROPAGATION_DELAY_MIN_MS = 0;
    constexpr inline uint32_t PROPAGATION_DELAY_MAX_MS = 5 * 1000;

    // Various timeouts for different states
    constexpr inline uint32_t HANDSHAKE_TIMEOUT_MS    = 60 * 1000;
    constexpr inline uint32_t MESSAGE_ACK_TIMEOUT_MS  = 120 * 1000;
    constexpr inline uint32_t SESSION_IDLE_TIMEOUT_MS = 60 * 60 * 1000;

    // Maximum number of pending packets a relay can have (directly affects how many timer handles will be needed)
    // And note that a relay (passive nodes and active nodes when a received packet is not addressed to it) is only
    // as good as the number of packets it can store and relay.
    constexpr inline uint32_t MAX_PENDING_PACKETS_TO_RELAY = 20;

    // Represents the number of timers the application should reserve for the different node builds
    constexpr inline uint32_t MAX_TIMERS_PER_ACTIVE_NODES  = MAX_ACTIVE_SESSIONS + MAX_PENDING_PACKETS_TO_RELAY;
    constexpr inline uint32_t MAX_TIMERS_PER_PASSIVE_NODES = MAX_PENDING_PACKETS_TO_RELAY;

    // Handshake rate limit: the minimum time that has to pass before another peer can send an initiation handshake packet
    // And the maximum number of peer IDs that can be rate limited at any given time. Oldest peer ID gets evicted when full
    constexpr inline uint32_t RATE_LIMIT_INTERVAL_MS  = 5 * 1000;
    constexpr inline uint32_t MAX_PEERS_TO_RATE_LIMIT = 20;

    // When transmitting a message ack packet, it is copied and transmitted a given number of times;
    // each within a a random delay within this given range of the other.
    constexpr inline uint32_t NUM_OF_MESSAGE_ACK_PACKET_COPIES       = 3;
    constexpr inline uint32_t MESSAGE_ACK_PACKET_COPIES_DELAY_MIN_MS = 1 * 1000;
    constexpr inline uint32_t MESSAGE_ACK_PACKET_COPIES_DELAY_MAX_MS = 5 * 1000;


    // Do NOT modify
    static_assert(STARTING_HOP_COUNT <= constants::HOP_COUNT_BIT_MASK);
    static_assert(PROPAGATION_DELAY_MAX_MS > PROPAGATION_DELAY_MIN_MS);
    static_assert(MESSAGE_ACK_PACKET_COPIES_DELAY_MAX_MS > MESSAGE_ACK_PACKET_COPIES_DELAY_MIN_MS);

    static_assert(TRANSPORT_MTU_BYTES > constants::DATA_PACKET_METADATA_SIZE);
    static_assert(TRANSPORT_MTU_BYTES >= constants::HANDSHAKE_FULL_PACKET_SIZE);
    static_assert(TRANSPORT_MTU_BYTES >= constants::MESSAGE_ACK_FULL_PACKET_SIZE);
    static_assert(TRANSPORT_MTU_BYTES >= constants::CLOSE_FULL_PACKET_SIZE);


} // namespace bhop::config
