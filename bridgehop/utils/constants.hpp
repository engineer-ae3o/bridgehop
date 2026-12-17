#pragma once


#include <array>
#include <limits>
#include <cstdint>
#include <string_view>


namespace bhop::constants {


    // This file contains constants from the protocol specification.
    // They should NOT be modified under any circumstance.
    // The configurable constants are over at utils/config.hpp


    // Protocol version
    constexpr inline uint32_t BRIDGEHOP_VERSION = 1;

    // The version of this library as its being implemented
    constexpr inline uint32_t BRIDGEHOP_VERSION_MAJOR = 0;
    constexpr inline uint32_t BRIDGEHOP_VERSION_MINOR = 6;
    constexpr inline uint32_t BRIDGEHOP_VERSION_PATCH = 0;

    constexpr inline std::string_view BRIDGEHOP_VERSION_STR = "v0.6.0";

    // Bit positions of the various fields in the hop count field of the packet header
    constexpr inline uint32_t HOP_COUNT_BIT_POS  = 0;
    constexpr inline uint32_t HOP_COUNT_BIT_MASK = 0b1111;

    constexpr inline uint32_t RESERVED_BIT_POS  = 4;
    constexpr inline uint32_t RESERVED_BIT_MASK = 0b1111;

    static_assert(((HOP_COUNT_BIT_MASK << HOP_COUNT_BIT_POS) | (RESERVED_BIT_MASK << RESERVED_BIT_POS)) ==
                  std::numeric_limits<uint8_t>::max());

    // Bit positions of the various fields in the frame field of the packet header
    constexpr inline uint32_t VERSION_BIT_POS  = 0;
    constexpr inline uint32_t VERSION_BIT_MASK = 0b1111;

    constexpr inline uint32_t PACKET_TYPE_BIT_POS  = 4;
    constexpr inline uint32_t PACKET_TYPE_BIT_MASK = 0b1111;

    static_assert(((VERSION_BIT_MASK << VERSION_BIT_POS) | (PACKET_TYPE_BIT_MASK << PACKET_TYPE_BIT_POS)) ==
                  std::numeric_limits<uint8_t>::max());

    // Frame byte values
    constexpr inline uint32_t MESSAGE_DATA_PACKET_FRAME_BYTE       = 0x01;
    constexpr inline uint32_t HANDSHAKE_INITIATE_PACKET_FRAME_BYTE = 0x11;
    constexpr inline uint32_t HANDSHAKE_RESPONSE_PACKET_FRAME_BYTE = 0x21;
    constexpr inline uint32_t MESSAGE_ACK_PACKET_FRAME_BYTE        = 0x31;
    constexpr inline uint32_t SESSION_CLOSE_PACKET_FRAME_BYTE      = 0x41;

    // Sizes of the different packet types
    constexpr inline uint32_t HEADER_PACKET_SIZE      = 10;
    constexpr inline uint32_t HANDSHAKE_PACKET_SIZE   = 136;
    constexpr inline uint32_t DATA_PACKET_SIZE        = 12;
    constexpr inline uint32_t MESSAGE_ACK_PACKET_SIZE = 20;
    constexpr inline uint32_t CLOSE_PACKET_SIZE       = 13;

    constexpr inline uint32_t HANDSHAKE_FULL_PACKET_SIZE   = HEADER_PACKET_SIZE + HANDSHAKE_PACKET_SIZE;
    constexpr inline uint32_t DATA_PACKET_METADATA_SIZE    = HEADER_PACKET_SIZE + DATA_PACKET_SIZE;
    constexpr inline uint32_t MESSAGE_ACK_FULL_PACKET_SIZE = HEADER_PACKET_SIZE + MESSAGE_ACK_PACKET_SIZE;
    constexpr inline uint32_t CLOSE_FULL_PACKET_SIZE       = HEADER_PACKET_SIZE + CLOSE_PACKET_SIZE;

    // Sizes of the IDs for a node and a packet and length of the ID of a node that gets relayed (the prefix)
    constexpr inline uint32_t NODE_ID_LEN_BYTES        = 12;
    constexpr inline uint32_t NODE_ID_PREFIX_LEN_BYTES = 4;
    constexpr inline uint32_t PACKET_ID_LEN_BYTES      = 8;
    constexpr inline uint32_t PACKET_ID_SALT_LEN_BYTES = 16;

    // Sizes of the AES parameters (AES-128-CCM) and the output from the HKDF
    constexpr inline uint32_t AES_KEY_LEN_BYTES      = 128 / 8;
    constexpr inline uint32_t AES_NONCE_LEN_BYTES    = 12;
    constexpr inline uint32_t AES_AUTH_TAG_LEN_BYTES = 8;

    // SHA256-HKDF output length and info string
    constexpr inline uint32_t         HKDF_OUTPUT_LEN_BYTES   = (AES_KEY_LEN_BYTES * 2) + (AES_NONCE_LEN_BYTES * 2);
    constexpr inline std::string_view BRIDGEHOP_HKDF_INFO_STR = "BridgeHop-v1";
    constexpr inline std::array<uint8_t, BRIDGEHOP_HKDF_INFO_STR.size()> BRIDGEHOP_HKDF_INFO_STR_ARRAY = {
        'B',
        'r',
        'i',
        'd',
        'g',
        'e',
        'H',
        'o',
        'p',
        '-',
        'v',
        '1',
    };

    // Assymetric crypto keys and signature sizes. Covers the public and private keys
    constexpr inline uint32_t X25519_KEY_LEN_BYTES             = 32;
    constexpr inline uint32_t Ed25519_SEED_LEN_BYTES           = 32;
    constexpr inline uint32_t Ed25519_KEY_LEN_BYTES            = 32;
    constexpr inline uint32_t Ed25519_SIGNATURE_HALF_LEN_BYTES = 32;

    // Each node, at first boot, starts with a handshake counter of this value
    constexpr inline uint32_t DEVICE_STARTING_HANDSHAKE_COUNTER = 1;
    constexpr inline uint32_t MINIMUM_PACKET_SIZE               = 2;

    // Size of the sliding window used in open sessions and starting value of the send counter in sessions
    constexpr inline uint32_t SEND_COUNTER_STARTING_VALUE   = 1;
    constexpr inline uint64_t SLIDING_WINDOW_STARTING_VALUE = 1;
    constexpr inline uint32_t SLIDING_WINDOW_SIZE_BITS      = 64;


} // namespace bhop::constants
