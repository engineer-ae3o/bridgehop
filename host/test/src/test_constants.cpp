// Tests for utils/constants.hpp
// Every number here comes from PROTOCOL_SPEC.md. If one of these fails, either the constant or the spec is wrong.

#include "test_platform.hpp"

#include "utils/constants.hpp"

#include <cstring>


namespace c = bhop::constants;

TEST_CASE("protocol version") {
    CHECK(c::BRIDGEHOP_VERSION == 1u);
}

TEST_CASE("header bit fields (spec 5.1)") {
    // Byte 0x00: hop count in bits 3..0, reserved in 7..4
    CHECK(c::HOP_COUNT_BIT_POS == 0u);
    CHECK(c::HOP_COUNT_BIT_MASK == 0x0Fu);
    CHECK(c::RESERVED_BIT_POS == 4u);
    CHECK(c::RESERVED_BIT_MASK == 0x0Fu);

    // Byte 0x01: version in bits 3..0, packet type in 7..4
    CHECK(c::VERSION_BIT_POS == 0u);
    CHECK(c::VERSION_BIT_MASK == 0x0Fu);
    CHECK(c::PACKET_TYPE_BIT_POS == 4u);
    CHECK(c::PACKET_TYPE_BIT_MASK == 0x0Fu);
}

TEST_CASE("frame bytes for version 1 (spec 5.1)") {
    CHECK(c::MESSAGE_DATA_PACKET_FRAME_BYTE == 0x01u);
    CHECK(c::HANDSHAKE_INITIATE_PACKET_FRAME_BYTE == 0x11u);
    CHECK(c::HANDSHAKE_RESPONSE_PACKET_FRAME_BYTE == 0x21u);
    CHECK(c::MESSAGE_ACK_PACKET_FRAME_BYTE == 0x31u);
    CHECK(c::SESSION_CLOSE_PACKET_FRAME_BYTE == 0x41u);
}

TEST_CASE("packet sizes (spec 5.7)") {
    CHECK(c::HEADER_PACKET_SIZE == 10u);

    CHECK(c::HANDSHAKE_PACKET_SIZE == 136u);
    CHECK(c::DATA_PACKET_SIZE == 12u);
    CHECK(c::MESSAGE_ACK_PACKET_SIZE == 20u);
    CHECK(c::CLOSE_PACKET_SIZE == 13u);

    CHECK(c::HANDSHAKE_FULL_PACKET_SIZE == 146u);
    CHECK(c::DATA_PACKET_METADATA_SIZE == 22u);
    CHECK(c::MESSAGE_ACK_FULL_PACKET_SIZE == 30u);
    CHECK(c::CLOSE_FULL_PACKET_SIZE == 23u);
}

TEST_CASE("id sizes") {
    CHECK(c::NODE_ID_LEN_BYTES == 12u);
    CHECK(c::NODE_ID_PREFIX_LEN_BYTES == 4u);
    CHECK(c::PACKET_ID_LEN_BYTES == 8u);
    CHECK(c::PACKET_ID_SALT_LEN_BYTES == 16u);
    CHECK(c::MINIMUM_PACKET_SIZE == 2u);
}

TEST_CASE("crypto sizes (spec 3)") {
    CHECK(c::AES_KEY_LEN_BYTES == 16u);
    CHECK(c::AES_NONCE_LEN_BYTES == 12u);
    CHECK(c::AES_AUTH_TAG_LEN_BYTES == 8u);

    CHECK(c::X25519_KEY_LEN_BYTES == 32u);
    CHECK(c::Ed25519_SEED_LEN_BYTES == 32u);
    CHECK(c::Ed25519_KEY_LEN_BYTES == 32u);
    CHECK(c::Ed25519_SIGNATURE_HALF_LEN_BYTES == 32u);

    // 16 + 12 + 16 + 12
    CHECK(c::HKDF_OUTPUT_LEN_BYTES == 56u);
}

TEST_CASE("HKDF info string is 'BridgeHop-v1' with no terminator") {
    CHECK(c::BRIDGEHOP_HKDF_INFO_STR.size() == 12u);
    REQUIRE(c::BRIDGEHOP_HKDF_INFO_STR_ARRAY.size() == c::BRIDGEHOP_HKDF_INFO_STR.size());
    CHECK(std::memcmp(c::BRIDGEHOP_HKDF_INFO_STR_ARRAY.data(), "BridgeHop-v1", 12) == 0);
}

TEST_CASE("counter starting values (spec 4, 7.3)") {
    CHECK(c::DEVICE_STARTING_HANDSHAKE_COUNTER == 1u);
    CHECK(c::SEND_COUNTER_STARTING_VALUE == 1u);
    // Window starts with bit 0 set so that counter 0 counts as already seen
    CHECK(c::SLIDING_WINDOW_STARTING_VALUE == 1u);
    CHECK(c::SLIDING_WINDOW_SIZE_BITS == 64u);
}
