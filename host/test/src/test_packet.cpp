// Tests for utils/packet.hpp
// Every packet below is filled with its own byte index (packet[i] == i), so a field that
// starts at offset 0x12 must read back 0x12. That checks the layout against spec section 5.

#include "test_platform.hpp"

#include "utils/packet.hpp"

#include <array>


namespace pkt = bhop::packet;
namespace c   = bhop::constants;

namespace {

    template<std::size_t N>
    std::array<uint8_t, N> make_indexed_packet() {
        std::array<uint8_t, N> packet{};
        for (std::size_t i = 0; i < N; i++) {
            packet[i] = static_cast<uint8_t>(i);
        }
        return packet;
    }

} // namespace

TEST_CASE("packet type values match the spec (5.1)") {
    CHECK(static_cast<uint8_t>(pkt::type_t::MESSAGE_DATA) == 0);
    CHECK(static_cast<uint8_t>(pkt::type_t::HANDSHAKE_INITIATE) == 1);
    CHECK(static_cast<uint8_t>(pkt::type_t::HANDSHAKE_RESPONSE) == 2);
    CHECK(static_cast<uint8_t>(pkt::type_t::MESSAGE_ACK) == 3);
    CHECK(static_cast<uint8_t>(pkt::type_t::SESSION_CLOSE) == 4);
}

TEST_CASE("frame byte is packet type in the high nibble and version in the low nibble") {
    const auto frame_byte = [](pkt::type_t type) {
        return (static_cast<uint32_t>(type) << c::PACKET_TYPE_BIT_POS) | (c::BRIDGEHOP_VERSION << c::VERSION_BIT_POS);
    };
    CHECK(frame_byte(pkt::type_t::MESSAGE_DATA) == c::MESSAGE_DATA_PACKET_FRAME_BYTE);
    CHECK(frame_byte(pkt::type_t::HANDSHAKE_INITIATE) == c::HANDSHAKE_INITIATE_PACKET_FRAME_BYTE);
    CHECK(frame_byte(pkt::type_t::HANDSHAKE_RESPONSE) == c::HANDSHAKE_RESPONSE_PACKET_FRAME_BYTE);
    CHECK(frame_byte(pkt::type_t::MESSAGE_ACK) == c::MESSAGE_ACK_PACKET_FRAME_BYTE);
    CHECK(frame_byte(pkt::type_t::SESSION_CLOSE) == c::SESSION_CLOSE_PACKET_FRAME_BYTE);
}

TEST_CASE("struct sizes match the packet sizes in the spec") {
    CHECK(sizeof(pkt::header_t) == 10u);
    CHECK(sizeof(pkt::handshake_t) == 136u);
    CHECK(sizeof(pkt::message_data_t) == 12u);
    CHECK(sizeof(pkt::message_ack_t) == 20u);
    CHECK(sizeof(pkt::close_t) == 13u);
}

TEST_CASE("get_header_of refuses a packet shorter than the header") {
    std::array<uint8_t, 10> bytes{};

    CHECK(pkt::get_header_of(std::span<const uint8_t>{}) == nullptr);
    CHECK(pkt::get_header_of(std::span<const uint8_t>{bytes.data(), 9}) == nullptr);
    CHECK(pkt::get_header_of(std::span<const uint8_t>{bytes.data(), 10}) != nullptr);
}

TEST_CASE("header fields") {
    // hop byte 0xA5: reserved bits 0xA, hop count 5. frame byte 0x31: type 3, version 1
    std::array<uint8_t, 10> bytes = {0xA5, 0x31, 1, 2, 3, 4, 5, 6, 7, 8};

    const auto* header = pkt::get_header_of(bytes);
    REQUIRE(header != nullptr);

    CHECK(header->hop_count == 0xA5);
    CHECK(((header->hop_count >> c::HOP_COUNT_BIT_POS) & c::HOP_COUNT_BIT_MASK) == 5u);
    CHECK(((header->hop_count >> c::RESERVED_BIT_POS) & c::RESERVED_BIT_MASK) == 0xAu);

    CHECK(header->frame_byte == 0x31);
    CHECK(((header->frame_byte >> c::VERSION_BIT_POS) & c::VERSION_BIT_MASK) == 1u);
    CHECK(static_cast<pkt::type_t>((header->frame_byte >> c::PACKET_TYPE_BIT_POS) & c::PACKET_TYPE_BIT_MASK) ==
          pkt::type_t::MESSAGE_ACK);

    const bhop::types::node_id_prefix_t expected_sender = {1, 2, 3, 4};
    const bhop::types::node_id_prefix_t expected_target = {5, 6, 7, 8};
    CHECK(header->sender_id_prefix == expected_sender);
    CHECK(header->target_id_prefix == expected_target);
}

TEST_CASE("handshake body layout (spec 5.2)") {
    const auto  packet = make_indexed_packet<c::HANDSHAKE_FULL_PACKET_SIZE>();
    const auto* body   = pkt::get_handshake_body(packet);

    // Fields that are wider than a byte are copied out first, a packed field can't be bound to a reference
    const uint64_t counter = body->handshake_counter;

    CHECK(counter == 0x11100F0E0D0C0B0AULL); // bytes 0x0A..0x11, little endian
    CHECK(body->x25519_pub_key[0] == 0x12);
    CHECK(body->x25519_pub_key[31] == 0x31);
    CHECK(body->ed25519_signature.R[0] == 0x32);
    CHECK(body->ed25519_signature.S[0] == 0x52);
    CHECK(body->ed25519_pub_key[0] == 0x72);
    CHECK(body->ed25519_pub_key[31] == 0x91);
}

TEST_CASE("data body layout (spec 5.3)") {
    const auto  packet = make_indexed_packet<40>();
    const auto* body   = pkt::get_message_body(packet);

    const uint32_t counter = body->send_counter;
    CHECK(counter == 0x0D0C0B0Au); // bytes 0x0A..0x0D
    CHECK(body->auth_tag[0] == 0x0E);
    CHECK(body->auth_tag[7] == 0x15);
}

TEST_CASE("message ciphertext starts after the 22 byte overhead") {
    const auto packet = make_indexed_packet<40>();

    const auto ciphertext = pkt::get_message_ciphertext(packet);
    REQUIRE(ciphertext.size() == 18u);
    CHECK(ciphertext[0] == 0x16);
    CHECK(ciphertext[17] == 39);

    SUBCASE("a packet with no ciphertext gives an empty span") {
        const auto no_ciphertext = pkt::get_message_ciphertext(std::span<const uint8_t>{packet.data(), 22});
        CHECK(no_ciphertext.empty());
    }
}

TEST_CASE("ack body layout (spec 5.4)") {
    const auto  packet = make_indexed_packet<c::MESSAGE_ACK_FULL_PACKET_SIZE>();
    const auto* body   = pkt::get_message_ack_body(packet);

    const uint32_t counter = body->send_counter;
    CHECK(counter == 0x0D0C0B0Au);
    CHECK(body->auth_tag[0] == 0x0E);
    CHECK(body->message_auth_tag[0] == 0x16);
    CHECK(body->message_auth_tag[7] == 0x1D);
}

TEST_CASE("close body layout (spec 5.5)") {
    const auto  packet = make_indexed_packet<c::CLOSE_FULL_PACKET_SIZE>();
    const auto* body   = pkt::get_close_body(packet);

    const uint32_t counter = body->send_counter;
    CHECK(counter == 0x0D0C0B0Au);
    CHECK(body->auth_tag[0] == 0x0E);
    CHECK(static_cast<uint8_t>(body->reason) == 0x16);
}
