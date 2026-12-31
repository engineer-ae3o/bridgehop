// Tests for utils/types.hpp
// The layout tests check that the packed structs put every byte where the spec says,
// because these structs are what gets signed, hashed and fed into AES.

#include "platform.hpp"

#include "utils/types.hpp"
#include "utils/common.hpp"

#include <cstring>
#include <utility>
#include <concepts>
#include <algorithm>


namespace types = bhop::types;

TEST_CASE("error codes have names") {
    CHECK(std::strcmp(types::error_code_to_string(types::error_t::ERR_OK), "ERR_OK") == 0);
    CHECK(std::strcmp(types::error_code_to_string(types::error_t::ERR_INVALID_ARG), "ERR_INVALID_ARG") == 0);
    CHECK(std::strcmp(types::error_code_to_string(types::error_t::ERR_INVALID_STATE), "ERR_INVALID_STATE") == 0);
    CHECK(std::strcmp(types::error_code_to_string(types::error_t::ERR_INVALID_SIZE), "ERR_INVALID_SIZE") == 0);
    CHECK(std::strcmp(types::error_code_to_string(types::error_t::ERR_NO_FREE_MESSAGE_SLOTS),
                      "ERR_NO_FREE_MESSAGE_SLOTS") == 0);
    CHECK(std::strcmp(types::error_code_to_string(types::error_t::ERR_INVALID_CREDENTIALS),
                      "ERR_INVALID_CREDENTIALS") == 0);
    CHECK(std::strcmp(types::error_code_to_string(types::error_t::ERR_CONTACT_ALREADY_EXISTS),
                      "ERR_CONTACT_ALREADY_EXISTS") == 0);
    CHECK(std::strcmp(types::error_code_to_string(types::error_t::ERR_CONTACT_NOT_EXIST), "ERR_CONTACT_NOT_EXIST") ==
          0);
    CHECK(std::strcmp(types::error_code_to_string(types::error_t::ERR_CONTACT_LIST_FULL), "ERR_CONTACT_LIST_FULL") ==
          0);
    CHECK(std::strcmp(types::error_code_to_string(types::error_t::ERR_SESSION_PENDING), "ERR_SESSION_PENDING") == 0);
    CHECK(std::strcmp(types::error_code_to_string(types::error_t::ERR_SESSION_FAILED_TO_OPEN),
                      "ERR_SESSION_FAILED_TO_OPEN") == 0);
    CHECK(std::strcmp(types::error_code_to_string(types::error_t::ERR_SESSION_ALREADY_EXIST_WITH_PEER),
                      "ERR_SESSION_ALREADY_EXIST_WITH_PEER") == 0);
    CHECK(std::strcmp(types::error_code_to_string(types::error_t::ERR_SESSION_NOT_EXIST_WITH_PEER),
                      "ERR_SESSION_NOT_EXIST_WITH_PEER") == 0);
}

TEST_CASE("an unknown error code gets the unknown name") {
    // NOLINTNEXTLINE(clang-analyzer-optin.core.EnumCastOutOfRange)
    CHECK(std::strcmp(types::error_code_to_string(static_cast<types::error_t>(200)), "ERR_UNKNOWN") == 0);
}

TEST_CASE("ERR_OK is zero") {
    CHECK(std::to_underlying(types::error_t::ERR_OK) == 0);
}

TEST_CASE("close reasons match the spec codes (5.5)") {
    CHECK(std::to_underlying(types::close_reason_t::CLOSED_BY_USER) == 0);
    CHECK(std::to_underlying(types::close_reason_t::IDLE_TIMEOUT) == 1);
    CHECK(std::to_underlying(types::close_reason_t::EVICTED_FOR_SPACE) == 2);
    CHECK(std::to_underlying(types::close_reason_t::OTHER) == 3);
}

TEST_CASE("ids and ids prefixes have the sizes from the spec") {
    CHECK(sizeof(types::node_id_t) == 12u);
    CHECK(sizeof(types::node_id_prefix_t) == 4u);
    CHECK(sizeof(types::packet_id_t) == 8u);
    CHECK(sizeof(types::sha256_digest_t) == 32u);
    CHECK(sizeof(types::sha256_salt_t) == 16u);
    CHECK(sizeof(types::aes_key_t) == 16u);
    CHECK(sizeof(types::aes_nonce_t) == 12u);
    CHECK(sizeof(types::aes_auth_tag_t) == 8u);
    CHECK(sizeof(types::x25519_key_t) == 32u);
    CHECK(sizeof(types::ed25519_key_t) == 32u);
    CHECK(sizeof(types::ed25519_seed_t) == 32u);
}

TEST_CASE("session and message ids are size_t") {
    CHECK(std::same_as<types::sid_t, std::size_t>);
    CHECK(std::same_as<types::msg_id_t, std::size_t>);
}

TEST_CASE("signature is R then S, 64 bytes") {
    types::ed25519_signature_t signature{};
    signature.R.fill(0x11);
    signature.S.fill(0x22);

    const auto bytes = bhop::utils::get_byte_span(signature);
    REQUIRE(bytes.size() == 64u);
    CHECK(bytes[0] == 0x11);
    CHECK(bytes[31] == 0x11);
    CHECK(bytes[32] == 0x22);
    CHECK(bytes[63] == 0x22);
}

TEST_CASE("initiator signed data layout (spec 5.2)") {
    // type+version | initiator id | responder id | initiator counter | initiator X25519 key
    types::signed_initiator_data_t data{};
    data.frame_byte = 0x11;
    data.initiator_id.fill(0xA1);
    data.responder_id.fill(0xB2);
    data.initiator_handshake_counter = 0x0807060504030201ULL;
    data.initiator_x25519_pub_key.fill(0xC3);

    const auto bytes = bhop::utils::get_byte_span(data);
    REQUIRE(bytes.size() == 65u);
    CHECK(bytes[0] == 0x11);
    CHECK(bytes[1] == 0xA1);
    CHECK(bytes[12] == 0xA1);
    CHECK(bytes[13] == 0xB2);
    CHECK(bytes[24] == 0xB2);
    // Counter is little endian
    CHECK(bytes[25] == 0x01);
    CHECK(bytes[32] == 0x08);
    CHECK(bytes[33] == 0xC3);
    CHECK(bytes[64] == 0xC3);
}

TEST_CASE("responder signed data layout (spec 5.2)") {
    // type+version | initiator id | responder id | initiator counter | responder counter | initiator key | responder key
    types::signed_responder_data_t data{};
    data.frame_byte = 0x21;
    data.initiator_id.fill(0xA1);
    data.responder_id.fill(0xB2);
    data.initiator_handshake_counter = 0x0807060504030201ULL;
    data.responder_handshake_counter = 0x1817161514131211ULL;
    data.initiator_x25519_pub_key.fill(0xC3);
    data.responder_x25519_pub_key.fill(0xD4);

    const auto bytes = bhop::utils::get_byte_span(data);
    REQUIRE(bytes.size() == 105u);
    CHECK(bytes[0] == 0x21);
    CHECK(bytes[1] == 0xA1);
    CHECK(bytes[13] == 0xB2);
    CHECK(bytes[25] == 0x01);
    CHECK(bytes[33] == 0x11);
    CHECK(bytes[40] == 0x18);
    CHECK(bytes[41] == 0xC3);
    CHECK(bytes[72] == 0xC3);
    CHECK(bytes[73] == 0xD4);
    CHECK(bytes[104] == 0xD4);
}

TEST_CASE("AES associated data layout (spec 5.6)") {
    // type+version | sender id | target id | session counter
    types::aes_aad_data_t aad{};
    aad.frame_byte = 0x01;
    aad.sender_id.fill(0xAA);
    aad.target_id.fill(0xBB);
    aad.send_counter = 0x04030201;

    const auto bytes = bhop::utils::get_byte_span(aad);
    REQUIRE(bytes.size() == 29u);
    CHECK(bytes[0] == 0x01);
    CHECK(bytes[1] == 0xAA);
    CHECK(bytes[12] == 0xAA);
    CHECK(bytes[13] == 0xBB);
    CHECK(bytes[24] == 0xBB);
    // Counter is little endian
    CHECK(bytes[25] == 0x01);
    CHECK(bytes[26] == 0x02);
    CHECK(bytes[27] == 0x03);
    CHECK(bytes[28] == 0x04);
}

TEST_CASE("HKDF salt is initiator counter then responder counter (spec 7.3)") {
    types::hkdf_salt_t salt{};
    salt.initiator_handshake_counter = 0x0807060504030201ULL;
    salt.responder_handshake_counter = 0x1817161514131211ULL;

    const auto bytes = bhop::utils::get_byte_span(salt);
    REQUIRE(bytes.size() == 16u);
    CHECK(bytes[0] == 0x01);
    CHECK(bytes[7] == 0x08);
    CHECK(bytes[8] == 0x11);
    CHECK(bytes[15] == 0x18);
}

TEST_CASE("HKDF info layout (spec 7.3)") {
    // 'BridgeHop-v1' | initiator id | responder id | initiator key | responder key
    types::hkdf_info_t info{};
    info.info_string = bhop::constants::BRIDGEHOP_HKDF_INFO_STR_ARRAY;
    info.initiator_id.fill(0xA1);
    info.responder_id.fill(0xB2);
    info.initiator_x25519_pub_key.fill(0xC3);
    info.responder_x25519_pub_key.fill(0xD4);

    const auto bytes = bhop::utils::get_byte_span(info);
    REQUIRE(bytes.size() == 100u);
    CHECK(bytes[0] == 'B');
    CHECK(bytes[11] == '1');
    CHECK(bytes[12] == 0xA1);
    CHECK(bytes[24] == 0xB2);
    CHECK(bytes[36] == 0xC3);
    CHECK(bytes[68] == 0xD4);
    CHECK(bytes[99] == 0xD4);
}

TEST_CASE("HKDF output is split key, iv, key, iv (spec 7.3)") {
    // The 56 bytes: i2r key (16), i2r iv (12), r2i key (16), r2i iv (12)
    std::array<uint8_t, 56> raw{};
    for (std::size_t i = 0; i < raw.size(); i++) {
        raw[i] = static_cast<uint8_t>(i);
    }

    types::hkdf_output_t output{};
    std::ranges::copy_n(raw.data(), raw.size(), reinterpret_cast<uint8_t*>(&output));

    CHECK(output.i2r_key[0] == 0);
    CHECK(output.i2r_iv[0] == 16);
    CHECK(output.r2i_key[0] == 16 + 12);
    CHECK(output.r2i_iv[0] == 16 + 12 + 16);
    CHECK(output.r2i_iv[11] == 16 + 12 + 16 + 11);
}
