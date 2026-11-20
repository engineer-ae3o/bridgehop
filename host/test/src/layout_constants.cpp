// Protocol constants, wire layout and default configuration, straight from PROTOCOL_SPEC.md

#define DOCTEST_CONFIG_NO_EXCEPTIONS_BUT_WITH_ALL_ASSERTS
#include "doctest.hpp"
#include "test/platform.hpp"

#include <set>
#include <ranges>
#include <string>
#include <cstddef>


namespace {

    namespace pk   = bhop::packet;
    using result_t = fake::types::error_t;

} // namespace

TEST_CASE("spec 5.1: header is 43 bytes with the documented field offsets") {
    CHECK(sizeof(pk::header_t) == 43U);
    CHECK(offsetof(pk::header_t, hop_count) == 0U);
    CHECK(offsetof(pk::header_t, packet_id) == 1U);
    CHECK(offsetof(pk::header_t, frame) == 9U);
    CHECK(offsetof(pk::header_t, reserved) == 10U);
    CHECK(offsetof(pk::header_t, sender_id) == 11U);
    CHECK(offsetof(pk::header_t, target_id) == 27U);
    CHECK(fake::consts::HEADER_PACKET_SIZE == 43U);
    CHECK(sizeof(fake::types::packet_id_t) == 8U);
    CHECK(sizeof(fake::types::node_id_t) == 16U);
}

TEST_CASE("spec 5.2: handshake payload is 136 bytes (179 total) with the documented order") {
    CHECK(sizeof(pk::handshake_t) == 136U);
    CHECK(offsetof(pk::handshake_t, counter) == 0U);
    CHECK(offsetof(pk::handshake_t, x25519_pub_key) == 8U);
    CHECK(offsetof(pk::handshake_t, ed25519_signature) == 40U);
    CHECK(offsetof(pk::handshake_t, ed25519_pub_key) == 104U);
    CHECK(sizeof(fake::types::ed25519_signature_t) == 64U);
    CHECK(offsetof(fake::types::ed25519_signature_t, R) == 0U);
    CHECK(offsetof(fake::types::ed25519_signature_t, S) == 32U);
    CHECK(fake::consts::HANDSHAKE_PACKET_SIZE == 136U);
    CHECK(fake::consts::HEADER_PACKET_SIZE + fake::consts::HANDSHAKE_PACKET_SIZE == 179U);
}

TEST_CASE("spec 5.3: data payload is 18 bytes, 61 bytes of overhead, 194 bytes of ciphertext at 255") {
    constexpr std::size_t DATA_OVERHEAD = fake::consts::HEADER_PACKET_SIZE + fake::consts::DATA_PACKET_SIZE;

    CHECK(sizeof(pk::data_t) == 18U);
    CHECK(offsetof(pk::data_t, auth_tag) == 0U);
    CHECK(offsetof(pk::data_t, num_chunks) == 16U);
    CHECK(offsetof(pk::data_t, chunk_idx) == 17U);
    CHECK(fake::consts::DATA_PACKET_SIZE == 18U);
    CHECK(DATA_OVERHEAD == 61U);
    CHECK(fake::cfg::MAX_DATA_SIZE_PER_PACKET == fake::cfg::MAX_PACKET_SIZE - 61U);
    if (fake::cfg::MAX_PACKET_SIZE == 255) {
        CHECK(fake::cfg::MAX_DATA_SIZE_PER_PACKET == 194U);
        CHECK(fake::cfg::MAX_MESSAGE_SIZE_BYTES == 3104U); // 16 chunks * 194
    }
}

TEST_CASE("spec 5.4 / 5.5: ack and close payloads are 17 bytes (60 total)") {
    CHECK(sizeof(pk::message_ack_t) == 17U);
    CHECK(offsetof(pk::message_ack_t, auth_tag) == 0U);
    CHECK(offsetof(pk::message_ack_t, constant) == 16U);
    CHECK(sizeof(pk::close_t) == 17U);
    CHECK(offsetof(pk::close_t, auth_tag) == 0U);
    CHECK(offsetof(pk::close_t, reason) == 16U);
    CHECK(fake::consts::MESSAGE_ACK_PACKET_SIZE == 17U);
    CHECK(fake::consts::CLOSE_PACKET_SIZE == 17U);
    CHECK(fake::consts::HEADER_PACKET_SIZE + fake::consts::MESSAGE_ACK_PACKET_SIZE == 60U);
    CHECK(fake::consts::HEADER_PACKET_SIZE + fake::consts::CLOSE_PACKET_SIZE == 60U);
    CHECK(fake::consts::BRIDGEHOP_CONSTANT == 0xA5);
}

TEST_CASE("spec 5.1: packet type values") {
    CHECK(static_cast<int>(pk::type_t::MESSAGE_DATA) == 0);
    CHECK(static_cast<int>(pk::type_t::HANDSHAKE_INITIATE) == 1);
    CHECK(static_cast<int>(pk::type_t::HANDSHAKE_RESPOND) == 2);
    CHECK(static_cast<int>(pk::type_t::MESSAGE_ACK) == 3);
    CHECK(static_cast<int>(pk::type_t::CLOSE) == 4);
}

TEST_CASE("spec 5.1: bit layout of byte 0 (hop, reserved) and byte 9 (type, version)") {
    CHECK(fake::consts::HOP_COUNT_BIT_POS == 0U);
    CHECK(fake::consts::HOP_COUNT_BIT_MASK == 0xFU);
    CHECK(fake::consts::RESERVED_BIT_POS == 4U);
    CHECK(fake::consts::RESERVED_BIT_MASK == 0xFU);
    CHECK(fake::consts::VERSION_BIT_POS == 0U);
    CHECK(fake::consts::VERSION_BIT_MASK == 0xFU);
    CHECK(fake::consts::PACKET_TYPE_BIT_POS == 4U);
    CHECK(fake::consts::PACKET_TYPE_BIT_MASK == 0xFU);
    CHECK(fake::consts::BRIDGEHOP_VERSION == 1U);
}

TEST_CASE("spec 5.5: close reason codes") {
    CHECK(static_cast<int>(fake::types::close_reason_t::CLOSED_BY_USER) == 0);
    CHECK(static_cast<int>(fake::types::close_reason_t::IDLE_TIMEOUT) == 1);
    CHECK(static_cast<int>(fake::types::close_reason_t::EVICTED_FOR_SPACE) == 2);
    CHECK(static_cast<int>(fake::types::close_reason_t::CONFIRMATION_TIMEOUT) == 3);
    CHECK(static_cast<int>(fake::types::close_reason_t::OTHER) == 4);
}

TEST_CASE("spec 3 / 7.3: crypto sizes") {
    CHECK(fake::consts::AES_KEY_LEN_BYTES == 16U);
    CHECK(fake::consts::AES_NONCE_LEN_BYTES == 12U);
    CHECK(fake::consts::AES_AUTH_TAG_LEN_BYTES == 16U);
    CHECK(fake::consts::HKDF_OUTPUT_LEN_BYTES == 56U); // 16 + 12 + 16 + 12
    CHECK(fake::consts::X25519_KEY_LEN_BYTES == 32U);
    CHECK(fake::consts::Ed25519_SEED_LEN_BYTES == 32U);
    CHECK(fake::consts::Ed25519_KEY_LEN_BYTES == 32U);
    CHECK(fake::consts::Ed25519_SIGNATURE_HALF_LEN_BYTES == 32U);
    CHECK(sizeof(fake::types::sha256_digest_t) == 32U);
}

TEST_CASE("spec 6 / 7.7 / 9: default configuration matches the documented defaults") {
    CHECK(fake::cfg::MAX_HOPS_PER_PACKET == 10U);
    CHECK(fake::cfg::DEDUPE_CACHE_SIZE == 2048U);
    CHECK(fake::cfg::DEDUPE_CACHE_ENTRY_TIMEOUT_MS == 120'000U);
    CHECK(fake::cfg::PROPAGATION_DELAY_MIN_MS == 0U);
    CHECK(fake::cfg::PROPAGATION_DELAY_MAX_MS == 250U);
    CHECK(fake::cfg::MAX_CONTACTS == 500U);
    CHECK(fake::cfg::MAX_CHUNKS_PER_MESSAGE == 16U);
    CHECK(fake::cfg::HANDSHAKE_TIMEOUT_MS == 60'000U);
    CHECK(fake::cfg::SESSION_IDLE_TIMEOUT_MS == 3'600'000U);
    CHECK(fake::cfg::REASSEMBLY_TIMEOUT_MS == 45'000U);
    CHECK(fake::cfg::MESSAGE_ACK_TIMEOUT_MS == 120'000U);
    CHECK(fake::cfg::NUM_OF_MESSAGE_ACK_PACKET_COPIES == 3U);
    CHECK(fake::cfg::MESSAGE_ACK_PACKET_COPIES_DELAY_MIN_MS == 1000U);
    CHECK(fake::cfg::MESSAGE_ACK_PACKET_COPIES_DELAY_MAX_MS == 5000U);
}

TEST_CASE("spec 7.7: reassembly timeout must stay in the allowed 30 to 60 second range") {
    CHECK(fake::cfg::REASSEMBLY_TIMEOUT_MS >= 30'000U);
    CHECK(fake::cfg::REASSEMBLY_TIMEOUT_MS <= 60'000U);
}

TEST_CASE("spec 5.1: the maximum hop count fits the 4 bit field and the MTU fits every packet type") {
    CHECK(fake::cfg::MAX_HOPS_PER_PACKET <= 15U);
    CHECK(fake::cfg::MAX_PACKET_SIZE > fake::consts::HEADER_PACKET_SIZE + fake::consts::HANDSHAKE_PACKET_SIZE);
    CHECK(fake::cfg::MAX_PACKET_SIZE > fake::consts::HEADER_PACKET_SIZE + fake::consts::DATA_PACKET_SIZE);
    CHECK(fake::cfg::MAX_CHUNKS_PER_MESSAGE <= 255U); // chunk count is one byte
}

TEST_CASE("types: every error code has its own distinct string and unknown codes are reported") {
    constexpr int LAST_CODE = static_cast<int>(result_t::ERR_SESSION_NOT_EXIST_WITH_PEER);

    std::set<std::string> seen;
    for (const auto code : std::views::iota(0, LAST_CODE + 1)) {
        const std::string text = fake::types::error_code_to_string(static_cast<result_t>(code));
        CHECK(text != "ERR_UNKNOWN");
        CHECK(text.rfind("ERR_", 0) == 0U);
        seen.insert(text);
    }
    CHECK(seen.size() == static_cast<std::size_t>(LAST_CODE) + 1U);
    CHECK(std::string(fake::types::error_code_to_string(result_t::ERR_OK)) == "ERR_OK");
    CHECK(std::string(fake::types::error_code_to_string(static_cast<result_t>(200))) == "ERR_UNKNOWN");
}
