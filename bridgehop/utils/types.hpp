#pragma once


#include "utils/constants.hpp"

#include <array>
#include <cstdint>


namespace bhop::types {

    // All error codes used by this library
    enum class [[nodiscard]] error_t : uint8_t {
        ERR_OK = 0,
        ERR_INVALID_ARG,
        ERR_INVALID_STATE,
        ERR_INVALID_SIZE,

        ERR_NO_FREE_MESSAGE_SLOTS,
        ERR_INVALID_CREDENTIALS,

        ERR_CONTACT_ALREADY_EXISTS,
        ERR_CONTACT_NOT_EXIST,
        ERR_CONTACT_LIST_FULL,

        ERR_SESSION_PENDING,
        ERR_SESSION_FAILED_TO_OPEN,
        ERR_SESSION_ALREADY_EXIST_WITH_PEER,
        ERR_SESSION_NOT_EXIST_WITH_PEER,
    };

    [[nodiscard]] constexpr const char* error_code_to_string(error_t error) {
        switch (error) {
            case error_t::ERR_OK:
                return "ERR_OK";
            case error_t::ERR_INVALID_ARG:
                return "ERR_INVALID_ARG";
            case error_t::ERR_INVALID_STATE:
                return "ERR_INVALID_STATE";
            case error_t::ERR_NO_FREE_MESSAGE_SLOTS:
                return "ERR_NO_FREE_MESSAGE_SLOTS";
            case error_t::ERR_INVALID_CREDENTIALS:
                return "ERR_INVALID_CREDENTIALS";
            case error_t::ERR_INVALID_SIZE:
                return "ERR_INVALID_SIZE";
            case error_t::ERR_SESSION_FAILED_TO_OPEN:
                return "ERR_SESSION_FAILED_TO_OPEN";
            case error_t::ERR_CONTACT_ALREADY_EXISTS:
                return "ERR_CONTACT_ALREADY_EXISTS";
            case error_t::ERR_CONTACT_NOT_EXIST:
                return "ERR_CONTACT_NOT_EXIST";
            case error_t::ERR_CONTACT_LIST_FULL:
                return "ERR_CONTACT_LIST_FULL";
            case error_t::ERR_SESSION_PENDING:
                return "ERR_SESSION_PENDING";
            case error_t::ERR_SESSION_ALREADY_EXIST_WITH_PEER:
                return "ERR_SESSION_ALREADY_EXIST_WITH_PEER";
            case error_t::ERR_SESSION_NOT_EXIST_WITH_PEER:
                return "ERR_SESSION_NOT_EXIST_WITH_PEER";
            default:
                return "ERR_UNKNOWN";
        }
    }

    // Reasons for closing a session
    enum class close_reason_t : uint8_t {
        CLOSED_BY_USER    = 0, // The session was closed by the application
        IDLE_TIMEOUT      = 1, // The idle timeout and no message packet(s) was sent/received
        EVICTED_FOR_SPACE = 2, // The library ran out of memory and evicted a session to use for another
        OTHER             = 3, // Other/unknown/unspecifed reasons
    };

    // The files being used by active nodes
    enum class file_t : uint8_t {
        CONFIG,   // Stores configuration data
        CONTACTS, // Stores all registered contacts and their handshake counter
    };

    // Session ID
    using sid_t = std::size_t;

    // Message ID
    using msg_id_t = std::size_t;

    // Useful aliases
    using node_id_t        = std::array<uint8_t, constants::NODE_ID_LEN_BYTES>;
    using packet_id_t      = std::array<uint8_t, constants::PACKET_ID_LEN_BYTES>;
    using node_id_prefix_t = std::array<uint8_t, constants::NODE_ID_PREFIX_LEN_BYTES>;

    // NOLINTNEXTLINE(cppcoreguidelines-avoid-magic-numbers, readability-magic-numbers)
    using sha256_digest_t = std::array<uint8_t, 256 / 8>;
    using sha256_salt_t   = std::array<uint8_t, constants::PACKET_ID_SALT_LEN_BYTES>;

    using aes_key_t      = std::array<uint8_t, constants::AES_KEY_LEN_BYTES>;
    using aes_nonce_t    = std::array<uint8_t, constants::AES_NONCE_LEN_BYTES>;
    using aes_auth_tag_t = std::array<uint8_t, constants::AES_AUTH_TAG_LEN_BYTES>;

    using x25519_key_t   = std::array<uint8_t, constants::X25519_KEY_LEN_BYTES>;
    using ed25519_key_t  = std::array<uint8_t, constants::Ed25519_KEY_LEN_BYTES>;
    using ed25519_seed_t = std::array<uint8_t, constants::Ed25519_SEED_LEN_BYTES>;

    // The EdDSA (R, S) signature
    struct [[__gnu__::__packed__]] ed25519_signature_t {
        std::array<uint8_t, constants::Ed25519_SIGNATURE_HALF_LEN_BYTES> R{};
        std::array<uint8_t, constants::Ed25519_SIGNATURE_HALF_LEN_BYTES> S{};
    };

    // In a handshake, these represent the data covered by the Ed25519 keys of a peer
    struct [[__gnu__::__packed__]] signed_initiator_data_t {
        uint8_t      frame_byte{};                  // Protocol version and packet type
        node_id_t    initiator_id{};                // Full node ID of the initiator in the handshake
        node_id_t    responder_id{};                // Full node ID of the responder in the handshake
        uint64_t     initiator_handshake_counter{}; // 8 byte handshake counter of the initiator
        x25519_key_t initiator_x25519_pub_key{};    // 32 byte X25519 public key of the initiator
    };

    struct [[__gnu__::__packed__]] signed_responder_data_t {
        uint8_t      frame_byte{};                  // Protocol version and packet type
        node_id_t    initiator_id{};                // Full node ID of the initiator in the handshake
        node_id_t    responder_id{};                // Full node ID of the responder in the handshake
        uint64_t     initiator_handshake_counter{}; // 8 byte handshake counter of the initiator
        uint64_t     responder_handshake_counter{}; // 8 byte handshake counter of the responder
        x25519_key_t initiator_x25519_pub_key{};    // 32 byte X25519 public key of the initiator
        x25519_key_t responder_x25519_pub_key{};    // 32 byte X25519 public key of the responder
    };

    // After a session has been established, not all data can be encrypted
    // So they serve as the AAD for that packet to be fed into AES-CCM
    struct [[__gnu__::__packed__]] aes_aad_data_t {
        uint8_t   frame_byte{};   // Protocol version and packet type
        node_id_t sender_id{};    // Full node ID of the sender of this packet
        node_id_t target_id{};    // Full node ID of the receiver of this packet
        uint32_t  send_counter{}; // 4 byte send counter of the sender
    };

    // Data used by the HKDF in key derivation
    struct [[__gnu__::__packed__]] hkdf_salt_t {
        uint64_t initiator_handshake_counter{};
        uint64_t responder_handshake_counter{};
    };

    struct [[__gnu__::__packed__]] hkdf_info_t {
        // Protocol and version info string
        std::array<uint8_t, constants::BRIDGEHOP_HKDF_INFO_STR.size()> info_string =
            constants::BRIDGEHOP_HKDF_INFO_STR_ARRAY;
        // Node IDs of peers
        types::node_id_t initiator_id{};
        types::node_id_t responder_id{};
        // X25519 keys of peers
        types::x25519_key_t initiator_x25519_pub_key{};
        types::x25519_key_t responder_x25519_pub_key{};
    };

    struct [[__gnu__::__packed__]] hkdf_output_t {
        types::aes_key_t   i2r_key{}; // Initiator to responder key
        types::aes_nonce_t i2r_iv{};  // Initiator to responder IV
        types::aes_key_t   r2i_key{}; // Responder to initiator key
        types::aes_nonce_t r2i_iv{};  // Responder to initiator IV
    };

    static_assert(sizeof(hkdf_output_t) == constants::HKDF_OUTPUT_LEN_BYTES);

} // namespace bhop::types
