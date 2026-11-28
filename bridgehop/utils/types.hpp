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
        ERR_BUSY,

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
        using enum error_t;
        switch (error) {
            case ERR_OK:
                return "ERR_OK";
            case ERR_INVALID_ARG:
                return "ERR_INVALID_ARG";
            case ERR_INVALID_STATE:
                return "ERR_INVALID_STATE";
            case ERR_BUSY:
                return "ERR_BUSY";
            case ERR_NO_FREE_MESSAGE_SLOTS:
                return "ERR_NO_FREE_MESSAGE_SLOTS";
            case ERR_INVALID_CREDENTIALS:
                return "ERR_INVALID_CREDENTIALS";
            case ERR_INVALID_SIZE:
                return "ERR_INVALID_SIZE";
            case ERR_SESSION_FAILED_TO_OPEN:
                return "ERR_SESSION_FAILED_TO_OPEN";
            case ERR_CONTACT_ALREADY_EXISTS:
                return "ERR_CONTACT_ALREADY_EXISTS";
            case ERR_CONTACT_NOT_EXIST:
                return "ERR_CONTACT_NOT_EXIST";
            case ERR_CONTACT_LIST_FULL:
                return "ERR_CONTACT_LIST_FULL";
            case ERR_SESSION_PENDING:
                return "ERR_SESSION_PENDING";
            case ERR_SESSION_ALREADY_EXIST_WITH_PEER:
                return "ERR_SESSION_ALREADY_EXIST_WITH_PEER";
            case ERR_SESSION_NOT_EXIST_WITH_PEER:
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

    // Useful aliases
    using node_id_t        = std::array<uint8_t, constants::NODE_ID_LEN_BYTES>;
    using packet_id_t      = std::array<uint8_t, constants::PACKET_ID_LEN_BYTES>;
    using node_id_prefix_t = std::array<uint8_t, constants::NODE_ID_PREFIX_LEN_BYTES>;

    // NOLINTNEXTLINE(cppcoreguidelines-avoid-magic-numbers, readability-magic-numbers)
    using sha256_digest_t = std::array<uint8_t, 256 / 8>;
    using sha256_hkdf_t   = std::array<uint8_t, constants::HKDF_OUTPUT_LEN_BYTES>;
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

} // namespace bhop::types
