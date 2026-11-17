#pragma once


#include "utils/constants.hpp"

#include <array>
#include <cstdint>
#include <variant>


namespace bhop::types {

    // All error codes used by this library
    enum class [[nodiscard]] error_t : uint8_t {
        ERR_OK = 0,
        ERR_INVALID_ARG,
        ERR_INVALID_STATE,
        ERR_BUSY,
        ERR_INVALID_SIZE,
        ERR_INVALID_CREDENTIALS,

        // Contacts specific error codes
        ERR_CONTACT_ALREADY_EXISTS,
        ERR_CONTACT_NOT_EXIST,
        ERR_CONTACT_LIST_FULL,

        // Session specific error codes
        ERR_SESSION_PENDING,
        ERR_SESSION_ALREADY_OPEN,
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
            case ERR_INVALID_CREDENTIALS:
                return "ERR_INVALID_CREDENTIALS";
            case ERR_INVALID_SIZE:
                return "ERR_INVALID_SIZE";
            case ERR_SESSION_ALREADY_OPEN:
                return "ERR_SESSION_ALREADY_OPEN";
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
        CLOSED_BY_USER       = 0, // The session was closed by the application
        IDLE_TIMEOUT         = 1, // The idle timeout and no message packet(s) was sent/received
        EVICTED_FOR_SPACE    = 2, // The library ran out of memory and evicted a session to use for another
        CONFIRMATION_TIMEOUT = 3, // The timeout for waiting for a message ack expired
        OTHER                = 4, // Other/unknown/unspecifed reasons
    };

    // The files being used by active nodes
    enum class file_t : uint8_t {
        CONFIG,   // Stores configuration data
        CONTACTS, // Stores all registered contacts and their handshake counter
    };

    // Useful aliases
    using node_id_t   = std::array<uint8_t, constants::NODE_ID_LEN_BYTES>;
    using packet_id_t = std::array<uint8_t, constants::PACKET_ID_LEN_BYTES>;

    // NOLINTNEXTLINE(cppcoreguidelines-avoid-magic-numbers, readability-magic-numbers)
    using sha256_digest_t = std::array<uint8_t, 256 / 8>;
    using sha256_hkdf_t   = std::array<uint8_t, constants::HKDF_OUTPUT_LEN_BYTES>;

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

} // namespace bhop::types
