#pragma once


#include "utils/constants.hpp"
#include "utils/types.hpp"

#include <new>
#include <span>
#include <memory>
#include <cstdint>


namespace bhop::packet {

    // The packet header. Never encrypted.
    struct [[__gnu__::__packed__, __gnu__::__may_alias__]] header_t {
        uint8_t                 hop_count{};        // The 4 bit hop count and the 4 bit reserved space
        uint8_t                 frame_byte{};       // The protocol version and packet type
        types::node_id_prefix_t sender_id_prefix{}; // The truncated node ID of the sender
        types::node_id_prefix_t target_id_prefix{}; // The truncated node ID of the target
    };

    // The different payload types
    struct [[__gnu__::__packed__, __gnu__::__may_alias__]] handshake_t {
        uint64_t                   handshake_counter{}; // Sender's handshake counter
        types::x25519_key_t        x25519_pub_key{};    // Sender's ephemeral ECDH public key
        types::ed25519_signature_t ed25519_signature{}; // Sender's EdDSA (R, S) signature
        types::ed25519_key_t       ed25519_pub_key{};   // Sender's long term EdDSA public key
    };

    struct [[__gnu__::__packed__, __gnu__::__may_alias__]] message_data_t {
        uint32_t              send_counter{}; // Sender 4 byte session counter
        types::aes_auth_tag_t auth_tag{};     // Authentication tag
        // Remaining data is the variable length ciphertext
    };

    struct [[__gnu__::__packed__, __gnu__::__may_alias__]] message_ack_t {
        uint32_t              send_counter{};     // Sender 4 byte session counter
        types::aes_auth_tag_t auth_tag{};         // Authentication tag
        types::aes_auth_tag_t message_auth_tag{}; // Encrypted authentication tag of the message being confirmed
    };

    struct [[__gnu__::__packed__, __gnu__::__may_alias__]] close_t {
        uint32_t              send_counter{}; // Sender 4 byte session counter
        types::aes_auth_tag_t auth_tag{};     // Authentication tag
        types::close_reason_t reason{};       // Encrypted reason for closing the session
    };

    static_assert(sizeof(header_t) == constants::HEADER_PACKET_SIZE);
    static_assert(sizeof(handshake_t) == constants::HANDSHAKE_PACKET_SIZE);
    static_assert(sizeof(message_data_t) == constants::DATA_PACKET_SIZE);
    static_assert(sizeof(message_ack_t) == constants::MESSAGE_ACK_PACKET_SIZE);
    static_assert(sizeof(close_t) == constants::CLOSE_PACKET_SIZE);

    // Represents the type of a packet and how to interpret it
    enum class type_t : uint8_t {
        MESSAGE_DATA       = 0,
        HANDSHAKE_INITIATE = 1,
        HANDSHAKE_RESPONSE = 2,
        MESSAGE_ACK        = 3,
        SESSION_CLOSE      = 4,
    };

    // Convert a byte pointer to a type pointer safely
    template<typename T>
    inline const T* get_pointer_to(std::span<const uint8_t> packet) {
#ifdef __cpp_lib_start_lifetime_as
        // Safe because the standard says so
        return std::start_lifetime_as<T>(packet.data());
#else
        // Safe because of the [[__gnu__::__may_alias__]] attribute
        return std::launder(reinterpret_cast<const T*>(packet.data()));
#endif
    }

    // Returns a pointer to the header of a given packet. Also checks the length
    // of the packet and makes sure its at least the size of the packet header.
    [[nodiscard]] inline const header_t* get_header_of(std::span<const uint8_t> packet) {
        if (packet.size() < sizeof(header_t)) {
            return nullptr;
        }
        return get_pointer_to<header_t>(packet);
    }

    // Get pointers to the bodies of the different packet types, skipping the packet header
    [[nodiscard]] inline const handshake_t* get_handshake_body(std::span<const uint8_t> packet) {
        return get_pointer_to<handshake_t>(packet.subspan(sizeof(header_t)));
    }

    [[nodiscard]] inline const close_t* get_close_body(std::span<const uint8_t> packet) {
        return get_pointer_to<close_t>(packet.subspan(sizeof(header_t)));
    }

    [[nodiscard]] inline const message_ack_t* get_message_ack_body(std::span<const uint8_t> packet) {
        return get_pointer_to<message_ack_t>(packet.subspan(sizeof(header_t)));
    }

    [[nodiscard]] inline const message_data_t* get_message_body(std::span<const uint8_t> packet) {
        return get_pointer_to<message_data_t>(packet.subspan(sizeof(header_t)));
    }

    // Get a span to the message ciphertext in a packet, skipping the packet header and message metadata
    [[nodiscard]] inline std::span<const uint8_t> get_message_ciphertext(std::span<const uint8_t> packet) {
        return packet.subspan(sizeof(header_t) + sizeof(message_data_t));
    }

} // namespace bhop::packet
