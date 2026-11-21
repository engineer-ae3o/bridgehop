#pragma once


#include "utils/constants.hpp"
#include "utils/types.hpp"

#include <new>
#include <span>
#include <memory>
#include <cstring>
#include <cstdint>


namespace bhop::packet {

    // The packet header. Never encrypted.
    struct [[__gnu__::__packed__, __gnu__::__may_alias__]] header_t {
        uint8_t                 hop_count{}; // The 4 bit hop count and the 4 bit reserved space
        uint8_t                 frame{};     // The protocol version and packet type
        types::node_id_prefix_t sender_id{}; // The truncated node ID of the sender
        types::node_id_prefix_t target_id{}; // The truncated node ID of the target
    };

    // The different payload types
    struct [[__gnu__::__packed__, __gnu__::__may_alias__]] handshake_t {
        uint64_t                   handshake_counter{}; // Sender's handshake counter
        types::x25519_key_t        x25519_pub_key{};    // Sender's ephemeral ECDH public key
        types::ed25519_signature_t ed25519_signature{}; // Sender's EdDSA (R, S) signature
        types::ed25519_key_t       ed25519_pub_key{};   // Sender's long term EdDSA public key
    };

    struct [[__gnu__::__packed__, __gnu__::__may_alias__]] data_t {
        uint16_t              session_counter{}; // 2 bit direction session counter
        types::aes_auth_tag_t auth_tag{};        // Authentication tag
        // Remaining data is the variable length ciphertext
    };

    struct [[__gnu__::__packed__, __gnu__::__may_alias__]] message_ack_t {
        uint16_t              session_counter{};  // 2 bit direction session counter
        types::aes_auth_tag_t auth_tag{};         // Authentication tag
        types::aes_auth_tag_t message_auth_tag{}; // Encrypted authentication tag of the message being confirmed
    };

    struct [[__gnu__::__packed__, __gnu__::__may_alias__]] close_t {
        uint16_t              session_counter{}; // 2 bit direction session counter
        types::aes_auth_tag_t auth_tag{};        // Authentication tag
        types::close_reason_t reason{};          // Encrypted reason for closing the session
    };

    static_assert(sizeof(header_t) == constants::HEADER_PACKET_SIZE);
    static_assert(sizeof(handshake_t) == constants::HANDSHAKE_PACKET_SIZE);
    static_assert(sizeof(data_t) == constants::DATA_PACKET_SIZE);
    static_assert(sizeof(message_ack_t) == constants::MESSAGE_ACK_PACKET_SIZE);
    static_assert(sizeof(close_t) == constants::CLOSE_PACKET_SIZE);

    // Represents the type of a packet and how to interpret it
    enum class type_t : uint8_t {
        MESSAGE_DATA       = 0x01, // Packet is for regular message ciphertext chunks
        HANDSHAKE_INITIATE = 0x11, // Packet is for a handshake initiation
        HANDSHAKE_RESPOND  = 0x21, // Packet is for a handshake response
        MESSAGE_ACK        = 0x31, // Packet is for a message delivery confirmation
        CLOSE              = 0x41, // Packet is to close a sesson by a peer
    };

    // Returns a pointer to the header of a given packet. Also checks the length
    // of the packet and makes sure its at least the size of the packet header.
    [[nodiscard]] inline header_t* get_header_of(std::span<uint8_t> packet) {
        if (packet.size() < sizeof(header_t)) {
            return nullptr;
        }
#if defined(__cpp_lib_start_lifetime_as)
        return std::start_lifetime_as<header_t>(packet.data());
#else
        return std::launder(reinterpret_cast<header_t*>(packet.data()));
#endif
    }

    [[nodiscard]] inline const header_t* get_header_of(std::span<const uint8_t> packet) {
        if (packet.size() < sizeof(header_t)) {
            return nullptr;
        }
#if defined(__cpp_lib_start_lifetime_as)
        return std::start_lifetime_as<header_t>(packet.data());
#else
        return std::launder(reinterpret_cast<const header_t*>(packet.data()));
#endif
    }

} // namespace bhop::packet
