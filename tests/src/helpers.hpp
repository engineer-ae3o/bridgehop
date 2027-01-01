#pragma once

// Helpers for the tests that deal with whole packets (session, active node).
//
// peer_t plays "the other node". It builds packets manually, using the byte offsets from the spec,
// and uses the fake crypto directly. It does not use the library's session code, so a bug in the
// library's packet building cannot hide behind the same bug in the test.

#include "platform.hpp"

#include "utils/types.hpp"
#include "active/types.hpp"
#include "utils/constants.hpp"

#include <span>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <optional>
#include <algorithm>


namespace helpers {

    using bhop::types::node_id_t;

    // Wire offsets from the spec (section 5)
    namespace offset {

        // Header packet fields
        constexpr std::size_t HOP_COUNT     = 0x00;
        constexpr std::size_t FRAME_BYTE    = 0x01;
        constexpr std::size_t SENDER_PREFIX = 0x02;
        constexpr std::size_t TARGET_PREFIX = 0x06;

        // Handshake packets
        constexpr std::size_t HS_COUNTER = 0x0A;
        constexpr std::size_t HS_X25519  = 0x12;
        constexpr std::size_t HS_SIG_R   = 0x32;
        constexpr std::size_t HS_SIG_S   = 0x52;
        constexpr std::size_t HS_ED25519 = 0x72;

        // Data, ack and close packets
        constexpr std::size_t COUNTER    = 0x0A;
        constexpr std::size_t TAG        = 0x0E;
        constexpr std::size_t CIPHERTEXT = 0x16;

    } // namespace offset

    // Small byte helpers (the platform is little endian, see platform.hpp)
    [[nodiscard]] constexpr uint32_t read_u32(std::span<const uint8_t> bytes, std::size_t offset) {
        REQUIRE(offset <= bytes.size());
        REQUIRE(bytes.size() - offset >= sizeof(uint64_t));
        uint32_t value{};
        std::ranges::copy_n(bytes.data() + offset, sizeof(value), reinterpret_cast<uint8_t*>(&value));
        return value;
    }

    [[nodiscard]] constexpr uint64_t read_u64(std::span<const uint8_t> bytes, std::size_t offset) {
        REQUIRE(offset <= bytes.size());
        REQUIRE(bytes.size() - offset >= sizeof(uint64_t));
        uint64_t value{};
        std::ranges::copy_n(bytes.data() + offset, sizeof(value), reinterpret_cast<uint8_t*>(&value));
        return value;
    }

    constexpr void write_u32(uint8_t* destination, uint32_t value) {
        std::ranges::copy_n(reinterpret_cast<const uint8_t*>(&value), sizeof(value), destination);
    }

    constexpr void write_u64(uint8_t* destination, uint64_t value) {
        std::ranges::copy_n(reinterpret_cast<const uint8_t*>(&value), sizeof(value), destination);
    }

    [[nodiscard]] constexpr node_id_t make_id(uint8_t fill) {
        node_id_t node_id{};
        node_id.fill(fill);
        return node_id;
    }

    [[nodiscard]] constexpr bhop::types::node_id_prefix_t prefix_of(const node_id_t& node_id) {
        bhop::types::node_id_prefix_t prefix{};
        std::ranges::copy_n(node_id.data(), prefix.size(), prefix.data());
        return prefix;
    }

    [[nodiscard]] constexpr bhop::types::x25519_key_t read_x25519_key(std::span<const uint8_t> packet,
                                                                      std::size_t              offset) {
        bhop::types::x25519_key_t key{};
        std::ranges::copy_n(packet.data() + offset, key.size(), key.data());
        return key;
    }

    [[nodiscard]] constexpr bhop::types::ed25519_signature_t read_signature(std::span<const uint8_t> packet) {
        bhop::types::ed25519_signature_t signature{};
        std::ranges::copy_n(packet.data() + offset::HS_SIG_R, signature.R.size(), signature.R.data());
        std::ranges::copy_n(packet.data() + offset::HS_SIG_S, signature.S.size(), signature.S.data());
        return signature;
    }

    // Nonce = IV xor (8 zero bytes, then the counter little endian). Spec 7.3
    [[nodiscard]] constexpr bhop::types::aes_nonce_t make_nonce(bhop::types::aes_nonce_t aes_iv, uint32_t counter) {
        for (std::size_t i = 0; i < 4; i++) {
            aes_iv[8 + i] ^= static_cast<uint8_t>(counter >> (8 * i));
        }
        return aes_iv;
    }

    // A packet in a plain buffer
    struct raw_packet_t {
        std::array<uint8_t, bhop::config::TRANSPORT_MTU_BYTES> bytes{};
        std::size_t                                            size{};

        [[nodiscard]] std::span<const uint8_t> span() const {
            return {bytes.data(), size};
        }
    };

    // Write the starting hop count, frame byte, sender and target ID prefixes into the header of a packet
    constexpr void
    write_header(raw_packet_t& packet, uint8_t frame_byte, const node_id_t& sender, const node_id_t& target) {
        packet.bytes[offset::HOP_COUNT]  = bhop::config::STARTING_HOP_COUNT << bhop::constants::HOP_COUNT_BIT_POS;
        packet.bytes[offset::FRAME_BYTE] = frame_byte;
        std::ranges::copy_n(
            sender.data(), bhop::constants::NODE_ID_PREFIX_LEN_BYTES, &packet.bytes[offset::SENDER_PREFIX]);
        std::ranges::copy_n(
            target.data(), bhop::constants::NODE_ID_PREFIX_LEN_BYTES, &packet.bytes[offset::TARGET_PREFIX]);
    }

    // A packet that is addressed to nobody we know. Good for relay tests. `tag` makes packets differ.
    [[nodiscard]] constexpr raw_packet_t make_foreign_packet(uint8_t hop_byte, uint8_t tag, std::size_t size = 30) {
        raw_packet_t packet{};
        packet.size                      = size;
        packet.bytes[offset::HOP_COUNT]  = hop_byte;
        packet.bytes[offset::FRAME_BYTE] = 0x01;
        for (std::size_t i = 2; i < size; i++) {
            packet.bytes[i] = static_cast<uint8_t>(tag + i);
        }
        return packet;
    }

    // Get the number of packets "sent" with the given frame byte
    [[nodiscard]] constexpr uint32_t count_sent_with_frame_byte(uint8_t frame_byte) {
        uint32_t total = 0;
        for (uint32_t i = 0; i < fake::transport_t::sent_count; i++) {
            if (fake::transport_t::sent_packet(i)[offset::FRAME_BYTE] == frame_byte) {
                total++;
            }
        }
        return total;
    }

    // Identity
    // A full identity the way a node creates it on first boot (spec section 4)
    [[nodiscard]] constexpr bhop::active::config_file_t make_identity(uint8_t seed_byte) {
        bhop::active::config_file_t identity{};
        identity.ed25519_seed.fill(seed_byte);
        fake::ed25519_t::get_pub_key_from_seed(identity.ed25519_seed, identity.ed25519_pub_key);

        bhop::types::sha256_digest_t digest{};
        fake::sha256_t::hash(identity.ed25519_pub_key, {}, digest);
        std::ranges::copy_n(digest.data(), identity.node_id.size(), identity.node_id.data());

        identity.handshake_counter = bhop::constants::DEVICE_STARTING_HANDSHAKE_COUNTER;
        return identity;
    }

    // Events
    struct event_record_t {
        bhop::active::event_t       type{};
        node_id_t                   peer{};
        bhop::types::msg_id_t       msg_id{};
        bhop::types::close_reason_t reason{};
        std::array<uint8_t, 255>    data{};
        std::size_t                 data_len{};
    };

    // Collects every event the library reports. Pass `&log` as the sink's arg.
    struct event_log_t {
        std::array<event_record_t, 64> records{};
        uint32_t                       count{};

        // The node event sink. Called when a notable event occurs
        static void sink(void* arg, bhop::active::event_t type, bhop::active::event_data_t data) {
            auto* log = static_cast<event_log_t*>(arg);
            if (log->count >= log->records.size()) {
                FAIL("log records full");
                return;
            }

            auto& record = log->records[log->count++];
            record.type  = type;

            switch (type) {
                case bhop::active::event_t::SESSION_OPENED:
                    [[fallthrough]];

                case bhop::active::event_t::SESSION_FAILED_TO_OPEN:
                    record.peer = std::get<bhop::types::node_id_t>(data);
                    break;

                case bhop::active::event_t::SESSION_CLOSED: {
                    const auto& closed = std::get<bhop::active::session_close_t>(data);
                    record.peer        = closed.first;
                    record.reason      = closed.second;
                    break;
                }

                case bhop::active::event_t::MESSAGE_SENT:
                    [[fallthrough]];

                case bhop::active::event_t::MESSAGE_SEND_FAILED: {
                    const auto& sent = std::get<bhop::active::msg_send_event_t>(data);
                    record.peer      = sent.first;
                    record.msg_id    = sent.second;
                    break;
                }

                case bhop::active::event_t::MESSAGE_RECEIVED: {
                    const auto& received = std::get<bhop::active::msg_recv_data_t>(data);
                    record.peer          = received.first;
                    record.data_len      = received.second.size();
                    std::ranges::copy_n(received.second.data(), static_cast<long>(record.data_len), record.data.data());
                    break;
                }
            }
        }

        // Get the number of events in `records` of this type
        [[nodiscard]] uint32_t count_of(bhop::active::event_t type) const {
            uint32_t total = 0;
            for (uint32_t i = 0; i < count; i++) {
                if (records[i].type == type) {
                    total++;
                }
            }
            return total;
        }

        // Get the last event in `records` that is of this type
        [[nodiscard]] const event_record_t* last_of(bhop::active::event_t type) const {
            for (uint32_t i = count; i > 0; i--) {
                if (records[i - 1].type == type) {
                    return &records[i - 1];
                }
            }
            return nullptr;
        }

        // Checks if this message has been received
        [[nodiscard]] bool has_message_received(std::span<const uint8_t> message) const {
            for (uint32_t i = 0; i < count; i++) {
                if (records[i].type == bhop::active::event_t::MESSAGE_RECEIVED &&
                    records[i].data_len == message.size() &&
                    std::memcmp(records[i].data.data(), message.data(), message.size()) == 0) {
                    return true;
                }
            }
            return false;
        }
    };

    // The other node (our peer)
    class peer_t {
    public:
        explicit peer_t(uint8_t seed_byte) : m_identity(make_identity(seed_byte)) {
        }

        [[nodiscard]] const node_id_t& node_id() const {
            return m_identity.node_id;
        }

        // Handshake: this peer is the initiator
        [[nodiscard]] raw_packet_t build_initiation(const node_id_t& target, uint64_t counter) {
            m_initiator_counter = counter;
            fake::x25519_t::generate_keys(m_x_pub, m_x_priv);

            const bhop::types::signed_initiator_data_t signed_data = {
                .frame_byte                  = bhop::constants::HANDSHAKE_INITIATE_PACKET_FRAME_BYTE,
                .initiator_id                = m_identity.node_id,
                .responder_id                = target,
                .initiator_handshake_counter = counter,
                .initiator_x25519_pub_key    = m_x_pub,
            };

            return build_handshake_packet(bhop::constants::HANDSHAKE_INITIATE_PACKET_FRAME_BYTE,
                                          target,
                                          counter,
                                          m_x_pub,
                                          sign_data(signed_data));
        }

        // The node answered our initiation. Derive the keys the way an initiator does.
        void finish_as_initiator(std::span<const uint8_t> response, const node_id_t& responder_id) {
            m_responder_counter                             = read_u64(response, offset::HS_COUNTER);
            const bhop::types::x25519_key_t responder_x_pub = read_x25519_key(response, offset::HS_X25519);
            derive_keys(m_identity.node_id, responder_id, m_x_pub, responder_x_pub, true);
        }

        // Handshake: the peer is the responder
        // `initiation` is the packet the node sent us. Returns our handshake response.
        [[nodiscard]] raw_packet_t
        respond_to(std::span<const uint8_t> initiation, const node_id_t& initiator_id, uint64_t counter) {
            m_initiator_counter                             = read_u64(initiation, offset::HS_COUNTER);
            m_responder_counter                             = counter;
            const bhop::types::x25519_key_t initiator_x_pub = read_x25519_key(initiation, offset::HS_X25519);
            fake::x25519_t::generate_keys(m_x_pub, m_x_priv);

            const bhop::types::signed_responder_data_t signed_data = {
                .frame_byte                  = bhop::constants::HANDSHAKE_RESPONSE_PACKET_FRAME_BYTE,
                .initiator_id                = initiator_id,
                .responder_id                = m_identity.node_id,
                .initiator_handshake_counter = m_initiator_counter,
                .responder_handshake_counter = m_responder_counter,
                .initiator_x25519_pub_key    = initiator_x_pub,
                .responder_x25519_pub_key    = m_x_pub,
            };
            derive_keys(initiator_id, m_identity.node_id, initiator_x_pub, m_x_pub, false);

            return build_handshake_packet(bhop::constants::HANDSHAKE_RESPONSE_PACKET_FRAME_BYTE,
                                          initiator_id,
                                          counter,
                                          m_x_pub,
                                          sign_data(signed_data));
        }

        [[nodiscard]] raw_packet_t
        build_msg_data(const node_id_t& target, uint32_t counter, std::span<const uint8_t> message) const {
            return seal(bhop::constants::MESSAGE_DATA_PACKET_FRAME_BYTE, target, counter, message);
        }

        // `confirmed_tag` is the 8 byte tag of the data packet being confirmed
        [[nodiscard]] raw_packet_t
        build_ack(const node_id_t& target, uint32_t counter, const bhop::types::aes_auth_tag_t& confirmed_tag) const {
            return seal(bhop::constants::MESSAGE_ACK_PACKET_FRAME_BYTE, target, counter, confirmed_tag);
        }

        [[nodiscard]] raw_packet_t build_close(const node_id_t& target, uint32_t counter, uint8_t reason) const {
            const std::array<uint8_t, 1> close_reason = {reason};
            return seal(bhop::constants::SESSION_CLOSE_PACKET_FRAME_BYTE, target, counter, close_reason);
        }

        // Decrypts a packet the node sent to us. nullopt if the tag does not verify.
        [[nodiscard]] std::optional<raw_packet_t> open(std::span<const uint8_t> packet,
                                                       const node_id_t&         sender_id) const {
            const uint32_t send_counter = read_u32(packet, offset::COUNTER);

            const bhop::types::aes_aad_data_t aad = {
                .frame_byte   = packet[offset::FRAME_BYTE],
                .sender_id    = sender_id,
                .target_id    = m_identity.node_id,
                .send_counter = send_counter,
            };
            bhop::types::aes_auth_tag_t tag{};
            std::ranges::copy_n(packet.data() + offset::TAG, tag.size(), tag.data());

            raw_packet_t plain{};
            plain.size = packet.size() - offset::CIPHERTEXT;

            if (fake::aes_t::decrypt(m_recv_key,
                                     make_nonce(m_recv_iv, send_counter),
                                     aad,
                                     tag,
                                     {plain.bytes.data(), plain.size},
                                     packet.subspan(offset::CIPHERTEXT))) {
                return plain;
            }
            return std::nullopt;
        }

    private:
        // Peer's identity, generated ith a seed byte on construction
        bhop::active::config_file_t m_identity{};

        // Ephemeral key pair of an handshake in progress
        bhop::types::x25519_key_t m_x_pub{};
        bhop::types::x25519_key_t m_x_priv{};

        // Handshake counters as used in the HKDF salt
        uint64_t m_initiator_counter{};
        uint64_t m_responder_counter{};

        // Session keys, from the peer's point of view
        bhop::types::aes_key_t   m_send_key{};
        bhop::types::aes_nonce_t m_send_iv{};
        bhop::types::aes_key_t   m_recv_key{};
        bhop::types::aes_nonce_t m_recv_iv{};

        // Counter for packets the peer seals. Starts at 1 like a fresh session (spec 7.3)
        uint32_t m_next_counter = bhop::constants::SEND_COUNTER_STARTING_VALUE;

        template<typename T>
        [[nodiscard]] bhop::types::ed25519_signature_t sign_data(const T& data) const {
            bhop::types::ed25519_signature_t signature{};
            fake::ed25519_t::generate_signature(m_identity.ed25519_seed, bhop::utils::get_byte_span(data), signature);
            return signature;
        }

        [[nodiscard]] raw_packet_t build_handshake_packet(uint8_t                                 frame_byte,
                                                          const node_id_t&                        target,
                                                          uint64_t                                counter,
                                                          const bhop::types::x25519_key_t&        x25519_pub,
                                                          const bhop::types::ed25519_signature_t& signature) const {
            raw_packet_t packet{};
            packet.size = bhop::constants::HANDSHAKE_FULL_PACKET_SIZE;
            write_header(packet, frame_byte, m_identity.node_id, target);
            write_u64(&packet.bytes[offset::HS_COUNTER], counter);

            std::ranges::copy_n(x25519_pub.data(), x25519_pub.size(), &packet.bytes[offset::HS_X25519]);
            std::ranges::copy_n(signature.R.data(), signature.R.size(), &packet.bytes[offset::HS_SIG_R]);
            std::ranges::copy_n(signature.S.data(), signature.S.size(), &packet.bytes[offset::HS_SIG_S]);
            std::ranges::copy_n(m_identity.ed25519_pub_key.data(),
                                static_cast<long>(m_identity.ed25519_pub_key.size()),
                                &packet.bytes[offset::HS_ED25519]);
            return packet;
        }

        // Create "sealed" packets (data, ack, close)
        [[nodiscard]] raw_packet_t seal(uint8_t                  frame_byte,
                                        const node_id_t&         target,
                                        uint32_t                 send_counter,
                                        std::span<const uint8_t> plaintext) const {
            raw_packet_t packet{};
            packet.size = bhop::constants::DATA_PACKET_METADATA_SIZE + plaintext.size();
            write_header(packet, frame_byte, m_identity.node_id, target);
            write_u32(&packet.bytes[offset::COUNTER], send_counter);

            const bhop::types::aes_aad_data_t aad = {
                .frame_byte   = frame_byte,
                .sender_id    = m_identity.node_id,
                .target_id    = target,
                .send_counter = send_counter,
            };
            bhop::types::aes_auth_tag_t tag{};

            fake::aes_t::encrypt(m_send_key,
                                 make_nonce(m_send_iv, send_counter),
                                 aad,
                                 tag,
                                 plaintext,
                                 {&packet.bytes[offset::CIPHERTEXT], plaintext.size()});
            std::ranges::copy_n(tag.data(), tag.size(), &packet.bytes[offset::TAG]);

            return packet;
        }

        // Spec 7.3: shared secret -> HKDF -> (i2r key, i2r iv, r2i key, r2i iv)
        void derive_keys(const node_id_t&                 initiator_id,
                         const node_id_t&                 responder_id,
                         const bhop::types::x25519_key_t& initiator_x_pub,
                         const bhop::types::x25519_key_t& responder_x_pub,
                         bool                             we_are_initiator) {
            const auto& their_x_pub = we_are_initiator ? responder_x_pub : initiator_x_pub;

            bhop::types::x25519_key_t shared_secret{};
            const bool secret_ok = fake::x25519_t::get_shared_secret(their_x_pub, m_x_priv, shared_secret);
            REQUIRE(secret_ok);

            const bhop::types::hkdf_info_t info = {
                .info_string              = bhop::constants::BRIDGEHOP_HKDF_INFO_STR_ARRAY,
                .initiator_id             = initiator_id,
                .responder_id             = responder_id,
                .initiator_x25519_pub_key = initiator_x_pub,
                .responder_x25519_pub_key = responder_x_pub,
            };
            const bhop::types::hkdf_salt_t salt = {
                .initiator_handshake_counter = m_initiator_counter,
                .responder_handshake_counter = m_responder_counter,
            };
            bhop::types::hkdf_output_t output{};
            fake::sha256_t::hkdf(shared_secret, info, salt, output);

            if (we_are_initiator) {
                m_send_key = output.i2r_key;
                m_send_iv  = output.i2r_iv;
                m_recv_key = output.r2i_key;
                m_recv_iv  = output.r2i_iv;
            } else {
                m_send_key = output.r2i_key;
                m_send_iv  = output.r2i_iv;
                m_recv_key = output.i2r_key;
                m_recv_iv  = output.i2r_iv;
            }
            m_next_counter = 1;
        }
    };

} // namespace helpers
