#pragma once


#include "active/filesystem.hpp"
#include "active/rate_limit.hpp"
#include "utils/constants.hpp"
#include "utils/platform.hpp"
#include "utils/config.hpp"
#include "utils/common.hpp"
#include "active/types.hpp"
#include "utils/packet.hpp"
#include "utils/timer.hpp"
#include "utils/relay.hpp"
#include "utils/types.hpp"

#include <span>
#include <array>
#include <cstddef>
#include <utility>
#include <cstdint>
#include <variant>
#include <cstring>
#include <optional>
#include <expected>
#include <algorithm>


namespace bhop::active {

    template<platform::transport   transport_t,
             platform::filesystem  filesystem_t,
             platform::timer       timers_t,
             platform::mutex       mutex_t,
             platform::aes_128_ccm aes_128_ccm_t,
             platform::ed25519     ed25519_t,
             platform::x25519      x25519_t,
             platform::rng         rng_t,
             platform::sha256      sha256_t,
             platform::system      system_t>
    class session_t {
    public:
        explicit session_t(config_file_t&                                          device_identity,
                           file_storage_t<filesystem_t>&                           file_storage,
                           types::sha256_salt_t&                                   packet_id_salt,
                           dedupe::cache_t<system_t, config::DEDUPE_CACHE_SIZE>&   dedupe_cache,
                           node_timer_t<mutex_t, timers_t, transport_t, true>&     node_timer,
                           config_t<transport_t, filesystem_t, timers_t, mutex_t>& config,
                           uint32_t&                                               debug_counter)
            : m_device_identity(device_identity), m_file_storage(file_storage), m_packet_id_salt(packet_id_salt),
              m_cache(dedupe_cache), m_node_timer(node_timer), m_config(config), m_debug_counter(debug_counter) {
        }

        ~session_t() {
            close_all();
        }

        session_t(const session_t&)            = delete;
        session_t& operator=(const session_t&) = delete;
        session_t(session_t&&)                 = delete;
        session_t& operator=(session_t&&)      = delete;

        // Opens a session with the given peer. Uses a free session slot.
        // If no free session slot, it evicts the session with the oldest
        // event and uses its slot. Leaves the session state with that peer
        // in the pending state. When the peer send its responder handshake,
        // the user event sink is called and is informed that the session was
        // successfully established. If the timeout expires with no response
        // from our target, the user is informed that the session could not be
        // established, which then frees the session slot to use for other peers.
        types::error_t open(const types::node_id_t& peer) {
            const auto session_id = get_peer_session_id(peer);
            if (session_id == std::nullopt) {
                // No session exists with the peer. Open a new one
                send_handshake_initiation_packet(peer);
                return types::error_t::ERR_OK;
            }

            switch (m_sessions[session_id.value()].normal.state) {
                case state_t::NONE:
                    // Already handled above. Unreachable
                    std::unreachable();
                    return types::error_t::ERR_OK;

                case state_t::PENDING:
                    // The session is still pending. The event sink will
                    // inform the user if the session got demoted to none
                    // or promoted to established. This is also the state
                    // open_session(...) leaves the session in on its return
                    return types::error_t::ERR_SESSION_PENDING;

                case state_t::ESTABLISHED:
                    // Session already exists in the established state with the peer
                    return types::error_t::ERR_SESSION_ALREADY_EXIST_WITH_PEER;
            }

            return types::error_t::ERR_OK;
        }

        // Closes an open or pending session with the given peer
        types::error_t close(const types::node_id_t& peer,
                             types::close_reason_t   reason          = types::close_reason_t::CLOSED_BY_USER,
                             bool                    forcefully_drop = true) {
            const auto session_id = get_peer_session_id(peer);
            if (session_id == std::nullopt) {
                // No session exists with the peer
                return types::error_t::ERR_SESSION_NOT_EXIST_WITH_PEER;
            }

            const types::sid_t sid = session_id.value();
            switch (m_sessions[sid].normal.state) {
                case state_t::NONE:
                    // Already handled above. Unreachable
                    std::unreachable();
                    return types::error_t::ERR_SESSION_NOT_EXIST_WITH_PEER;

                case state_t::PENDING:
                    // The protocol spec mandates that pending sessions not be allowed
                    // to send any packets, so we cannot send a close packet to our peer
                    if (forcefully_drop) {
                        // If the session is to be dropped regardless of our state,
                        // we just erase all of our state with the peer and return
                        on_session_close(sid, reason, true);
                        return types::error_t::ERR_OK;
                    }
                    // Return a plain error since a close packet cannot be sent
                    return types::error_t::ERR_SESSION_PENDING;

                case state_t::ESTABLISHED:
                    // Session already exists in the established state with the peer
                    // We can send the close packet without any extra logic needed
                    send_close_packet(sid, reason);
                    on_session_close(sid, reason, false);
                    return types::error_t::ERR_OK;
            }

            return types::error_t::ERR_OK;
        }

        // Send a message to a peer. Opens a session if none exists with the peer
        // Returns the ID of the sent message while it pends for a message ack
        [[nodiscard]] std::expected<types::msg_id_t, types::error_t> send(const types::node_id_t&  peer,
                                                                          std::span<const uint8_t> message) {
            if (message.empty() || message.size() > config::MAX_MESSAGE_SIZE_BYTES) {
                return std::unexpected(types::error_t::ERR_INVALID_SIZE);
            }

            const auto session_id = get_peer_session_id(peer);
            if (session_id == std::nullopt) {
                // No session exists with the peer
                // If a session doesn't exist with the peer, try to open one before attempting to send
                (void)open(peer);
                // open is asynchronous, so it returns before the session is fully established.
                // It takes the session to the pending state on success
                return std::unexpected(types::error_t::ERR_SESSION_PENDING);
            }

            session_data_t& session = m_sessions[session_id.value()];
            switch (session.normal.state) {
                case state_t::NONE:
                    // Already handled above. Unreachable
                    std::unreachable();
                    return std::unexpected(types::error_t::ERR_SESSION_PENDING);
                case state_t::PENDING:
                    // The event sink will let the application know when the session gets established
                    // or it fails so the application can retry to open a session or recall this function
                    return std::unexpected(types::error_t::ERR_SESSION_PENDING);
                case state_t::ESTABLISHED:
                    // Nothing to do here. Session already in the established state with our peer
                    break;
            }

            // Find any free slot for storing this message's auth tag
            std::optional<types::msg_id_t> free_msg_id = std::nullopt;
            for (types::msg_id_t i = 0; i < config::MAX_MESSAGES_SEND_ALLOWED; i++) {
                auto& slot = session.pending_sent_messages[i];
                if (!slot.is_used) {
                    slot.is_used = true;
                    free_msg_id  = i;
                    break;
                }
            }
            if (free_msg_id == std::nullopt) {
                // No free message slots
                return std::unexpected(types::error_t::ERR_NO_FREE_MESSAGE_SLOTS);
            }

            // Build the AAD for this transmission
            const types::aes_aad_data_t aad = {
                .frame_byte   = constants::MESSAGE_DATA_PACKET_FRAME_BYTE,
                .sender_id    = m_device_identity.node_id,
                .target_id    = session.peer_id,
                .send_counter = session.normal.send_counter,
            };

            // Type for the full message packet
            struct [[__gnu__::__packed__]] message_packet_t {
                packet::header_t       header{};
                packet::message_data_t body{};
                // The actual message
                std::array<uint8_t, config::MAX_MESSAGE_SIZE_BYTES> data{};
            };
            static_assert(sizeof(message_packet_t) == config::TRANSPORT_MTU_BYTES);

            // Build the message packet
            message_packet_t message_packet = {
                .header =
                    {
                        .hop_count        = (config::STARTING_HOP_COUNT << constants::HOP_COUNT_BIT_POS),
                        .frame_byte       = constants::MESSAGE_DATA_PACKET_FRAME_BYTE,
                        .sender_id_prefix = file_storage_t<filesystem_t>::get_prefix(m_device_identity.node_id),
                        .target_id_prefix = file_storage_t<filesystem_t>::get_prefix(session.peer_id),
                    },
                .body =
                    {
                        .send_counter = session.normal.send_counter,
                        .auth_tag     = {},
                    },
                .data = {},
            };

            // Encrypt the message and form the auth tag
            aes_128_ccm_t::encrypt(
                std::get<aes_keys_t>(session.normal.keys).send_key,
                build_nonce(std::get<aes_keys_t>(session.normal.keys).send_iv, session.normal.send_counter),
                aad,
                message_packet.body.auth_tag,
                message,
                message_packet.data);

            // Increment the send counter before transmitting the message packet,
            // save the message auth tag and mark the slot as used
            session.normal.send_counter++;
            session.pending_sent_messages[free_msg_id.value()] = {
                .is_used      = true,
                .auth_tag     = message_packet.body.auth_tag,
                .time_of_send = system_t::now_ms(),
            };

            // Sending data counts as session activity
            session.normal.timestamp = system_t::now_ms();

            // Transmit the message packet
            transmit_packet({
                reinterpret_cast<const uint8_t*>(&message_packet),
                constants::DATA_PACKET_METADATA_SIZE + message.size(),
            });

            // Reschedule the timer since the timestamps were updated
            reschedule(session_id.value());

            return free_msg_id.value();
        }

        // Empties the rate limit table and closes all open session, regardless of their state with us
        void close_all() {
            for (const auto& session : m_sessions) {
                if (session.normal.state != state_t::NONE) {
                    (void)close(session.peer_id);
                }
            }
            m_rate_limit.erase();
        }

        // To be called from the packet reception callback
        // Return true if packet was processed by us. false if the packet is to be relayed
        [[nodiscard]] bool is_packet_for_us(std::span<const uint8_t> packet) {
            const auto* header = packet::get_header_of(packet);
            if (header == nullptr) {
                // Header too small for us to process. Relay
                return false;
            }

            // We only support communication to only v1 devices
            if (((header->frame_byte >> constants::VERSION_BIT_POS) & constants::VERSION_BIT_MASK) !=
                constants::BRIDGEHOP_VERSION) {
                // Unsupported version. Relay
                return false;
            }

            // Check if we are the target of the packet
            if (header->target_id_prefix != file_storage_t<filesystem_t>::get_prefix(m_device_identity.node_id)) {
                // The target ID prefix does not match ours. Relay
                return false;
            }

            // Check if we have any ID corresponding to the received sender ID prefix saved
            if (m_file_storage.get_num_contacts_matching_prefix(header->sender_id_prefix) == 0) {
                // We don't know the sender. Relay
                return false;
            }

            // Determine if this is a valid packet type with a valid length
            // and handle the corresponding packet with the right handler
            const auto packet_type = static_cast<packet::type_t>(
                (header->frame_byte >> constants::PACKET_TYPE_BIT_POS) & constants::PACKET_TYPE_BIT_MASK);
            switch (packet_type) {
                case packet::type_t::MESSAGE_DATA:
                    if (packet.size() <= constants::DATA_PACKET_METADATA_SIZE) {
                        return false;
                    }
                    return handler_message_data(packet);

                case packet::type_t::HANDSHAKE_INITIATE:
                    if (packet.size() != constants::HANDSHAKE_FULL_PACKET_SIZE) {
                        return false;
                    }
                    return handler_handshake_initiate(packet);

                case packet::type_t::HANDSHAKE_RESPONSE:
                    if (packet.size() != constants::HANDSHAKE_FULL_PACKET_SIZE) {
                        return false;
                    }
                    return handler_handshake_response(packet);

                case packet::type_t::MESSAGE_ACK:
                    if (packet.size() != constants::MESSAGE_ACK_FULL_PACKET_SIZE) {
                        return false;
                    }
                    return handler_message_ack(packet);

                case packet::type_t::SESSION_CLOSE:
                    if (packet.size() != constants::CLOSE_FULL_PACKET_SIZE) {
                        return false;
                    }
                    return handler_session_close(packet);
            }

            // Unknown packet type. Relay
            return false;
        }

    private:
        using timer_handle_t = timers_t::timer_handle_t;
        using tick_type_t    = system_t::tick_type_t;

        // References to data owned by the active node class and needed by us
        config_file_t&                m_device_identity;
        file_storage_t<filesystem_t>& m_file_storage;
        types::sha256_salt_t&         m_packet_id_salt;

        dedupe::cache_t<system_t, config::DEDUPE_CACHE_SIZE>&   m_cache;
        node_timer_t<mutex_t, timers_t, transport_t, true>&     m_node_timer;
        config_t<transport_t, filesystem_t, timers_t, mutex_t>& m_config;

        uint32_t& m_debug_counter;

        // Initiator handshake packets rate limit
        rate_limit_t<system_t, config::MAX_PEERS_TO_RATE_LIMIT> m_rate_limit{};

        // The states a session can be in with a peer
        enum class state_t : uint8_t {
            NONE = 0,
            PENDING,
            ESTABLISHED,
        };

        // The X25519 key pair used in a handshake
        struct x25519_keys_t {
            types::x25519_key_t private_key{};
            types::x25519_key_t public_key{};
        };

        // The AES-CCM keys and IVs used after a session has been established
        struct aes_keys_t {
            types::aes_nonce_t send_iv{};
            types::aes_key_t   send_key{};
            types::aes_nonce_t receive_iv{};
            types::aes_key_t   receive_key{};
        };

        // The session state determines which is active
        using session_keys_t = std::variant<x25519_keys_t, aes_keys_t>;

        // Regular session data
        struct normal_session_t {
            // State of this session
            state_t state{};
            // Whether we initiated the session
            bool is_initiator{};
            // Session keys (AES or X25519)
            session_keys_t keys{};
            // Our 32 bit send counter
            uint32_t send_counter{};
            // Highest send counter value received from a peer
            uint32_t peer_send_counter{};
            // Time of last valid activity
            tick_type_t timestamp{};
            // Our 64 bit sliding window
            uint64_t sliding_window{};
            // Value of our handshake counter when and if we initiated a session
            uint64_t starting_handshake_counter{};
        };

        // A tentative session before being promoted to an established session
        struct tentative_session_t {
            // Whether the session has a tentative session
            bool is_valid{};
            // Session keys
            session_keys_t keys{};
            // Highest send counter value received from a peer
            uint32_t peer_send_counter{};
            // Our 64 bit sliding window
            uint64_t sliding_window{};
            // Time the handshake response was sent. Used for the handshake timeout
            tick_type_t timestamp{};
            // NOTE: A tentative session already implies the state is pending and
            // we are not the initiator; so we don't need extra state for that
        };

        // Messages waiting to be confirmed by a peer
        struct pending_message_t {
            bool                  is_used{};
            types::aes_auth_tag_t auth_tag{};
            tick_type_t           time_of_send{};
        };

        // A sealed message ack which still has copies to be transmitted.
        // A slot with no copies left is free
        struct pending_ack_t {
            std::array<uint8_t, constants::MESSAGE_ACK_FULL_PACKET_SIZE> packet{};
            uint32_t                                                     copies_left{};
            // The next copy is due this long after the last one was transmitted
            uint32_t    delay_ms{};
            tick_type_t time_of_last_send{};
        };

        // The session and slot (normal or tentative) which accepted a received packet
        struct unsealed_by_t {
            types::sid_t sid{};
            bool         is_tentative{};
        };

        using pending_messages_t = std::array<pending_message_t, config::MAX_MESSAGES_SEND_ALLOWED>;

        // Complete data needed for a session
        struct session_data_t {
            // ID of the node we have this session with
            types::node_id_t peer_id{};

            // The timer used by this session
            std::optional<timer_handle_t> timer{};

            // Table of pending sent messages (waiting for an ACK), its auth tag
            // and which slots have been used. Indexed using the message ID
            pending_messages_t pending_sent_messages{};

            // Message acks with copies still waiting to be transmitted
            std::array<pending_ack_t, config::MAX_MESSAGES_SEND_ALLOWED> pending_acks{};

            // Session data for normal and tentative sessions
            normal_session_t    normal{};
            tentative_session_t tentative{};
        };

        // Table of sessions. Indexed with the session ID
        std::array<session_data_t, config::MAX_ACTIVE_SESSIONS> m_sessions{};

        // Returns the session ID to a session with the given peer.
        // Returns std::nullopt if no session with the peer
        [[nodiscard]] std::optional<types::sid_t> get_peer_session_id(const types::node_id_t& peer) const {
            for (types::sid_t sid = 0; sid < config::MAX_ACTIVE_SESSIONS; sid++) {
                if ((m_sessions[sid].normal.state != state_t::NONE) && (peer == m_sessions[sid].peer_id)) {
                    return sid;
                }
            }
            return std::nullopt;
        }

        // Searches for any available session slot. If none, evicts
        // the session with the oldest event and get its session ID
        [[nodiscard]] types::sid_t get_new_session_id() {
            types::sid_t oldest_sid = 0;
            const auto   now_ms     = system_t::now_ms();
            // Scan for the first free session slot and get its ID
            for (types::sid_t sid = 0; sid < config::MAX_ACTIVE_SESSIONS; sid++) {
                if (m_sessions[sid].normal.state == state_t::NONE) {
                    return sid;
                }
                if ((now_ms - m_sessions[sid].normal.timestamp) > (now_ms - m_sessions[oldest_sid].normal.timestamp)) {
                    oldest_sid = sid;
                }
            }
            // No free slots. Evict the oldest session and use it as the new session ID
            (void)close(m_sessions[oldest_sid].peer_id, types::close_reason_t::EVICTED_FOR_SPACE);
            return oldest_sid;
        }

        // Derive a packet's ID, add to the dedupe cache and transmit the packet
        void transmit_packet(std::span<const uint8_t> packet) {
            m_cache.insert_packet(utils::get_packet_id<sha256_t>(packet, m_packet_id_salt));
            m_config.transport.transmit(packet);
        }

        // Derive the node ID of a peer from their Ed25519 public key
        [[nodiscard]] static types::node_id_t get_node_id(const types::ed25519_key_t& ed25519_pub_key) {
            // Get the SHA256 of the Ed25519 public key
            types::sha256_digest_t digest{};
            sha256_t::hash(ed25519_pub_key, {}, digest);

            // The device's node ID is the first couple of bytes of the SHA256 of the Ed25519 public key
            types::node_id_t derived_peer_node_id;
            std::ranges::copy_n(digest.data(), derived_peer_node_id.size(), derived_peer_node_id.data());

            return derived_peer_node_id;
        }

        // Xor the send counter into the session IV for that direction
        [[nodiscard]] static types::aes_nonce_t build_nonce(types::aes_nonce_t session_iv, uint32_t send_counter) {
            session_iv[8] ^= static_cast<uint8_t>(send_counter);
            session_iv[9] ^= static_cast<uint8_t>(send_counter >> 8);
            session_iv[10] ^= static_cast<uint8_t>(send_counter >> 16);
            session_iv[11] ^= static_cast<uint8_t>(send_counter >> 24);
            return session_iv;
        }

        // Validate a received handshake initiation packet
        [[nodiscard]] bool validate_handshake_initiate_packet(const contact_slot_t&    peer,
                                                              std::span<const uint8_t> packet) {
            const auto* header = packet::get_header_of(packet);
            const auto* body   = packet::get_handshake_body(packet);

            // Rate limit the handshake packet. Determine whether we've seen a
            // handshake initiation packet from this same peer within an interval
            if (m_rate_limit.is_node_id_to_be_ignored(peer.node_id)) {
                m_debug_counter++;
                return false;
            }

            // Check that the received handshake is greater than the one we have saved for this peer
            if (body->handshake_counter <= peer.handshake_counter) {
                m_debug_counter++;
                return false;
            }

            // Check that the derived node ID of the peer matches what we have stored
            if (get_node_id(body->ed25519_pub_key) != peer.node_id) {
                m_debug_counter++;
                return false;
            }

            // Construct the signature data for verification
            const types::signed_initiator_data_t signed_initiator_data = {
                .frame_byte                  = header->frame_byte,
                .initiator_id                = peer.node_id,
                .responder_id                = m_device_identity.node_id,
                .initiator_handshake_counter = body->handshake_counter,
                .initiator_x25519_pub_key    = body->x25519_pub_key,
            };

            // Validate the received signature of the peer
            if (!ed25519_t::verify_signature(
                    body->ed25519_pub_key, utils::get_byte_span(signed_initiator_data), body->ed25519_signature)) {
                m_debug_counter++;
                return false;
            }

            return true;
        }

        // Builds and transmits a handshake initiation packet
        void send_handshake_initiation_packet(const types::node_id_t& peer) {
            // Get a new session ID to use for this peer
            const types::sid_t sid     = get_new_session_id();
            session_data_t&    session = m_sessions[sid];

            // Save the peer and set our status
            session.peer_id             = peer;
            session.normal.is_initiator = true;
            session.normal.send_counter = constants::SEND_COUNTER_STARTING_VALUE;

            // Generate our X25519 key pair
            x25519_keys_t x25519;
            x25519_t::generate_keys(x25519.public_key, x25519.private_key);

            // Get the data to be signed with our Ed25519 keys
            const types::signed_initiator_data_t signed_data = {
                .frame_byte                  = constants::HANDSHAKE_INITIATE_PACKET_FRAME_BYTE,
                .initiator_id                = m_device_identity.node_id,
                .responder_id                = peer,
                .initiator_handshake_counter = m_device_identity.handshake_counter,
                .initiator_x25519_pub_key    = x25519.public_key,
            };

            // Generate our Ed25519 signature
            types::ed25519_signature_t ed25519_signature;
            ed25519_t::generate_signature(
                m_device_identity.ed25519_seed, utils::get_byte_span(signed_data), ed25519_signature);

            // Type for the full handshake packet
            struct [[__gnu__::__packed__]] handshake_packet_t {
                packet::header_t    header{};
                packet::handshake_t body{};
            };
            static_assert(sizeof(handshake_packet_t) == constants::HANDSHAKE_FULL_PACKET_SIZE);

            // Build the handshake initiation packet
            const handshake_packet_t handshake_packet = {
                .header =
                    {
                        .hop_count        = (config::STARTING_HOP_COUNT << constants::HOP_COUNT_BIT_POS),
                        .frame_byte       = constants::HANDSHAKE_INITIATE_PACKET_FRAME_BYTE,
                        .sender_id_prefix = file_storage_t<filesystem_t>::get_prefix(m_device_identity.node_id),
                        .target_id_prefix = file_storage_t<filesystem_t>::get_prefix(peer),
                    },
                .body =
                    {
                        .handshake_counter = m_device_identity.handshake_counter,
                        .x25519_pub_key    = x25519.public_key,
                        .ed25519_signature = ed25519_signature,
                        .ed25519_pub_key   = m_device_identity.ed25519_pub_key,
                    },
            };

            // Update our timestamp, save our X25519 keys and move our state to pending
            session.normal.timestamp = system_t::now_ms();
            session.normal.keys      = x25519;
            session.normal.state     = state_t::PENDING;

            // Our handshake counter value used to create the signature. It is used because
            // by the time we receive a response from our peer, the value of the handshake
            // counter could have drifted. It is only needed/used when initiating.
            session.normal.starting_handshake_counter = m_device_identity.handshake_counter;

            // Erase the X25519 keys
            system_t::secure_memset(utils::get_byte_span(x25519));

            // Increment and save our handshake counter before transmission
            m_device_identity.handshake_counter++;
            m_config.filesystem.write(types::file_t::CONFIG,
                                      {
                                          reinterpret_cast<const uint8_t*>(&m_device_identity.handshake_counter),
                                          sizeof(m_device_identity.handshake_counter),
                                      },
                                      offsetof(config_file_t, handshake_counter));

            // Transmit the handshake packet
            transmit_packet(utils::get_byte_span(handshake_packet));

            // Reschedule the timer since a timestamp (message time of send) was updated
            reschedule(sid);
        }

        // Builds and transmits a handshake response packet
        [[nodiscard]] bool send_handshake_response_packet(const types::node_id_t&     peer,
                                                          std::span<const uint8_t>    packet,
                                                          std::optional<types::sid_t> sid,
                                                          bool                        replace_old_session = false) {
            const auto* body = packet::get_handshake_body(packet);

            // Generate our X25519 key pair and derive the shared secret
            x25519_keys_t       x25519;
            types::x25519_key_t shared_secret;
            x25519_t::generate_keys(x25519.public_key, x25519.private_key);

            if (!x25519_t::get_shared_secret(body->x25519_pub_key, x25519.private_key, shared_secret)) {
                // Invalid output from the keys
                system_t::secure_memset(utils::get_byte_span(x25519));
                system_t::secure_memset(utils::get_byte_span(shared_secret));
                return false;
            }

            // Craft our handshake response packet and transmit to our peer
            // Get the data to be signed with our Ed25519 keys
            const types::signed_responder_data_t signed_responder_data = {
                .frame_byte                  = constants::HANDSHAKE_RESPONSE_PACKET_FRAME_BYTE,
                .initiator_id                = peer,
                .responder_id                = m_device_identity.node_id,
                .initiator_handshake_counter = body->handshake_counter,
                .responder_handshake_counter = m_device_identity.handshake_counter,
                .initiator_x25519_pub_key    = body->x25519_pub_key,
                .responder_x25519_pub_key    = x25519.public_key,
            };

            // Generate our Ed25519 signature
            types::ed25519_signature_t ed25519_signature;
            ed25519_t::generate_signature(
                m_device_identity.ed25519_seed, utils::get_byte_span(signed_responder_data), ed25519_signature);

            // Type for the full handshake packet
            struct [[__gnu__::__packed__]] handshake_packet_t {
                packet::header_t    header{};
                packet::handshake_t body{};
            };
            static_assert(sizeof(handshake_packet_t) == constants::HANDSHAKE_FULL_PACKET_SIZE);

            // Derive our session keys and IVs since we now have the shared secret
            const types::hkdf_info_t hkdf_info = {
                .info_string              = constants::BRIDGEHOP_HKDF_INFO_STR_ARRAY,
                .initiator_id             = peer,
                .responder_id             = m_device_identity.node_id,
                .initiator_x25519_pub_key = body->x25519_pub_key,
                .responder_x25519_pub_key = x25519.public_key,
            };
            const types::hkdf_salt_t hkdf_salt = {
                .initiator_handshake_counter = body->handshake_counter,
                .responder_handshake_counter = m_device_identity.handshake_counter,
            };

            // Get the HKDF output
            types::hkdf_output_t output;
            sha256_t::hkdf(shared_secret, hkdf_info, hkdf_salt, output);

            // Check if we already have an existing session with this peer
            bool is_new_session = false;
            if (sid == std::nullopt) {
                // Get a free session slot and save this new session
                sid            = get_new_session_id();
                is_new_session = true;
            }

            // Save the newly derived AES keys and IV to the tentative session slot
            // Overwrite any tentative session that may have existed before
            auto& session                       = m_sessions[sid.value()];
            session.peer_id                     = peer;
            session.tentative.is_valid          = true;
            session.tentative.peer_send_counter = 0;
            session.tentative.sliding_window    = constants::SLIDING_WINDOW_STARTING_VALUE;
            session.tentative.timestamp         = system_t::now_ms();
            session.tentative.keys              = aes_keys_t{
                .send_iv     = output.r2i_iv,
                .send_key    = output.r2i_key,
                .receive_iv  = output.i2r_iv,
                .receive_key = output.i2r_key,
            };
            if (is_new_session || replace_old_session) {
                session.normal.state             = state_t::PENDING;
                session.normal.is_initiator      = false;
                session.normal.keys              = {};
                session.normal.send_counter      = constants::SEND_COUNTER_STARTING_VALUE;
                session.normal.sliding_window    = constants::SLIDING_WINDOW_STARTING_VALUE;
                session.normal.peer_send_counter = 0;
                session.normal.timestamp         = system_t::now_ms();
            }

            // Erase our local secrets after deriving the AES session keys
            system_t::secure_memset(utils::get_byte_span(output));
            system_t::secure_memset(utils::get_byte_span(shared_secret));

            // Update the rate limit table with this peer
            m_rate_limit.add_node_id(peer);

            // Build the handshake response packet
            const handshake_packet_t handshake_packet = {
                .header =
                    {
                        .hop_count        = (config::STARTING_HOP_COUNT << constants::HOP_COUNT_BIT_POS),
                        .frame_byte       = constants::HANDSHAKE_RESPONSE_PACKET_FRAME_BYTE,
                        .sender_id_prefix = file_storage_t<filesystem_t>::get_prefix(m_device_identity.node_id),
                        .target_id_prefix = file_storage_t<filesystem_t>::get_prefix(peer),
                    },
                .body =
                    {
                        .handshake_counter = m_device_identity.handshake_counter,
                        .x25519_pub_key    = x25519.public_key,
                        .ed25519_signature = ed25519_signature,
                        .ed25519_pub_key   = m_device_identity.ed25519_pub_key,
                    },
            };

            // Erase our X25519 secrets
            system_t::secure_memset(utils::get_byte_span(x25519));

            // Increment and save our handshake counter to our config file before transmission
            m_device_identity.handshake_counter++;
            m_config.filesystem.write(types::file_t::CONFIG,
                                      {
                                          reinterpret_cast<const uint8_t*>(&m_device_identity.handshake_counter),
                                          sizeof(m_device_identity.handshake_counter),
                                      },
                                      offsetof(config_file_t, handshake_counter));

            // Save the new handshake counter received for this peer to our contacts file before transmission
            (void)m_file_storage.update_peer_handshake_counter(peer, body->handshake_counter);

            // Transmit the handshake packet
            transmit_packet(utils::get_byte_span(handshake_packet));

            // Start the handshake timeout for the first data packet
            reschedule(sid.value());

            return true;
        }

        // Builds and transmits a close packet
        void send_close_packet(types::sid_t sid, types::close_reason_t reason) {
            session_data_t& session = m_sessions[sid];

            // Build the AAD for this transmission
            const types::aes_aad_data_t aad = {
                .frame_byte   = constants::SESSION_CLOSE_PACKET_FRAME_BYTE,
                .sender_id    = m_device_identity.node_id,
                .target_id    = session.peer_id,
                .send_counter = session.normal.send_counter,
            };

            // Encrypt the close reason and form the auth tag
            types::aes_auth_tag_t auth_tag         = {};
            types::close_reason_t encrypted_reason = {};

            aes_128_ccm_t::encrypt(
                std::get<aes_keys_t>(session.normal.keys).send_key,
                build_nonce(std::get<aes_keys_t>(session.normal.keys).send_iv, session.normal.send_counter),
                aad,
                auth_tag,
                utils::get_byte_span(reason),
                utils::get_byte_span(encrypted_reason));

            // Type for the full close packet
            struct [[__gnu__::__packed__]] close_packet_t {
                packet::header_t header{};
                packet::close_t  body{};
            };
            static_assert(sizeof(close_packet_t) == constants::CLOSE_FULL_PACKET_SIZE);

            // Build the close packet
            const close_packet_t close_packet = {
                .header =
                    {
                        .hop_count        = (config::STARTING_HOP_COUNT << constants::HOP_COUNT_BIT_POS),
                        .frame_byte       = constants::SESSION_CLOSE_PACKET_FRAME_BYTE,
                        .sender_id_prefix = file_storage_t<filesystem_t>::get_prefix(m_device_identity.node_id),
                        .target_id_prefix = file_storage_t<filesystem_t>::get_prefix(session.peer_id),
                    },
                .body =
                    {
                        .send_counter = session.normal.send_counter,
                        .auth_tag     = auth_tag,
                        .reason       = encrypted_reason,
                    },
            };

            // No need to increment the send counter since the session is getting erased

            // Transmit the close packet
            transmit_packet(utils::get_byte_span(close_packet));
        }

        // Reports all pending messages as failed, erases the session state and calls the event sink
        void on_session_close(types::sid_t sid, types::close_reason_t close_reason, bool is_pending_session) {
            // Save used state locally since the session is going to be erased
            const auto peer_id = m_sessions[sid].peer_id;
            const auto pending = m_sessions[sid].pending_sent_messages;

            // Stop any running timers and erase all state about this session
            m_node_timer.end_session_timer(sid);
            system_t::secure_memset(utils::get_byte_span(m_sessions[sid]));

            // Report all messages waiting for confirmation as failed
            report_failed_messages(peer_id, pending);

            // Inform the user through the sink that the session has been closed
            if (is_pending_session) {
                m_config.event_sink(m_config.arg, event_t::SESSION_FAILED_TO_OPEN, types::node_id_t{peer_id});
            } else {
                m_config.event_sink(m_config.arg, event_t::SESSION_CLOSED, session_close_t{peer_id, close_reason});
            }
        }

        // Report all messages which were still waiting for confirmation as failed
        void report_failed_messages(const types::node_id_t& peer_id, const pending_messages_t& pending) {
            for (types::msg_id_t i = 0; i < config::MAX_MESSAGES_SEND_ALLOWED; i++) {
                if (pending[i].is_used) {
                    // Inform the user through the sink that this pending message has failed to be confirmed
                    m_config.event_sink(m_config.arg, event_t::MESSAGE_SEND_FAILED, msg_send_event_t{peer_id, i});
                }
            }
        }

        // Closes the established session but keeps any tentative session with the same peer,
        // which is independent of it and can still be promoted
        void drop_normal_session(types::sid_t sid, types::close_reason_t reason) {
            session_data_t& session = m_sessions[sid];
            if (!session.tentative.is_valid) {
                on_session_close(sid, reason, false);
                return;
            }

            const auto peer_id = session.peer_id;
            const auto pending = session.pending_sent_messages;

            system_t::secure_memset(utils::get_byte_span(session.normal));
            system_t::secure_memset(utils::get_byte_span(session.pending_sent_messages));
            system_t::secure_memset(utils::get_byte_span(session.pending_acks));
            session.normal.state     = state_t::PENDING;
            session.normal.timestamp = session.tentative.timestamp;

            report_failed_messages(peer_id, pending);
            m_config.event_sink(m_config.arg, event_t::SESSION_CLOSED, session_close_t{peer_id, reason});
        }

        // Drops a tentative session which did not complete. Returns true if the slot still
        // holds an established session, false if there was nothing else and it got erased
        bool drop_tentative_session(types::sid_t sid) {
            session_data_t& session = m_sessions[sid];
            if (session.normal.state != state_t::ESTABLISHED) {
                on_session_close(sid, types::close_reason_t::OTHER, true);
                return false;
            }

            const auto peer_id = session.peer_id;
            system_t::secure_memset(utils::get_byte_span(session.tentative));
            m_config.event_sink(m_config.arg, event_t::SESSION_FAILED_TO_OPEN, types::node_id_t{peer_id});
            return true;
        }

        // Swaps the tentative session in as the established session
        void promote_tentative_session(types::sid_t sid) {
            session_data_t& session = m_sessions[sid];

            const auto peer_id = session.peer_id;
            const auto pending = session.pending_sent_messages;

            normal_session_t promoted = {
                .state             = state_t::ESTABLISHED,
                .is_initiator      = false,
                .keys              = session.tentative.keys,
                .send_counter      = constants::SEND_COUNTER_STARTING_VALUE,
                .peer_send_counter = session.tentative.peer_send_counter,
                .timestamp         = system_t::now_ms(),
                .sliding_window    = session.tentative.sliding_window,
            };

            // Erase the old session along with its unsent ack copies
            system_t::secure_memset(utils::get_byte_span(session.normal));
            system_t::secure_memset(utils::get_byte_span(session.tentative));
            system_t::secure_memset(utils::get_byte_span(session.pending_sent_messages));
            system_t::secure_memset(utils::get_byte_span(session.pending_acks));
            session.normal = promoted;
            system_t::secure_memset(utils::get_byte_span(promoted));

            report_failed_messages(peer_id, pending);
            m_config.event_sink(m_config.arg, event_t::SESSION_OPENED, types::node_id_t{peer_id});
        }

        // Checks a counter against the receive window, then the tag. The window
        // is only updated if both pass (spec 7.3)
        [[nodiscard]] static bool unseal_with(const aes_keys_t&            keys,
                                              uint32_t&                    highest,
                                              uint64_t&                    bitmap,
                                              const types::aes_aad_data_t& aad,
                                              const types::aes_auth_tag_t& auth_tag,
                                              std::span<const uint8_t>     ciphertext,
                                              std::span<uint8_t>           plaintext) {
            const uint32_t counter = aad.send_counter;
            if (counter <= highest) {
                const uint32_t age = highest - counter;
                if ((age >= constants::SLIDING_WINDOW_SIZE_BITS) || (((bitmap >> age) & 1U) != 0)) {
                    // Too old or already seen
                    return false;
                }
            }

            if (!aes_128_ccm_t::decrypt(
                    keys.receive_key, build_nonce(keys.receive_iv, counter), aad, auth_tag, plaintext, ciphertext)) {
                return false;
            }

            if (counter > highest) {
                const uint32_t shift = counter - highest;
                bitmap               = (shift >= constants::SLIDING_WINDOW_SIZE_BITS) ? 0 : (bitmap << shift);
                bitmap |= 1U;
                highest = counter;
            } else {
                bitmap |= (uint64_t{1} << (highest - counter));
            }
            return true;
        }

        // Finds the session which accepts a data, message ack or close packet. The
        // established session is tried first, then the tentative one (spec 7.4)
        [[nodiscard]] std::optional<unsealed_by_t> unseal_packet(const packet::header_t&      header,
                                                                 uint32_t                     counter,
                                                                 const types::aes_auth_tag_t& auth_tag,
                                                                 std::span<const uint8_t>     ciphertext,
                                                                 std::span<uint8_t>           plaintext) {
            for (types::sid_t sid = 0; sid < config::MAX_ACTIVE_SESSIONS; sid++) {
                session_data_t& session = m_sessions[sid];
                if ((session.normal.state == state_t::NONE) ||
                    (file_storage_t<filesystem_t>::get_prefix(session.peer_id) != header.sender_id_prefix)) {
                    continue;
                }

                const types::aes_aad_data_t aad = {
                    .frame_byte   = header.frame_byte,
                    .sender_id    = session.peer_id,
                    .target_id    = m_device_identity.node_id,
                    .send_counter = counter,
                };

                if ((session.normal.state == state_t::ESTABLISHED) &&
                    unseal_with(std::get<aes_keys_t>(session.normal.keys),
                                session.normal.peer_send_counter,
                                session.normal.sliding_window,
                                aad,
                                auth_tag,
                                ciphertext,
                                plaintext)) {
                    return unsealed_by_t{sid, false};
                }

                if (session.tentative.is_valid && unseal_with(std::get<aes_keys_t>(session.tentative.keys),
                                                              session.tentative.peer_send_counter,
                                                              session.tentative.sliding_window,
                                                              aad,
                                                              auth_tag,
                                                              ciphertext,
                                                              plaintext)) {
                    return unsealed_by_t{sid, true};
                }
            }
            return std::nullopt;
        }

        // Returns a random delay between two copies of a message ack
        [[nodiscard]] static uint32_t get_ack_copy_delay() {
            uint32_t random = 0;
            rng_t::get(utils::get_byte_span(random));

            constexpr uint32_t span =
                config::MESSAGE_ACK_PACKET_COPIES_DELAY_MAX_MS - config::MESSAGE_ACK_PACKET_COPIES_DELAY_MIN_MS + 1;
            return config::MESSAGE_ACK_PACKET_COPIES_DELAY_MIN_MS +
                   static_cast<uint32_t>((static_cast<uint64_t>(random) * span) >> 32);
        }

        // Seals a message ack, transmits the first copy and stores it for the rest
        void send_message_ack(types::sid_t sid, const types::aes_auth_tag_t& message_auth_tag) {
            session_data_t& session = m_sessions[sid];
            const auto&     keys    = std::get<aes_keys_t>(session.normal.keys);

            const types::aes_aad_data_t aad = {
                .frame_byte   = constants::MESSAGE_ACK_PACKET_FRAME_BYTE,
                .sender_id    = m_device_identity.node_id,
                .target_id    = session.peer_id,
                .send_counter = session.normal.send_counter,
            };

            // Type for the full message ack packet
            struct [[__gnu__::__packed__]] message_ack_packet_t {
                packet::header_t      header{};
                packet::message_ack_t body{};
            };
            static_assert(sizeof(message_ack_packet_t) == constants::MESSAGE_ACK_FULL_PACKET_SIZE);

            // Build the message ack packet
            message_ack_packet_t ack_packet = {
                .header =
                    {
                        .hop_count        = (config::STARTING_HOP_COUNT << constants::HOP_COUNT_BIT_POS),
                        .frame_byte       = constants::MESSAGE_ACK_PACKET_FRAME_BYTE,
                        .sender_id_prefix = file_storage_t<filesystem_t>::get_prefix(m_device_identity.node_id),
                        .target_id_prefix = file_storage_t<filesystem_t>::get_prefix(session.peer_id),
                    },
                .body =
                    {
                        .send_counter     = session.normal.send_counter,
                        .auth_tag         = {},
                        .message_auth_tag = {},
                    },
            };

            // Encrypt the tag of the message being confirmed and form the auth tag
            aes_128_ccm_t::encrypt(keys.send_key,
                                   build_nonce(keys.send_iv, session.normal.send_counter),
                                   aad,
                                   ack_packet.body.auth_tag,
                                   message_auth_tag,
                                   ack_packet.body.message_auth_tag);

            // All copies are the same sealed packet, so they use one counter value
            session.normal.send_counter++;

            transmit_packet(utils::get_byte_span(ack_packet));

            if constexpr (config::NUM_OF_MESSAGE_ACK_PACKET_COPIES > 1) {
                // Use a free slot. If none, reuse the one with the fewest copies left
                auto& slot = *std::ranges::min_element(session.pending_acks, {}, &pending_ack_t::copies_left);

                std::ranges::copy(utils::get_byte_span(ack_packet), slot.packet.begin());
                slot.copies_left       = config::NUM_OF_MESSAGE_ACK_PACKET_COPIES - 1;
                slot.delay_ms          = get_ack_copy_delay();
                slot.time_of_last_send = system_t::now_ms();
            }
        }

        // Handlers for the different packet types
        [[nodiscard]] bool handler_handshake_initiate(std::span<const uint8_t> packet) {
            const auto* header = packet::get_header_of(packet);

            // Get the number of contacts we have saved that match the prefix of the sender
            const uint32_t num_prefixes = m_file_storage.get_num_contacts_matching_prefix(header->sender_id_prefix);

            // Iterate the contacts matching the prefix
            for (uint32_t i = 0; i < num_prefixes; i++) {
                // Get the full node ID for the given prefix
                const auto contact = m_file_storage.get_full_id_from_prefix(header->sender_id_prefix, i);
                if (contact == std::nullopt) {
                    // Should be unreachable
                    std::unreachable();
                    continue;
                }

                // Rate limit, check handshake counter, public Ed25519 key and verify signature received
                const auto& peer = contact.value();
                if (!validate_handshake_initiate_packet(peer, packet)) {
                    continue;
                }

                // Check if we have any existing session with this peer
                const auto session_id = get_peer_session_id(peer.node_id);
                if (session_id == std::nullopt) {
                    // This is a handshake request for a new session from a node we don't have any previous session with
                    // Generate our X25519 secret, get the HKDF output and our AES keys and transmit the handshake response
                    if (!send_handshake_response_packet(peer.node_id, packet, std::nullopt)) {
                        continue;
                    }
                    return true;
                }

                // We have an existing session (pending or established) with this peer
                const auto& session = m_sessions[session_id.value()];
                switch (session.normal.state) {
                    case state_t::NONE:
                        // Already handled above. Unreachable
                        std::unreachable();
                        break;

                    case state_t::PENDING:
                        if (session.normal.is_initiator) {
                            // Peer sent a handshake initiation to us when we already sent ours to them
                            // Handshake clash. We need the tiebreak to proceed
                            const int ret = std::memcmp(m_device_identity.node_id.data(),
                                                        peer.node_id.data(),
                                                        m_device_identity.node_id.size());
                            if (ret > 0) {
                                // Our ID is higher. We have to build and send a response packet to our peer
                                // and replace our old pending initiator session since we lost the tiebreak
                                if (!send_handshake_response_packet(peer.node_id, packet, session_id, true)) {
                                    continue;
                                }
                            } else {
                                // Our ID is lower. We ignore this initiation request
                                // and they have to send a response packet to us.
                                // Just update the rate limit with this peer
                                m_rate_limit.add_node_id(peer.node_id);
                            }
                        } else {
                            // Peer wants to replace a pending session with us
                            if (!send_handshake_response_packet(peer.node_id, packet, session_id)) {
                                continue;
                            }
                        }
                        break;

                    case state_t::ESTABLISHED:
                        // Peer wants to replace an already established session with us
                        if (!send_handshake_response_packet(peer.node_id, packet, session_id)) {
                            continue;
                        }
                        break;
                }
                return true;
            }

            // All contacts matching the sender prefix fail all checks. Relay packet
            return false;
        }

        [[nodiscard]] bool handler_handshake_response(std::span<const uint8_t> packet) {
            const auto* header = packet::get_header_of(packet);
            const auto* body   = packet::get_handshake_body(packet);

            // Get the number of contacts we have saved that match the prefix of the sender
            const uint32_t num_prefixes = m_file_storage.get_num_contacts_matching_prefix(header->sender_id_prefix);

            // Iterate the contacts matching the prefix
            for (uint32_t i = 0; i < num_prefixes; i++) {
                // Get the full node ID for the given prefix
                const auto contact = m_file_storage.get_full_id_from_prefix(header->sender_id_prefix, i);
                if (contact == std::nullopt) {
                    // Should be unreachable
                    std::unreachable();
                    continue;
                }

                // Handshake response packets are only valid to us from a given peer if we
                // initiated a handshake and are in the pending state. The packet should be
                // rejected without being processed at all if we are not in the right state.
                // This also means we must have an existing session beforehand
                const auto& peer       = contact.value();
                const auto  session_id = get_peer_session_id(peer.node_id);
                if (session_id == std::nullopt) {
                    continue;
                }

                // Check our state and initiator status
                auto& session = m_sessions[session_id.value()];
                if ((session.normal.state != state_t::PENDING) || !session.normal.is_initiator) {
                    continue;
                }

                // This handshake response packet arrives in the right state to us.
                // We are free to proceed to validate the handshake response packet

                // Check that the received handshake is greater than the one we have saved for this peer
                if (body->handshake_counter <= peer.handshake_counter) {
                    m_debug_counter++;
                    continue;
                }

                // Check that the derived node ID of the peer matches what we have stored
                if (get_node_id(body->ed25519_pub_key) != peer.node_id) {
                    m_debug_counter++;
                    continue;
                }

                // Construct the signature data for verification
                const types::signed_responder_data_t signed_responder_data = {
                    .frame_byte                  = constants::HANDSHAKE_RESPONSE_PACKET_FRAME_BYTE,
                    .initiator_id                = m_device_identity.node_id,
                    .responder_id                = peer.node_id,
                    .initiator_handshake_counter = session.normal.starting_handshake_counter,
                    .responder_handshake_counter = body->handshake_counter,
                    .initiator_x25519_pub_key    = std::get<x25519_keys_t>(session.normal.keys).public_key,
                    .responder_x25519_pub_key    = body->x25519_pub_key,
                };

                // Validate the received signature of the peer
                if (!ed25519_t::verify_signature(
                        body->ed25519_pub_key, utils::get_byte_span(signed_responder_data), body->ed25519_signature)) {
                    m_debug_counter++;
                    continue;
                }

                // Derive our AES keys and IV since we can now get the shared secret
                // Generate our X25519 key pair and derive the shared secret
                types::x25519_key_t shared_secret;
                if (!x25519_t::get_shared_secret(body->x25519_pub_key,
                                                 std::get<x25519_keys_t>(session.normal.keys).private_key,
                                                 shared_secret)) {
                    // Invalid output from the keys
                    m_debug_counter++;
                    continue;
                }

                // Derive our session keys and IVs since we now have the shared secret
                const types::hkdf_info_t hkdf_info = {
                    .info_string              = constants::BRIDGEHOP_HKDF_INFO_STR_ARRAY,
                    .initiator_id             = m_device_identity.node_id,
                    .responder_id             = peer.node_id,
                    .initiator_x25519_pub_key = std::get<x25519_keys_t>(session.normal.keys).public_key,
                    .responder_x25519_pub_key = body->x25519_pub_key,
                };
                const types::hkdf_salt_t hkdf_salt = {
                    .initiator_handshake_counter = session.normal.starting_handshake_counter,
                    .responder_handshake_counter = body->handshake_counter,
                };

                // Get the HKDF output
                types::hkdf_output_t output;
                sha256_t::hkdf(shared_secret, hkdf_info, hkdf_salt, output);

                // Erase the X25519 keys and shared secret before proceeding
                system_t::secure_memset(utils::get_byte_span(session.normal.keys));
                system_t::secure_memset(utils::get_byte_span(shared_secret));

                // Save the newly derived AES keys and IV to the normal session slot
                // Erase any tentative session that may have existed before
                session.tentative.is_valid    = false;
                session.tentative.keys        = {};
                session.normal.state          = state_t::ESTABLISHED;
                session.normal.is_initiator   = true;
                session.normal.send_counter   = constants::SEND_COUNTER_STARTING_VALUE;
                session.normal.sliding_window = constants::SLIDING_WINDOW_STARTING_VALUE;
                session.normal.timestamp      = system_t::now_ms();
                session.normal.keys           = aes_keys_t{
                    .send_iv     = output.i2r_iv,
                    .send_key    = output.i2r_key,
                    .receive_iv  = output.r2i_iv,
                    .receive_key = output.r2i_key,
                };
                session.normal.peer_send_counter = 0;

                // Erase our local secrets after deriving the session AES keys and IVs
                system_t::secure_memset(utils::get_byte_span(output));

                // Save the new handshake counter received for this peer to our contacts file before transmission
                (void)m_file_storage.update_peer_handshake_counter(peer.node_id, body->handshake_counter);

                // Replace the handshake timeout with the idle timeout
                reschedule(session_id.value());

                // Inform the user through the sink that a session has been established with a peer
                m_config.event_sink(m_config.arg, event_t::SESSION_OPENED, types::node_id_t{peer.node_id});

                return true;
            }

            // All contacts matching the sender prefix fail all checks. Relay packet
            return false;
        }

        [[nodiscard]] bool handler_message_data(std::span<const uint8_t> packet) {
            const auto* header     = packet::get_header_of(packet);
            const auto* body       = packet::get_message_body(packet);
            const auto  ciphertext = packet::get_message_ciphertext(packet);

            std::array<uint8_t, config::MAX_MESSAGE_SIZE_BYTES> buffer{};
            const auto message = std::span<uint8_t>{buffer}.first(ciphertext.size());

            const auto unsealed = unseal_packet(*header, body->send_counter, body->auth_tag, ciphertext, message);
            if (!unsealed) {
                system_t::secure_memset(utils::get_byte_span(buffer));
                m_debug_counter++;
                return false;
            }

            const types::sid_t sid     = unsealed->sid;
            session_data_t&    session = m_sessions[sid];

            // The first data packet under the new keys establishes a tentative session
            if (unsealed->is_tentative) {
                promote_tentative_session(sid);
            }
            session.normal.timestamp = system_t::now_ms();

            // Inform the user through the sink that we have received a message
            m_config.event_sink(m_config.arg,
                                event_t::MESSAGE_RECEIVED,
                                msg_recv_data_t{session.peer_id, std::span<const uint8_t>{message}});
            system_t::secure_memset(utils::get_byte_span(buffer));

            send_message_ack(sid, body->auth_tag);
            reschedule(sid);

            return true;
        }

        [[nodiscard]] bool handler_message_ack(std::span<const uint8_t> packet) {
            const auto* header = packet::get_header_of(packet);
            const auto* body   = packet::get_message_ack_body(packet);

            types::aes_auth_tag_t message_auth_tag{};

            const auto unsealed =
                unseal_packet(*header, body->send_counter, body->auth_tag, body->message_auth_tag, message_auth_tag);
            if (!unsealed) {
                m_debug_counter++;
                return false;
            }

            // Nothing is ever sent on a tentative session, so there is nothing to confirm
            if (unsealed->is_tentative) {
                return true;
            }

            const types::sid_t sid     = unsealed->sid;
            session_data_t&    session = m_sessions[sid];
            session.normal.timestamp   = system_t::now_ms();

            for (types::msg_id_t i = 0; i < config::MAX_MESSAGES_SEND_ALLOWED; i++) {
                auto& slot = session.pending_sent_messages[i];
                if (slot.is_used && (slot.auth_tag == message_auth_tag)) {
                    slot = {};
                    // Inform the user through the sink that our previously sent message has been confirmed
                    m_config.event_sink(m_config.arg, event_t::MESSAGE_SENT, msg_send_event_t{session.peer_id, i});
                    break;
                }
            }

            reschedule(sid);
            return true;
        }

        [[nodiscard]] bool handler_session_close(std::span<const uint8_t> packet) {
            const auto* header = packet::get_header_of(packet);
            const auto* body   = packet::get_close_body(packet);

            types::close_reason_t reason{};

            const auto unsealed = unseal_packet(*header,
                                                body->send_counter,
                                                body->auth_tag,
                                                utils::get_byte_span(body->reason),
                                                utils::get_byte_span(reason));
            if (!unsealed) {
                m_debug_counter++;
                return false;
            }

            // Any value we don't know is treated as OTHER
            if (std::to_underlying(reason) > std::to_underlying(types::close_reason_t::OTHER)) {
                reason = types::close_reason_t::OTHER;
            }

            const types::sid_t sid = unsealed->sid;
            if (unsealed->is_tentative) {
                // The peer closed the new session before using it. The old one is left alone
                if (drop_tentative_session(sid)) {
                    reschedule(sid);
                }
            } else {
                drop_normal_session(sid, reason);
                if (m_sessions[sid].normal.state != state_t::NONE) {
                    reschedule(sid);
                }
            }

            return true;
        }

        // Timer scheduler: Calculates the nearest timer deadline and sets the new timer timeout to that
        void reschedule(types::sid_t sid) {
            const session_data_t& session = m_sessions[sid];
            const tick_type_t     now_ms  = system_t::now_ms();

            // The nearest deadline of all the software timers of this session
            std::optional<uint32_t> nearest{};
            const auto              consider = [&](tick_type_t start, uint32_t duration_ms) {
                const uint32_t time_left = get_time_left(start, duration_ms, now_ms);
                nearest                  = std::min(nearest.value_or(time_left), time_left);
            };

            if (session.tentative.is_valid) {
                consider(session.tentative.timestamp, config::HANDSHAKE_TIMEOUT_MS);
            }
            if (session.normal.state == state_t::PENDING && session.normal.is_initiator) {
                consider(session.normal.timestamp, config::HANDSHAKE_TIMEOUT_MS);
            }
            if (session.normal.state == state_t::ESTABLISHED) {
                consider(session.normal.timestamp, config::SESSION_IDLE_TIMEOUT_MS);
            }
            for (const auto& message : session.pending_sent_messages) {
                if (message.is_used) {
                    consider(message.time_of_send, config::MESSAGE_ACK_TIMEOUT_MS);
                }
            }
            for (const auto& ack : session.pending_acks) {
                if (ack.copies_left > 0) {
                    consider(ack.time_of_last_send, ack.delay_ms);
                }
            }

            // Every live session has at least one of the above. Never ask for a 0ms timer
            const uint32_t new_deadline = std::max(nearest.value_or(config::SESSION_IDLE_TIMEOUT_MS), 1U);

            // Restart the timer with the newly calculated deadline
            m_sessions[sid].timer = m_node_timer.start_session_timer(
                sid,
                [](void* arg, timer_handle_t timer_handle) {
                    // Get the sessions object and take the mutex
                    auto*                sessions = static_cast<session_t*>(arg);
                    utils::scoped_lock_t lock(sessions->m_config.mutex);

                    // Determine the session ID corresponding to this timer
                    for (types::sid_t i = 0; i < config::MAX_ACTIVE_SESSIONS; i++) {
                        const auto& timer = sessions->m_sessions[i].timer;
                        if (timer.has_value() && (timer.value() == timer_handle)) {
                            // Handle the timer expiry event and reschedule the timer if necessary
                            if (sessions->on_timer_expiry(i)) {
                                sessions->reschedule(i);
                            }
                            return;
                        }
                    }
                },
                this,
                new_deadline);
        }

        // Handles the timer expiry event. Returns true if the session still exists after
        // the event has been handled. false if the event caused the session to be closed
        [[nodiscard]] bool on_timer_expiry(types::sid_t sid) {
            // Update the timer handle for this session slot since the timer has expired
            m_node_timer.free_session_timer_handle(sid);
            m_sessions[sid].timer = std::nullopt;

            session_data_t&   session = m_sessions[sid];
            const tick_type_t now_ms  = system_t::now_ms();

            const auto is_timer_due = [&](tick_type_t start, uint32_t duration_ms) {
                return get_time_left(start, duration_ms, now_ms) == 0;
            };

            // Handshake timeout of a tentative session (responder)
            if (session.tentative.is_valid && is_timer_due(session.tentative.timestamp, config::HANDSHAKE_TIMEOUT_MS) &&
                !drop_tentative_session(sid)) {
                return false;
            }

            // Handshake timeout of a pending session (initiator)
            if (session.normal.state == state_t::PENDING && session.normal.is_initiator &&
                is_timer_due(session.normal.timestamp, config::HANDSHAKE_TIMEOUT_MS)) {
                on_session_close(sid, types::close_reason_t::OTHER, true);
                return false;
            }

            // Messages which were not confirmed in time
            for (types::msg_id_t i = 0; i < config::MAX_MESSAGES_SEND_ALLOWED; i++) {
                auto& message = session.pending_sent_messages[i];
                if (message.is_used && is_timer_due(message.time_of_send, config::MESSAGE_ACK_TIMEOUT_MS)) {
                    message = {};
                    m_config.event_sink(
                        m_config.arg, event_t::MESSAGE_SEND_FAILED, msg_send_event_t{session.peer_id, i});
                }
            }

            // Idle timeout
            if (session.normal.state == state_t::ESTABLISHED &&
                is_timer_due(session.normal.timestamp, config::SESSION_IDLE_TIMEOUT_MS)) {
                send_close_packet(sid, types::close_reason_t::IDLE_TIMEOUT);
                drop_normal_session(sid, types::close_reason_t::IDLE_TIMEOUT);
                return session.normal.state != state_t::NONE;
            }

            // Message ack copies which are due
            for (auto& ack : session.pending_acks) {
                if (ack.copies_left > 0 && is_timer_due(ack.time_of_last_send, ack.delay_ms)) {
                    transmit_packet(ack.packet);
                    ack.copies_left--;
                    ack.delay_ms          = get_ack_copy_delay();
                    ack.time_of_last_send = now_ms;
                }
            }

            return true;
        }

        // Time left before a software timer fires. 0 means it is due
        [[nodiscard]] static tick_type_t get_time_left(tick_type_t start, tick_type_t duration_ms, tick_type_t now_ms) {
            const tick_type_t elapsed = now_ms - start;
            return (elapsed >= duration_ms) ? 0 : (duration_ms - elapsed);
        }
    };

} // namespace bhop::active
