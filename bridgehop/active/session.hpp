#pragma once


#include "utils/platform.hpp"
#include "utils/config.hpp"
#include "utils/common.hpp"
#include "active/types.hpp"
#include "utils/types.hpp"

#include <span>
#include <array>
#include <cstdint>


namespace bhop::active {

    template<platform::transport   transport,
             platform::filesystem  filesystem,
             platform::timer       timers,
             platform::mutex       mutex,
             platform::aes_128_ccm aes_128_ccm,
             platform::ed25519     ed25519,
             platform::x25519      x25519,
             platform::rng         rng,
             platform::sha256      sha256,
             platform::system      system>
    class session_t {
    public:
        using tick_type_t = typename system::tick_type_t;

        enum class [[nodiscard]] state_t : uint8_t {
            NONE,
            PENDING,
            ESTABLISHED,
        };

        void init(const config_t<transport, filesystem, timers, mutex>* config) {
            m_config = config;
        }

        types::error_t open(const types::node_id_t& peer) {
            if (get_session_state_with(peer) != state_t::NONE) {
                return types::error_t::ERR_SESSION_ALREADY_EXIST_WITH_PEER;
            }

            // TODO: Send handshake packet
            (void)m_sessions;

            return types::error_t::ERR_OK;
        }

        types::error_t close(const types::node_id_t& peer) {
            if (get_session_state_with(peer) == state_t::NONE) {
                return types::error_t::ERR_SESSION_NOT_EXIST_WITH_PEER;
            }

            // TODO: Send close packet
            (void)m_sessions;

            return types::error_t::ERR_OK;
        }

        types::error_t send(const types::node_id_t& peer, std::span<const uint8_t> message) {
            switch (get_session_state_with(peer)) {
                case state_t::NONE:
                    // If a session doesn't exist with the peer,
                    // try to open one before attempting to send
                    if (auto ret = open(peer); ret != types::error_t::ERR_OK) {
                        return ret;
                    }
                    // open is asynchronous, so it returns before the session is established.
                    // It takes the session to a pending state on success, so we fall through safely
                    [[fallthrough]];
                case state_t::PENDING:
                    // The event sink will let the application know when the session gets established
                    // or it fails so the application can retry to open a session or recall this function
                    return types::error_t::ERR_SESSION_PENDING;
                case state_t::ESTABLISHED:
                    // Nothing to do here. Session already established
                    break;
            }

            // TODO: Encrypt message, chunk and send
            (void)message;

            return types::error_t::ERR_OK;
        }

        void process_packet(std::span<const uint8_t> packet) {
            (void)packet;
            (void)m_sessions;
        }

        void close_all() {
            for (const auto& session : m_sessions) {
                if (session.state != state_t::NONE) {
                    (void)close(session.peer_id);
                }
            }
        }

        state_t get_session_state_with(const types::node_id_t& peer) const {
            for (const auto& session : m_sessions) {
                if ((session.state != state_t::NONE) && (peer == session.peer_id)) {
                    return session.state;
                }
            }
            return state_t::NONE;
        }

    private:
        // A pointer to the config struct of the active node.
        // Prevents us from copying secrets of the node.
        const config_t<transport, filesystem, timers, mutex>* m_config = nullptr;

        enum class session_timeout_t : uint8_t {
            HANDSHAKE_TIMEOUT,               // Timeout while waiting for the responder handshake packet
            SESSION_IDLE_TIMEOUT,            // Timeout for session activity
            MESSAGE_DATA_REASSEMBLY_TIMEOUT, // Timeout for each data packet
            MESSAGE_ACK_WAIT_TIMEOUT,        //
            MESSAGE_ACK_COPY_SEND_TIMEOUT,   //
        };

        struct direction_data_t {
            // Session key and IV data for transfers/reception
            types::aes_nonce_t session_iv{};
            types::aes_key_t   session_key{};
            // Counters incremented after a successful message and ack send/receive
            uint32_t ack_counter{};
            uint32_t msg_counter{};
            // When transferring, this buffer is:
            // It holds the ciphertext of the message to be chunked and transmitted
            // When receiving, this buffer is:
            // This holds the received ciphertext chunks from our peer. After all chunks have
            // been received and reassembled, this holds the final message as plaintext after
            // the final message has been decrypted. The application should copy this data to
            // avoid a race since new chunks could start arriving immediately.
            std::array<uint8_t, config::MAX_MESSAGE_SIZE_BYTES> buffer{};
            // Amount of the buffer used (size of the message) in bytes
            uint32_t message_size{};
        };

        struct session_data_t {
            // Whether we initiaited the handshake for this session
            bool is_initiator{};
            // State of this session as we progress
            state_t state{};
            // Time of last valid activity
            tick_type_t timestamp{};
            // ID of the node we have this session with
            types::node_id_t peer_id{};
            // Session direction specific data. Allows for bidirectional traffic
            direction_data_t transfer{};
            direction_data_t receive{};
        };

        std::array<session_data_t, config::MAX_ACTIVE_SESSIONS> m_sessions{};
    };

} // namespace bhop::active
