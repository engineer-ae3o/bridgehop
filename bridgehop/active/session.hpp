#pragma once


#include "utils/bhop_constants.hpp"
#include "utils/platform.hpp"
#include "utils/config.hpp"
#include "utils/common.hpp"
#include "active/types.hpp"
#include "utils/types.hpp"

#include <span>
#include <array>
#include <cstdint>
#include <algorithm>


namespace bhop::active {

    template<platform::transport transport_t, platform::filesystem filesystem_t, platform::timer timers_t>
    struct session_config_t {
        void (*event_sink)(types::event_t, types::event_data_t){};
        transport_t  transport{};
        filesystem_t filesystem{};
        timers_t     timer{};
    };

    template<platform::transport   transport,
             platform::filesystem  filesystem,
             platform::timer       timers,
             platform::aes_128_ccm aes_128_ccm,
             platform::ed25519     ed25519,
             platform::x25519      x25519,
             platform::rng         rng,
             platform::sha256      sha256,
             platform::system      system>
    class session_t {
    public:
        using enum ::bhop::types::error_t;
        using error_t     = ::bhop::types::error_t;
        using tick_type_t = typename system::tick_type_t;

        enum class [[nodiscard]] state_t : uint8_t {
            NONE,
            PENDING,
            ESTABLISHED,
        };

        void init(const session_config_t<transport, filesystem, timers>& config) {
            m_config = config;
        }

        error_t open(const bhop::node_id_t& peer) {
            if (has_session_with(peer)) {
                return ERR_SESSION_ALREADY_EXIST_WITH_PEER;
            }

            // TODO: Send handshake packet
            (void)m_sessions;

            return ERR_OK;
        }

        error_t close(const bhop::node_id_t& peer) {
            if (!has_session_with(peer)) {
                return ERR_SESSION_NOT_EXIST_WITH_PEER;
            }

            // TODO: Send close packet
            (void)m_sessions;

            return ERR_OK;
        }

        error_t send(const bhop::node_id_t& peer, std::span<const uint8_t> message) {
            if (!has_session_with(peer)) {
                // If a session doesn't exist with the peer, open one before attempting to send
                if (auto ret = open(peer); ret != ERR_OK) {
                    return ret;
                }
            }

            // TODO: Encrypt message, chunk and send
            (void)message;

            return ERR_OK;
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
            system::secure_memset(utils::get_byte_span(m_sessions));
        }

        [[nodiscard]] bool has_session_with(const bhop::node_id_t& peer) const {
            return std::ranges::any_of(m_sessions, [&](const auto& session) {
                return (session.state != state_t::NONE) && (session.peer_id == peer);
            });
        }

        state_t get_session_state(const bhop::node_id_t& peer) const {
            for (const auto& session : m_sessions) {
                if (peer == session.peer_id) {
                    return session.state;
                }
            }
            return state_t::NONE;
        }

    private:
        bool m_is_initialized{};

        session_config_t<transport, filesystem, timers> m_config{};

        struct tx_session_data_t {
            // Session data for transfers
            bhop::aes_nonce_t session_iv{};
            bhop::aes_key_t   session_key{};
            // Counters incremented after a successful message send and ack sents
            uint32_t ack_counter{};
            uint32_t msg_counter{};
            // It holds the ciphertext we chunked
            std::array<uint8_t, config::MAX_MESSAGE_SIZE_BYTES> buffer{};
        };

        struct rx_session_data_t {
            // Session data for reception
            bhop::aes_nonce_t session_iv{};
            bhop::aes_key_t   session_key{};
            // Counters incremented after a successful message receive and ack received
            uint32_t ack_counter{};
            uint32_t msg_counter{};
            // This holds the received ciphertext chunks from our peer
            std::array<uint8_t, config::MAX_MESSAGE_SIZE_BYTES> reassembly_buffer{};
            // This holds the final message as plaintext after we have
            std::array<uint8_t, config::MAX_MESSAGE_SIZE_BYTES> message{};
        };

        struct session_data_t {
            bool              is_initiator{};
            state_t           state{};
            tick_type_t       timestamp{};
            bhop::node_id_t   peer_id{};
            tx_session_data_t transfer{};
            rx_session_data_t receive{};
        };

        std::array<session_data_t, config::MAX_ACTIVE_SESSIONS> m_sessions{};
    };

} // namespace bhop::active
