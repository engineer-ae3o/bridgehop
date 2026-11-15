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
        using error_t = ::bhop::types::error_t;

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

        struct session_data_t {
            state_t         state{};
            bhop::node_id_t peer_id{};
        };

        std::array<session_data_t, config::MAX_ACTIVE_SESSIONS> m_sessions{};
    };

} // namespace bhop::active
