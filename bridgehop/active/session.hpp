#pragma once


#include "utils/bhop_constants.hpp"
#include "utils/platform.hpp"
#include "utils/config.hpp"
#include "utils/types.hpp"

#include <span>
#include <array>
#include <cstdint>
#include <algorithm>


namespace bhop::active {

    class session_t {
    public:
        using enum ::bhop::types::error_t;
        using error_t = ::bhop::types::error_t;

        error_t open(const bhop::node_id_t& peer) {
            if (has_with(peer)) {
                return ERR_SESSION_ALREADY_EXIST_WITH_PEER;
            }

            // TODO: Send handshake
            (void)m_sessions;

            return ERR_OK;
        }

        error_t close(const bhop::node_id_t& peer) {
            if (!has_with(peer)) {
                return ERR_SESSION_NOT_EXIST_WITH_PEER;
            }

            // TODO: Send close packet
            (void)m_sessions;

            return ERR_OK;
        }

        error_t
        send(const bhop::node_id_t& peer, std::span<const uint8_t> message, platform::transport auto& transport) {
            if (!has_with(peer)) {
                // If a session doesn't exist with the peer, open one before attempting to send
                if (auto ret = open(peer); ret != ERR_OK) {
                    return ret;
                }
            }

            // TODO: Encrypt message, chunk and send
            (void)message;
            (void)transport;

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
        }

        [[nodiscard]] bool has_with(const bhop::node_id_t& peer) const {
            return std::ranges::any_of(m_sessions, [&](const auto& session) {
                return (session.state != state_t::NONE) && (session.peer_id == peer);
            });
        }

    private:
        enum class state_t : uint8_t {
            NONE,
            PENDING,
            TENTATIVE,
            ESTABLISHED,
        };

        struct session_data_t {
            state_t         state{};
            bhop::node_id_t peer_id{};
        };

        std::array<session_data_t, config::MAX_ACTIVE_SESSIONS> m_sessions{};
    };

} // namespace bhop::active
