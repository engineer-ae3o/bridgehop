#pragma once


#include "utils/bhop_constants.hpp"
#include "utils/platform.hpp"
#include "utils/config.hpp"
#include "utils/cache.hpp"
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

            return ERR_OK;
        }

        error_t close(const bhop::node_id_t& peer) {
            if (!has_with(peer)) {
                return ERR_SESSION_NOT_EXIST_WITH_PEER;
            }

            // TODO: Send close packet

            return ERR_OK;
        }

        error_t send(const bhop::node_id_t& peer, std::span<uint8_t> message, platform::transport auto& transport) {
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

        template<platform::system system>
        void receive_packet(std::span<const uint8_t>  packet,
                            platform::transport auto& transport,
                            dedupe::cache_t<system>&  cache) {
            (void)packet;
            (void)transport;
            (void)cache;
        }

        void close_all() {
            for (const auto& session : m_sessions) {
                if (session.is_open) {
                    (void)close(session.peer);
                }
            }
        }

        [[nodiscard]] bool has_with(bhop::node_id_t peer) const {
            return std::ranges::any_of(m_sessions, [&](auto session) {
                return (session.is_open) && (session.peer == peer);
            });
        }

    private:
        struct session_data_t {
            bool            is_open{};
            bhop::node_id_t peer{};
        };

        std::array<session_data_t, config::MAX_ACTIVE_SESSIONS> m_sessions{};
    };

} // namespace bhop::active
