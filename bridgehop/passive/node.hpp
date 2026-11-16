#pragma once


#include "utils/types.hpp"
#include "utils/relay.hpp"
#include "utils/cache.hpp"
#include "utils/config.hpp"
#include "utils/platform.hpp"

#include <span>
#include <cstdint>


namespace bhop::passive {

    template<platform::transport transport_t, platform::timer timers_t>
    struct config_t {
        transport_t transport{};
        timers_t    timer{};
    };

    template<platform::transport transport,
             platform::timer     timer,
             platform::mutex     mutex,
             platform::rng       rng,
             platform::sha256    sha256,
             platform::system    system>
    class node_t {
    public:
        node_t() = default;

        ~node_t() {
            cleanup();
        }

        node_t(const node_t&)            = delete;
        node_t& operator=(const node_t&) = delete;
        node_t(node_t&&)                 = delete;
        node_t& operator=(node_t&&)      = delete;

        using enum ::bhop::types::error_t;
        using error_t = ::bhop::types::error_t;

        // Initialize the library as a passive node
        error_t init(const config_t<transport, timer>& config) {
            if (m_is_initialized) {
                return ERR_INVALID_STATE;
            }

            // Copy passed in configuration
            m_config = config;

            // Register our packet received callback
            m_config.transport.register_recv_cb(on_packet_reception, this);

            m_is_initialized = true;
            return ERR_OK;
        }

        // Deinitialize the library
        error_t deinit() {
            if (!m_is_initialized) {
                return ERR_INVALID_STATE;
            }
            cleanup();
            return ERR_OK;
        }

        // A passive node doesn't do much work. It only does active work when a packet arrives.

        // Gets the debug counter. Pretty self explanatory
        [[nodiscard]] uint32_t get_debug_counter() const {
            return m_debug_counter;
        }

    private:
        bool     m_is_initialized{};
        uint32_t m_debug_counter{};

        config_t<transport, timer> m_config{};

        // The network dedupe cache of seen packet IDs
        dedupe::cache_t<system, config::DEDUPE_CACHE_SIZE> m_cache{};

        void cleanup() {
            m_cache.erase();
            m_config         = {};
            m_debug_counter  = {};
            m_is_initialized = false;
        }

        static void on_packet_reception(void* arg, std::span<uint8_t> packet) {
            auto* node = static_cast<node_t*>(arg);

            // Decide whether to drop the packet immediately or further check it
            if (utils::drop_or_cache_packet<system, config::DEDUPE_CACHE_SIZE, sha256>(
                    packet, node->m_cache, node->m_debug_counter)) {
                // Packet dropped. Return. Nothing to do
                return;
            }

            // Retransmit packet since passive nodes don't have any identity
            utils::relay_packet<rng>(packet, node->m_config.transport, node->m_config.timer);
        }
    };

} // namespace bhop::passive
