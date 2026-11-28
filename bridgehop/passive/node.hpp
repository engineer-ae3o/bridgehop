#pragma once


#include "utils/mutex.hpp"
#include "utils/timer.hpp"
#include "utils/types.hpp"
#include "utils/relay.hpp"
#include "utils/cache.hpp"
#include "utils/config.hpp"
#include "utils/platform.hpp"

#include <span>
#include <cstdint>
#include <optional>


namespace bhop::passive {

    template<platform::transport transport_t, platform::timer timers_t, platform::mutex mutex_t>
    struct config_t {
        transport_t transport{};
        timers_t    timer{};
        mutex_t     mutex{};
    };

    template<platform::transport transport_t,
             platform::timer     timers_t,
             platform::mutex     mutex_t,
             platform::rng       rng_t,
             platform::sha256    sha256_t,
             platform::system    system_t>
    class node_t {
    public:
        node_t() = default;

        ~node_t() {
            (void)deinit();
        }

        node_t(const node_t&)            = delete;
        node_t& operator=(const node_t&) = delete;
        node_t(node_t&&)                 = delete;
        node_t& operator=(node_t&&)      = delete;

        // Initialize the library as a passive node
        types::error_t init(const config_t<transport_t, timers_t, mutex_t>& config) {
            if (m_is_initialized) {
                return types::error_t::ERR_INVALID_STATE;
            }

            // Copy passed in configuration
            m_config = config;

            // Initialize the mutex and take it
            m_config.mutex.init();
            utils::scoped_lock_t lock(m_config.mutex);

            // Initialize other used resources
            m_config.transport.init(on_packet_reception, this);
            m_config.timer.init();

            // Get the random packet ID salt
            rng_t::get(utils::get_byte_span(m_packet_id_salt));

            m_is_initialized = true;
            return types::error_t::ERR_OK;
        }

        // Deinitialize the library
        types::error_t deinit() {
            if (!m_is_initialized) {
                return types::error_t::ERR_INVALID_STATE;
            }
            cleanup();
            return types::error_t::ERR_OK;
        }

        // A passive node doesn't do much work. It only does work when a packet arrives.

        // Gets the debug counter. Pretty self explanatory
        [[nodiscard]] std::optional<uint32_t> get_debug_counter() const {
            if (!m_is_initialized) [[unlikely]] {
                return std::nullopt;
            }
            // No need for a lock. 32 bit loads are already atomic on relevant architectures
            return m_debug_counter;
        }

    private:
        // Has to be created first since some other members can hold a reference to its members
        config_t<transport_t, timers_t, mutex_t> m_config{};

        bool     m_is_initialized{};
        uint32_t m_debug_counter{};

        // The dedupe cache of previously seen packets
        dedupe::cache_t<system_t, config::DEDUPE_CACHE_SIZE> m_cache{};

        // Random salt generated at init used for packet ID hashing
        types::sha256_salt_t m_packet_id_salt{};

        // Handles all timers and callback registration
        node_timer_t<mutex_t, timers_t, transport_t, false> m_node_timer{
            m_config.mutex, m_config.timer, m_config.transport};

        void cleanup() {
            {
                utils::scoped_lock_t lock(m_config.mutex);
                m_cache.erase();
                m_node_timer.cancel_all();
                system_t::secure_memset(utils::get_byte_span(m_packet_id_salt));
                m_config.timer.deinit();
                m_config.transport.deinit();
                m_debug_counter  = {};
                m_is_initialized = false;
            }
            m_config.mutex.deinit();
        }

        static void on_packet_reception(void* arg, std::span<const uint8_t> packet) {
            auto* node = static_cast<node_t*>(arg);
            if (!node->m_is_initialized || packet.size() < constants::MINIMUM_PACKET_SIZE ||
                packet.size() > config::TRANSPORT_MTU_BYTES) {
                return;
            }

            utils::scoped_lock_t lock(node->m_config.mutex);
            if (!node->m_is_initialized) {
                return;
            }

            // Decide whether to drop the packet immediately or immediately relay it
            if (utils::drop_or_cache_packet<sha256_t>(
                    packet, node->m_cache, node->m_debug_counter, node->m_packet_id_salt)) {
                // Packet dropped.
                return;
            }

            // Retransmit packet since passive nodes don't have any identity
            utils::relay_packet<sha256_t, rng_t>(packet, node->m_node_timer, node->m_cache, node->m_packet_id_salt);
        }
    };

} // namespace bhop::passive
