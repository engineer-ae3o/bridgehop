#pragma once


#include "utils/constants.hpp"
#include "utils/platform.hpp"
#include "utils/common.hpp"
#include "utils/config.hpp"

#include <array>
#include <cstddef>
#include <utility>


namespace bhop::dedupe {

    template<platform::system system_t, std::size_t N = config::DEDUPE_CACHE_SIZE>
    class cache_t {
    public:
        using tick_type_t = typename system_t::tick_type_t;

        // A slot with a timestamp of 0 indicates an empty slot
        using element_t = std::pair<types::packet_id_t, tick_type_t>;

        constexpr void erase() {
            system_t::secure_memset(utils::get_byte_span(m_cache));
        }

        constexpr void insert_packet(const types::packet_id_t& new_packet) {
            auto*             oldest_slot = m_cache.data();
            const tick_type_t now_ms      = get_now_ms();
            for (auto& slot : m_cache) {
                auto& [packet, timestamp_ms] = slot;
                // Free this slot up if it's passed its age of expiry
                if (has_expired(timestamp_ms, now_ms)) {
                    timestamp_ms = 0;
                }
                // Insert the packet at this slot if free
                if (timestamp_ms == 0) {
                    packet       = new_packet;
                    timestamp_ms = now_ms;
                    return;
                }
                // Get a reference to the oldest ID slot currently seen
                if ((now_ms - timestamp_ms) > (now_ms - oldest_slot->second)) {
                    oldest_slot = &slot;
                }
            }
            // Store this packet's ID at the oldest used slot since no free slots
            *oldest_slot = element_t{new_packet, now_ms};
        }

        [[nodiscard]] constexpr bool remove_packet(const types::packet_id_t& new_packet) {
            const tick_type_t now_ms = get_now_ms();
            for (auto& [packet, timestamp_ms] : m_cache) {
                // Free this slot up if it's passed its age of expiry
                if (has_expired(timestamp_ms, now_ms)) {
                    timestamp_ms = 0;
                }
                // Check for the packet to be removed in a used slot
                if ((timestamp_ms != 0) && (packet == new_packet)) {
                    timestamp_ms = 0;
                    return true;
                }
            }
            return false;
        }

        [[nodiscard]] constexpr bool is_packet_present(const types::packet_id_t& new_packet) {
            const tick_type_t now_ms = get_now_ms();
            for (auto& [packet, timestamp_ms] : m_cache) {
                // Free this slot up if it's passed its age of expiry
                if (has_expired(timestamp_ms, now_ms)) {
                    timestamp_ms = 0;
                }
                // Slot is in use and the ID is in the cache
                if ((timestamp_ms != 0) && (packet == new_packet)) {
                    return true;
                }
            }
            // Packet not present in the used slots of the cache
            return false;
        }

        [[nodiscard]] constexpr std::size_t get_num_of_used_slots() {
            const tick_type_t now_ms = get_now_ms();
            std::size_t       total  = 0;
            for (auto& [packet, timestamp_ms] : m_cache) {
                // Free this slot up if it's passed its age of expiry
                if (has_expired(timestamp_ms, now_ms)) {
                    timestamp_ms = 0;
                }
                // Slot is in use and the ID is in the cache
                if (timestamp_ms != 0) {
                    total++;
                }
            }
            return total;
        }

    private:
        // Stores the packet ID and its age (time of entry into the cache)
        std::array<element_t, N> m_cache{};

        [[nodiscard]] static constexpr bool has_expired(tick_type_t timestamp_ms, tick_type_t now_ms) {
            return ((now_ms - timestamp_ms) >= static_cast<tick_type_t>(config::DEDUPE_CACHE_ENTRY_TIMEOUT_MS));
        }

        [[nodiscard]] static constexpr tick_type_t get_now_ms() {
            tick_type_t now_ms = system_t::now_ms();
            if (now_ms == 0) [[unlikely]] {
                // A now_ms value of 0 is reserved
                now_ms = 1;
            }
            return now_ms;
        }
    };

} // namespace bhop::dedupe
