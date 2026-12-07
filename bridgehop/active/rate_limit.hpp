#pragma once


#include "utils/platform.hpp"
#include "utils/config.hpp"
#include "utils/common.hpp"
#include "utils/types.hpp"

#include <array>
#include <cstddef>
#include <utility>


namespace bhop::active {

    template<platform::system system_t, std::size_t rate_table_size = config::MAX_PEERS_TO_RATE_LIMIT>
    class rate_limit_t {
    public:
        constexpr void erase() {
            system_t::secure_memset(utils::get_byte_span(m_rate_table));
        }

        constexpr void add_node_id(const types::node_id_t& peer) {
            // Check if the node already exists in the table and update its timestamp if it does
            const tick_type_t now_ms = get_now_ms();
            for (auto& [node_id, timestamp_ms] : m_rate_table) {
                // Free this slot if it's passed its age of expiry
                if (has_expired(timestamp_ms, now_ms)) {
                    timestamp_ms = 0;
                }
                // If the node already exists in table, simply refresh the slot's timestamp
                if ((timestamp_ms != 0) && (node_id == peer)) {
                    timestamp_ms = now_ms;
                    return;
                }
            }
            // Insert the node ID at a free slot. If none, insert at oldest (same behaviour as the dedupe cache)
            auto* oldest_slot = m_rate_table.data();
            for (auto& slot : m_rate_table) {
                auto& [node_id, timestamp_ms] = slot;
                // Free this slot if it's passed its age of expiry
                if (has_expired(timestamp_ms, now_ms)) {
                    timestamp_ms = 0;
                }
                // Insert the node ID at this slot if free
                if (timestamp_ms == 0) {
                    node_id      = peer;
                    timestamp_ms = now_ms;
                    return;
                }
                // Get a reference to the oldest ID slot currently seen
                if ((now_ms - timestamp_ms) > (now_ms - oldest_slot->second)) {
                    oldest_slot = &slot;
                }
            }
            // Store this node's ID at the oldest used slot since no free slots
            *oldest_slot = rate_slot_t{peer, now_ms};
        }

        [[nodiscard]] constexpr bool is_node_id_to_be_ignored(const types::node_id_t& peer) {
            const tick_type_t now_ms = get_now_ms();
            for (auto& [node_id, timestamp_ms] : m_rate_table) {
                // Free this slot if it's passed its age of expiry
                if (has_expired(timestamp_ms, now_ms)) {
                    timestamp_ms = 0;
                }
                // Slot is in use and the ID is in the table
                if ((timestamp_ms != 0) && (node_id == peer)) {
                    return true;
                }
            }
            // Node ID not present in the used slots of the table
            return false;
        }

    private:
        using tick_type_t = system_t::tick_type_t;

        // A slot with a timestamp of 0 indicates an empty slot
        using rate_slot_t = std::pair<types::node_id_t, tick_type_t>;

        std::array<rate_slot_t, rate_table_size> m_rate_table{};

        [[nodiscard]] static constexpr bool has_expired(tick_type_t timestamp_ms, tick_type_t now_ms) {
            return ((now_ms - timestamp_ms) >= static_cast<tick_type_t>(config::RATE_LIMIT_INTERVAL_MS));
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

} // namespace bhop::active
