#pragma once


#include "utils/platform.hpp"
#include "utils/packet.hpp"
#include "utils/config.hpp"

#include <new>
#include <span>
#include <array>
#include <memory>
#include <variant>
#include <cstring>
#include <cstddef>
#include <optional>


namespace bhop {

    template<platform::mutex mutex_t, platform::timer timer_t, platform::transport transport_t, bool is_active_node>
    class node_timer_t {
    public:
        using timer_handle_t  = typename timer_t::timer_handle_t;
        using callback_type_t = void (*)(void*, timer_handle_t);

        node_timer_t(mutex_t& mutex, timer_t& timer, transport_t& transport)
            : m_mutex(mutex), m_timer(timer), m_transport(transport) {
        }

        ~node_timer_t() {
            cancel_all();
        }

        node_timer_t(const node_timer_t&)            = delete;
        node_timer_t& operator=(const node_timer_t&) = delete;
        node_timer_t(node_timer_t&&)                 = delete;
        node_timer_t& operator=(node_timer_t&&)      = delete;

        // NOTE: These functions have to be called when the mutex has already been taken
        // It only takes the mutex in the packet transmit function

        // Transmits a packet after a timeout.
        // Returns true if a timer could be created for the packet. False otherwise
        [[nodiscard]] bool relay_pending_packet(std::span<const uint8_t> packet, uint32_t timeout_ms) {
            if (packet.size() > config::TRANSPORT_MTU_BYTES) {
                return false;
            }

            for (auto& slot : m_pending_packets) {
                if (slot.timer == std::nullopt) {
                    // Copy the packet into our local storage, get a pointer to its header and decrement the hop count
                    std::memcpy(slot.packet.data(), packet.data(), packet.size());

                    // Derive the packet's ID and decrement the hop count
                    // For whatever reason, GCC treats calls to packet::get_header_of(...) as ambiguous
#if defined(__cpp_lib_start_lifetime_as)
                    packet::header_t* header = std::start_lifetime_as<packet::header_t>(slot.packet.data());
                    header->hop_count--;
#else
                    packet::header_t* header = std::launder(reinterpret_cast<header_t*>(slot.packet.data()));
                    header->hop_count--;
#endif

                    // Get the packet's size and start the relay timer
                    slot.packet_size = packet.size();
                    slot.timer       = m_timer.create_start_timer(packet_relay_callback, this, timeout_ms);
                    return true;
                }
            }

            return false;
        }

        // Cancel all pending timers
        void cancel_all() {
            if constexpr (is_active_node) {
                for (auto& timer : m_session_timers) {
                    if (timer.has_value()) {
                        m_timer.delete_timer(timer.value());
                        timer = std::nullopt;
                    }
                }
            }
            for (auto& slot : m_pending_packets) {
                if (slot.timer.has_value()) {
                    m_timer.delete_timer(slot.timer.value());
                    slot.timer = std::nullopt;
                }
            }
        }

        // Ends any previously pending timers for the session before registering the new requested one
        void start_session_timer(std::size_t session_id, callback_type_t callback, void* ctx, uint32_t timeout_ms)
            requires(is_active_node)
        {
            end_session_timer(session_id);
            m_session_timers.at(session_id) = m_timer.create_start_timer(callback, ctx, timeout_ms);
        }

        // Ends any previously pending timers for the session
        void end_session_timer(std::size_t session_id)
            requires(is_active_node)
        {
            auto& session_timer = m_session_timers.at(session_id);
            if (session_timer.has_value()) {
                m_timer.delete_timer(session_timer.value());
                session_timer = std::nullopt;
            }
        }

    private:
        // The original timer and transport layer objects owned by a node.
        // Their lifetimes are managed by the calling node object.
        mutex_t&     m_mutex;
        timer_t&     m_timer;
        transport_t& m_transport;

        // The number of available timer callbacks that can be active at any point in time.
        // Stored as std::optional because we don't know what the underlying type is, and
        // can't use a sentinel value reliably. A slot of std::nullopt means the slot is free

        // Session timers: Each open session (in active nodes) requires a timer (mandated by the spec).
        // There are about 5 timer types each session can have, but they don't all need to run concurrently
        // because they are from different states of the session, so we can store all these timers in a
        // single slot for that session, keyed by the session index (0 - MAX_ACTIVE_SESSIONS). This
        // guarantees that, for a session during normal operation, starting a timer will not fail.
        // NOTE: This does not apply to passive nodes as they can't have sessions with another peer.
        using session_timers_t = std::array<std::optional<timer_handle_t>, config::MAX_ACTIVE_SESSIONS>;
        [[no_unique_address]] std::conditional_t<is_active_node, session_timers_t, std::monostate> m_session_timers{};

        // Each node has the ability to relay packets not addressed to it (active and passive nodes).
        // It has to store the packet and the data for the packet and its associated timer (which gets
        // called when the relay period is over). Because the number of packets that could pend is only
        // known at runtime, the value is capped (MAX_PENDING_PACKETS_TO_RELAY) and any attempt to pend
        // more packets than we have available storage for will result in the packet being dropped.
        struct pending_packet_data_t {
            std::optional<timer_handle_t> timer{};
            // When a node receives a packet, the buffer in which the packet is stored is owned by the
            // transport layer, so when the timer finishes running, it is not guaranteed that the packet
            // is still in the origin buffer, so we have to copy and store the packet data here.
            std::array<uint8_t, config::TRANSPORT_MTU_BYTES> packet{};
            std::size_t                                      packet_size{};
        };
        std::array<pending_packet_data_t, config::MAX_PENDING_PACKETS_TO_RELAY> m_pending_packets{};

        static void packet_relay_callback(void* arg, timer_handle_t timer_handle) {
            auto* node_timer = static_cast<node_timer_t*>(arg);
            node_timer->m_mutex.take();
            for (auto& slot : node_timer->m_pending_packets) {
                if (slot.timer.has_value() && (slot.timer.value() == timer_handle)) {
                    slot.timer = std::nullopt;
                    node_timer->m_transport.transmit({slot.packet.data(), slot.packet_size});
                    node_timer->m_mutex.give();
                    return;
                }
            }
            node_timer->m_mutex.give();
        }
    };

} // namespace bhop
