#pragma once


#include "utils/constants.hpp"
#include "utils/platform.hpp"
#include "utils/common.hpp"
#include "utils/config.hpp"
#include "utils/types.hpp"

#include <span>
#include <array>
#include <cstdint>
#include <variant>
#include <utility>


namespace bhop::active {

    // Event type passed to user callback
    enum class event_t : uint8_t {
        // Session events
        SESSION_OPENED,         // We were able to establish a connection/session with a peer
        SESSION_CLOSED,         // The session we had with a peer was closed for whatever reason
        SESSION_FAILED_TO_OPEN, // We or a peer tried to initiate a session with the other, but failed
        // Message events
        MESSAGE_SENT,        // We sent a message and received an acknowledgement from our target
        MESSAGE_RECEIVED,    // We received a complete message from a peer
        MESSAGE_SEND_FAILED, // We sent a message, but did not receive an acknowledgement from our target
                             // before the timeout. In other words, the message failed to send.
    };

    // Session ID
    using sid_t = std::size_t;

    // Message ID
    using msg_id_t = std::size_t;

    // We sent a message to a peer, and it either failed or succeeded
    using msg_send_event_t = std::pair<types::node_id_t, msg_id_t>;

    // A span to a received message and the ID of the sender
    using msg_recv_data_t = std::pair<types::node_id_t, std::span<const uint8_t>>;

    // Reason as to why a session with a peer was dropped and the ID of the peer
    using session_close_t = std::pair<types::node_id_t, types::close_reason_t>;

    // Data corresponding to the different events
    using event_data_t = std::variant<
        msg_send_event_t, // When we send a message but it wasn't confirmed by the target in MESSAGE_SEND_FAILED.
                          // Also when we send a message successfully and the respond in MESSAGE_SENT.
        msg_recv_data_t,  // We received a message successfully in MESSAGE_RECEIVED.
        session_close_t,  // A session with a peer was closed in SESSION_CLOSED.
        types::node_id_t  // When we fail to establish a session with a peer in SESSION_FAILED_TO_OPEN.
                          // Also when we establish a session with a peer in SESSION_OPENED.
        >;

    // Data stored in the config file
    struct [[__gnu__::__packed__]] config_file_t {
        uint64_t              handshake_counter{};
        types::node_id_t      node_id{};
        types::ed25519_seed_t ed25519_seed{};
        types::ed25519_key_t  ed25519_pub_key{};
    };

    // An efficient bitmask representing the contact slots that are in use
    // Space efficient and stops us from having to do a linear scan of the file
    using contacts_file_header_t = std::array<uint8_t, utils::ceil_div(config::MAX_CONTACTS, 8U)>;

    // The contacts file stores the bitmask of used contact slots, then the contacts.
    // A contact slot stores the node ID of a peer and the highest counter received
    // from that contact during a handshake with it.
    struct [[__gnu__::__packed__]] contact_slot_t {
        types::node_id_t node_id{};
        uint64_t         handshake_counter{};
    };

    // Configuration data for the active node
    template<platform::transport  transport_t,
             platform::filesystem filesystem_t,
             platform::timer      timers_t,
             platform::mutex      mutex_t>
    struct config_t {
        bool is_first_boot{};
        void (*event_sink)(void*, event_t, event_data_t){};
        void*        arg{};
        transport_t  transport{};
        filesystem_t filesystem{};
        timers_t     timer{};
        mutex_t      mutex{};
    };

} // namespace bhop::active
