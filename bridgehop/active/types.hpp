#pragma once


#include "utils/bhop_constants.hpp"
#include "utils/platform.hpp"
#include "utils/common.hpp"
#include "utils/config.hpp"
#include "utils/types.hpp"

#include <cstdint>
#include <variant>


namespace bhop::active::types {

    // Event type passed to user callback
    enum class event_t : uint8_t {
        // Session events
        SESSION_FAILED_TO_OPEN, // We or a peer tried to initiate a session with the other, but failed
        SESSION_OPENED,         // We were able to establish a connection/session with a peer
        SESSION_CLOSED,         // The session we had with a peer was closed for whatever reason
        // Message events
        MESSAGE_INCOMPLETE, // We received packets for a message, but timed out before all chunks could be received
        MESSAGE_UNCONFIRMED, // We sent a message, but did not receive an acknowledgement from our target before the timeoutpeer
        MESSAGE_TOO_LARGE, // A peer tried sending a message to us, but its size was larger than our buffers
        MESSAGE_SENT,      // We sent a message and received an acknowledgement from our target
        MESSAGE_RECEIVED,  // We received a complete message from a
    };

    // Holds the reason as to why a session was closed and the ID of the peer the session was closed with
    using session_close_t = std::pair<bhop::node_id_t, ::bhop::types::close_reason_t>;

    // Holds a span to a received message and the ID of the sender
    using msg_recv_data_t = std::pair<bhop::node_id_t, std::span<const uint8_t>>;

    // Data corresponding to the different events
    using event_data_t = std::variant<
        msg_recv_data_t, // The message received in MESSAGE_RECEIVED.
        session_close_t, // The ID of the node whose session with was closed and the reason in SESSION_CLOSED.
        bhop::node_id_t  // When a message "received" was incomplete in MESSAGE_INCOMPLETE.
        // Also when a message we sent wasn't confirmed by the target in MESSAGE_UNCONFIRMED.
        // Also when we fail to establish a session with a peer in SESSION_FAILED_TO_OPEN.
        // Also when we establish a session with a peer in SESSION_OPENED.
        // Also when we send a message to a peer successfully and the respond in MESSAGE_SENT.
        // Also when we receive chunks from a message that would be too large in MESSAGE_TOO_LARGE.
        >;

    // Data stored in the config file
    struct config_file_t {
        bhop::ed25519_seed_t device_seed{};
        bhop::node_id_t      device_node_id{};
        bhop::ed25519_seed_t device_ed25519_pub_key{};
    };

    // An efficient bitmask representing the contact slots that are in use
    // Space efficient and stops us from having to do a linear scan of the file
    using contacts_file_header_t = std::array<uint8_t, utils::ceil_div(config::MAX_CONTACTS, 8U)>;

    // The contacts file stores the number of contacts first, then the contacts. A contact slot stores whether
    // it is in use, the node ID of the contact and the number of valid handshakes with said contact. This allows
    // us to freely delete contact. Deletion would fragment the file storage, and you'd have to push elements up
    // and/or down if there was no way to know if a contact slot was in use, and this can be convoluted to implement.
    struct contact_slot_t {
        bhop::node_id_t node_id{};
        uint64_t        handshake_counter{};
    };

    // Configuration data for the active node
    template<platform::transport transport_t, platform::filesystem filesystem_t, platform::timer timers_t>
    struct config_t {
        bool is_first_boot{};
        void (*event_sink)(types::event_t, types::event_data_t){};
        transport_t  transport{};
        filesystem_t filesystem{};
        timers_t     timer{};
    };

} // namespace bhop::active::types
