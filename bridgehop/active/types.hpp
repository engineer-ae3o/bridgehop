#pragma once


#include "utils/bhop_constants.hpp"
#include "utils/common.hpp"
#include "utils/config.hpp"
#include "utils/types.hpp"

#include <cstdint>
#include <variant>


namespace bhop::active::types {

    // Event type passed to user callback
    enum class event_t : uint8_t {
        MESSAGE_INCOMPLETE,
        MESSAGE_UNCONFIRMED,
        MESSAGE_RECEIVED,
        SESSION_FAILED_TO_START,
        SESSION_CLOSED,
        MESSAGE_TOO_LARGE,
    };

    // Holds the reason as to why a session was closed and the ID of the peer
    using session_close_t = std::pair<bhop::node_id_t, ::bhop::types::close_reason_t>;

    // Holds a span to a received message and the ID of the sender
    using msg_recv_data_t = std::pair<bhop::node_id_t, std::span<const uint8_t>>;

    // Data corresponding to the different events
    using event_data_t =
        std::variant<msg_recv_data_t, // The message received in MESSAGE_RECEIVED.
                     session_close_t, // The ID of the node whose session with was closed in SESSION_CLOSED.
                     bhop::node_id_t  // Also when a message received was incomplete in MESSAGE_INCOMPLETE.
                                      // When the message sent wasn't confirmed by the target in MESSAGE_UNCONFIRMED.
                                      // When we failed to establish a session with a peer in SESSION_FAILED_TO_START.
                     // When we receive a packet from a message that would be too large in MESSAGE_TOO_LARGE.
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

} // namespace bhop::active::types
