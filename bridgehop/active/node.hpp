#pragma once


#include "utils/types.hpp"
#include "utils/cache.hpp"
#include "utils/config.hpp"
#include "utils/packet.hpp"
#include "utils/common.hpp"
#include "active/types.hpp"
#include "active/session.hpp"
#include "utils/platform.hpp"
#include "utils/bhop_constants.hpp"

#include <bit>
#include <span>
#include <array>
#include <cstring>
#include <cstdint>
#include <optional>


namespace bhop::active {

    template<platform::transport transport_t, platform::filesystem filesystem_t, platform::timers timers_t>
    struct config_t {
        bool is_first_boot{};
        void (*event_sink)(types::event_t, types::event_data_t){};
        transport_t  transport{};
        filesystem_t filesystem{};
        timers_t     timer{};
    };

    template<platform::transport   transport,
             platform::filesystem  filesystem,
             platform::timers      timers,
             platform::aes_128_ccm aes_128_ccm,
             platform::ed25519     ed25519,
             platform::x25519      x25519,
             platform::rng         rng,
             platform::sha256      sha256,
             platform::system      system>
    class node_t {
    public:
        node_t() = default;

        ~node_t() {
            (void)cleanup();
        }

        node_t(const node_t&)            = delete;
        node_t& operator=(const node_t&) = delete;
        node_t(node_t&&)                 = delete;
        node_t& operator=(node_t&&)      = delete;

        using enum ::bhop::types::error_t;
        using error_t = ::bhop::types::error_t;

        // Initialize the library as an active node
        error_t init(const config_t<transport, filesystem, timers>& config) {
            if (m_is_initialized) {
                return ERR_INVALID_STATE;
            }

            if (config.event_sink == nullptr) {
                return ERR_INVALID_ARG;
            }

            // Copy passed in configuration
            m_config = config;

            if (m_config.is_first_boot) [[unlikely]] {
                // Perform one time setup on first boot
                one_time_setup();
            } else [[likely]] {
                // Load the config file and contacts file header and cache them since not first boot
                m_config.filesystem.read(types::file_t::CONFIG, utils::get_byte_span(m_device_identity), 0);
                m_config.filesystem.read(types::file_t::CONTACTS, utils::get_byte_span(m_contacts_header), 0);
            }

            // Register our packet receive callback
            m_config.transport.register_recv_cb(on_packet_reception, this);

            m_is_initialized = true;
            return ERR_OK;
        }

        // This tears down all active sessions when deinitializing the library.
        // It is also called from the destructor
        error_t deinit() {
            if (!m_is_initialized) {
                return ERR_INVALID_STATE;
            }
            cleanup();
            return ERR_OK;
        }

        // Open and close a session and send a message.
        // These all fail if the contact has not been saved before.

        // Opens a connection explictly to another peer
        error_t open(const bhop::node_id_t& peer) {
            if (!m_is_initialized) [[unlikely]] {
                return ERR_INVALID_STATE;
            }

            if (!is_contact_stored(peer)) [[unlikely]] {
                return ERR_CONTACT_NOT_EXIST;
            }

            return m_sessions.open(peer);
        }

        // close drops all received packets up to that point.
        error_t close(const bhop::node_id_t& peer) {
            if (!m_is_initialized) [[unlikely]] {
                return ERR_INVALID_STATE;
            }

            if (!is_contact_stored(peer)) [[unlikely]] {
                return ERR_CONTACT_NOT_EXIST;
            }

            return m_sessions.close(peer);
        }

        // Send a message to a peer. If a connection does not exist with a peer,
        // it tries to open a session before sending the message.
        error_t send(const bhop::node_id_t& peer, std::span<const uint8_t> msg) {
            if (!m_is_initialized) [[unlikely]] {
                return ERR_INVALID_STATE;
            }

            if (!is_contact_stored(peer)) [[unlikely]] {
                return ERR_CONTACT_NOT_EXIST;
            }

            return m_sessions.send(peer, msg, m_config.transport);
        }

        // NOTE: For recption of messages, a callback is registered in init(...) and that is called when a message is
        // received. A span to the received message and the node ID of the sender node are passed to the callback.

        // Add a contact with its ID
        error_t add_contact(const bhop::node_id_t& node_id) {
            if (!m_is_initialized) [[unlikely]] {
                return ERR_INVALID_STATE;
            }

            // Find the first free slot in the file by getting the first 0 bit in the file header bitmask
            auto index = utils::get_index_of_first_0_bit(m_contacts_header);
            if (index == std::nullopt) [[unlikely]] {
                // All bits are set. No free slot
                return ERR_CONTACT_LIST_FULL;
            }

            // Construct the new contact and write back to the file with the index as the file offset
            const types::contact_slot_t contact = {.node_id = node_id, .handshake_counter = 0};
            m_config.filesystem.write(types::file_t::CONTACTS,
                                      utils::get_const_byte_span(contact),
                                      CONTACTS_FILE_SLOTS_OFFSET + (index.value() * sizeof(contact)));

            // Mark slot as used and write back header to the file
            m_contacts_header[index.value() / 8] |= 1UL << (index.value() % 8);
            m_config.filesystem.write(types::file_t::CONTACTS, utils::get_const_byte_span(m_contacts_header), 0);

            return ERR_OK;
        }

        // Remove a contact with its ID
        error_t delete_contact(const bhop::node_id_t& node_id) {
            if (!m_is_initialized) [[unlikely]] {
                return ERR_INVALID_STATE;
            }

            // TODO: Handle scanning of file to check for the contact's location to delete
            (void)node_id;

            // Contact is not on this device
            return ERR_CONTACT_NOT_EXIST;
        }

        [[nodiscard]] bool is_contact_stored(const bhop::node_id_t& node_id) const {
            if (!m_is_initialized) [[unlikely]] {
                return false;
            }

            // TODO: Handle scanning of file to check for the contact's existence
            (void)node_id;

            // Contact is not on this device
            return false;
        }

        // Gets the number of stored contacts. Don't need to say anything else
        [[nodiscard]] uint32_t get_num_contacts() const {
            return utils::count_set_bits(m_contacts_header);
        }

        // Get our node ID. Self explantory
        [[nodiscard]] const bhop::node_id_t& get_our_node_id() const {
            return m_device_identity.device_node_id;
        }

        // Gets the debug counter. Pretty self explanatory
        [[nodiscard]] uint32_t get_debug_counter() const {
            return m_debug_counter;
        }

        // NOTE: These getters will return all 0s if called when the node hasn't been initialized

    private:
        bool     m_is_initialized{};
        uint32_t m_debug_counter{};

        config_t<transport, filesystem, timers> m_config{};

        // The network dedupe cache of seen packet IDs
        dedupe::cache_t<system> m_cache{};

        // The details of the config file. Read once at boot
        types::config_file_t m_device_identity{};

        // The contacts file header. Used as a file cache
        types::contacts_file_header_t m_contacts_header{};

        // Handles all events related to sessions
        session_t m_sessions{};

        // Where the contact slots start in the contacts file
        static constexpr uint32_t CONTACTS_FILE_SLOTS_OFFSET = sizeof(types::contacts_file_header_t);

        void cleanup() {
            m_cache.erase();
            m_sessions.close_all();
            m_config          = {};
            m_debug_counter   = {};
            m_device_identity = {};
            m_contacts_header = {};
            m_is_initialized  = false;
        }

        void one_time_setup() {
            // Generate the device's long term identity
            rng::get(m_device_identity.device_seed);

            // Derive the Ed25519 public key from the seed
            ed25519::get_pub_key_from_seed(m_device_identity.device_seed, m_device_identity.device_ed25519_pub_key);

            // Get the SHA256 of the Ed25519 public key
            std::array<uint8_t, 256 / 8> digest{};
            sha256::hash(m_device_identity.device_ed25519_pub_key, digest);

            // The device's node ID is the first 16 bytes of the SHA256 of the Ed25519 public key
            memcpy(m_device_identity.device_node_id.begin(), digest.begin(), m_device_identity.device_node_id.size());

            // We now have our complete device identity. Write back to the files
            m_config.filesystem.write(types::file_t::CONFIG, utils::get_const_byte_span(m_device_identity), 0);
            m_config.filesystem.write(types::file_t::CONTACTS, utils::get_const_byte_span(m_contacts_header), 0);
        }

        [[nodiscard]] bool decide_to_drop(std::span<const uint8_t> packet) {
            const auto* header = packet::get_header_of(packet);

            if (m_cache.is_packet_present(header->packet_id)) {
                // Packet is in the dedupe cache (we've seen it before. Drop)
                m_debug_counter++;
                return true;
            }

            // Extract the version and TTL from the frame byte
            const uint8_t version   = (header->frame >> bhop::VERSION_BIT_POS) & bhop::VERSION_BIT_MASK;
            const uint8_t hop_count = (header->frame >> bhop::HOP_COUNT_BIT_POS) & bhop::HOP_COUNT_BIT_MASK;
            if (version != bhop::BRIDGEHOP_VERSION || hop_count > config::MAX_HOPS_PER_PACKET) {
                // Packet is in the dedupe cache (we've seen it before. Drop)
                m_debug_counter++;
                return true;
            }

            // Validate the length of the packet for the different types where we know can only have a fixed size
            const auto packet_type = static_cast<types::packet_type_t>((header->frame >> bhop::PACKET_TYPE_BIT_POS) &
                                                                       bhop::PACKET_TYPE_BIT_MASK);
            switch (packet_type) {
                case types::packet_type_t::DATA:
                    // No-op. Data packets are variable length
                    break;
                case types::packet_type_t::HANDSHAKE:
                    if (packet.size() != bhop::HANDSHAKE_FULL_PACKET_SIZE) {
                        m_debug_counter++;
                        return true;
                    }
                    break;
                case types::packet_type_t::MESSAGE_ACK:
                    if (packet.size() != bhop::MESSAGE_ACK_FULL_PACKET_SIZE) {
                        m_debug_counter++;
                        return true;
                    }
                    break;
                case types::packet_type_t::CLOSE:
                    if (packet.size() != bhop::CLOSE_FULL_PACKET_SIZE) {
                        m_debug_counter++;
                        return true;
                    }
                    break;
            }

            // Validate the packet ID by rehashing the payload

            // Cache the packet ID only after the above have been validated
            // Those are validated first because they're the only parts of the packet not encrypted
            // or authenticated cryptographically. So we can and should perform basic checks on them.
            m_cache.insert_packet(header->packet_id);

            /**
             * 
Dropped silently, with no reply: unknown version, hop count above the maximum, wrong packet ID, unknown contact, bad signature, bad tag, replayed counter. Each increments an optional debug counter.
             * 
             */

            return false;
        }

        [[nodiscard]] bool is_packet_for_us(std::span<const uint8_t> packet) {
            const auto* header = packet::get_header_of(packet);
            if (header == nullptr) {
                return false;
            }
            return (m_device_identity.device_node_id == header->target_id);
        }

        static void on_packet_reception(void* arg, std::span<const uint8_t> packet) {
            node_t* node = static_cast<node_t*>(arg);

            // Decide whether to even process the packet or drop
            if (!node->decide_to_drop(packet)) {
                if (node->is_packet_for_us(packet)) {
                    // Process packet since addressed to us
                    node->m_sessions.process_packet(packet);
                } else {
                    // Retransmit packet since not addressed to us
                    // Get the random delay to send the packet after
                    uint32_t random = 0;
                    rng::get(utils::get_byte_span(random));

                    // Fold into the interval for retransmission of a packet
                    [[maybe_unused]] const uint32_t timeout_ms =
                        config::PROPAGATION_DELAY_MIN_MS +
                        ((static_cast<uint64_t>(random) *
                          (config::PROPAGATION_DELAY_MAX_MS - config::PROPAGATION_DELAY_MIN_MS + 1)) >>
                         32);

                    // TODO: Register the retransmission callback to fire after the random delay
                }
            }
        }
    };

} // namespace bhop::active
