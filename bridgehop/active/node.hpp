#pragma once


#include "utils/types.hpp"
#include "utils/relay.hpp"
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

    template<platform::transport   transport,
             platform::filesystem  filesystem,
             platform::timer       timers,
             platform::mutex       mutex,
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
            cleanup();
        }

        node_t(const node_t&)            = delete;
        node_t& operator=(const node_t&) = delete;
        node_t(node_t&&)                 = delete;
        node_t& operator=(node_t&&)      = delete;

        using enum ::bhop::types::error_t;
        using error_t = ::bhop::types::error_t;
        using file_t  = ::bhop::types::file_t;

        // Initialize the library as an active node
        error_t init(const types::config_t<transport, filesystem, timers, mutex>& config) {
            if (m_is_initialized) {
                return ERR_INVALID_STATE;
            }

            if (config.event_sink == nullptr) {
                return ERR_INVALID_ARG;
            }

            // Copy passed in configuration
            m_config = config;

            // The mutex lifetime is handled manually because we have to end it before calling cleanup()
            m_config.mutex.take();

            // Initialize the sessions layer
            m_sessions.init(&m_config);

            if (m_config.is_first_boot) [[unlikely]] {
                // Perform one time setup on first boot
                one_time_setup();
            } else [[likely]] {
                // Load the config file and contacts file header and cache them since not first boot
                m_config.filesystem.read(file_t::CONFIG, utils::get_byte_span(m_device_identity), 0);
                m_config.filesystem.read(file_t::CONTACTS, utils::get_byte_span(m_contacts_header), 0);

                // Validate the just read credentials
                if (auto ret = check_credentials(); ret != ERR_OK) {
                    m_config.mutex.give();
                    cleanup();
                    return ret;
                }
            }

            // Register our packet received callback
            m_config.transport.register_recv_cb(on_packet_reception, this);
            m_is_initialized = true;

            m_config.mutex.give();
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

            scoped_lock_t lock(m_config.mutex);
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

            scoped_lock_t lock(m_config.mutex);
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

            scoped_lock_t lock(m_config.mutex);
            return m_sessions.send(peer, msg);
        }

        // NOTE: For recption of messages, a callback is registered in init(...) and that is called when a message is
        // received. A span to the received message and the node ID of the sender node are passed to the callback.

        // Add a contact with its ID
        error_t add_contact(const bhop::node_id_t& node_id) {
            if (!m_is_initialized) [[unlikely]] {
                return ERR_INVALID_STATE;
            }

            if (is_contact_stored(node_id)) [[unlikely]] {
                return ERR_CONTACT_ALREADY_EXISTS;
            }
            scoped_lock_t lock(m_config.mutex);

            // Find the first free slot in the file by getting the first 0 bit in the file header bitmask
            const auto index = utils::get_index_of_first_0_bit(m_contacts_header);
            if (index == std::nullopt || index.value() >= config::MAX_CONTACTS) [[unlikely]] {
                // All bits are set or all contact slots are used
                return ERR_CONTACT_LIST_FULL;
            }

            // Construct the new contact and write back to the file with the index as the file offset
            const types::contact_slot_t contact = {.node_id = node_id, .handshake_counter = 0};
            m_config.filesystem.write(file_t::CONTACTS,
                                      utils::get_const_byte_span(contact),
                                      CONTACTS_FILE_SLOTS_OFFSET +
                                          static_cast<uint32_t>(index.value() * sizeof(contact)));

            // Mark slot as used and write back header to the file
            m_contacts_header[index.value() / 8] |= static_cast<uint8_t>(1UL << (index.value() % 8));
            m_config.filesystem.write(file_t::CONTACTS, utils::get_const_byte_span(m_contacts_header), 0);

            return ERR_OK;
        }

        // Remove a contact with its ID
        error_t delete_contact(const bhop::node_id_t& node_id) {
            if (!m_is_initialized) [[unlikely]] {
                return ERR_INVALID_STATE;
            }
            scoped_lock_t lock(m_config.mutex);

            // TODO: Handle scanning of file to check for the contact's location to delete
            (void)node_id;

            // Contact is not on this device
            return ERR_CONTACT_NOT_EXIST;
        }

        [[nodiscard]] bool is_contact_stored(const bhop::node_id_t& node_id) {
            if (!m_is_initialized) [[unlikely]] {
                return false;
            }
            scoped_lock_t lock(m_config.mutex);

            // TODO: Handle scanning of file to check for the contact's existence
            (void)node_id;

            // Contact is not on this device
            return false;
        }

        // Gets the number of stored contacts. Don't need to say anything else
        [[nodiscard]] uint32_t get_num_contacts() {
            scoped_lock_t lock(m_config.mutex);
            return utils::count_set_bits(m_contacts_header);
        }

        // Get our node ID. Self explantory
        [[nodiscard]] const bhop::node_id_t& get_our_node_id() const {
            // No need to take a lock. The node ID is read-only after boot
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

        types::config_t<transport, filesystem, timers, mutex> m_config{};

        // The dedupe cache of previously seen packets
        dedupe::cache_t<system, config::DEDUPE_CACHE_SIZE> m_cache{};

        // The details of the config file. Read once at boot
        types::config_file_t m_device_identity{};

        // The contacts file header. Used as a file cache
        types::contacts_file_header_t m_contacts_header{};

        // Handles all events related to sessions
        session_t<transport, filesystem, timers, mutex, aes_128_ccm, ed25519, x25519, rng, sha256, system> m_sessions{};

        // Where the contact slots start in the contacts file
        static constexpr uint32_t CONTACTS_FILE_SLOTS_OFFSET = sizeof(types::contacts_file_header_t);

        class scoped_lock_t {
        public:
            explicit scoped_lock_t(mutex& lock) : m_lock(lock) {
                m_lock.take();
            }
            ~scoped_lock_t() {
                m_lock.give();
            }

            scoped_lock_t(scoped_lock_t&&)                 = delete;
            scoped_lock_t(const scoped_lock_t&)            = delete;
            scoped_lock_t& operator=(scoped_lock_t&&)      = delete;
            scoped_lock_t& operator=(const scoped_lock_t&) = delete;

        private:
            mutex& m_lock;
        };

        void cleanup() {
            {
                scoped_lock_t lock(m_config.mutex);
                m_sessions.close_all();
                m_cache.erase();
                system::secure_memset(utils::get_byte_span(m_device_identity));
                system::secure_memset(utils::get_byte_span(m_contacts_header));
                m_debug_counter = {};
            }
            m_config         = {};
            m_is_initialized = false;
        }

        void one_time_setup() {
            // Generate the device's long term identity
            rng::get(m_device_identity.device_ed25519_seed);

            // Derive the Ed25519 public key from the seed
            ed25519::get_pub_key_from_seed(m_device_identity.device_ed25519_seed,
                                           m_device_identity.device_ed25519_pub_key);

            // Get the SHA256 of the Ed25519 public key
            bhop::sha256_digest_t digest{};
            sha256::hash(m_device_identity.device_ed25519_pub_key, digest);

            // The device's node ID is the first 16 bytes of the SHA256 of the Ed25519 public key
            std::memcpy(
                m_device_identity.device_node_id.data(), digest.data(), m_device_identity.device_node_id.size());

            // We now have our complete device identity. Write back to the files
            m_config.filesystem.write(file_t::CONFIG, utils::get_const_byte_span(m_device_identity), 0);
            m_config.filesystem.write(file_t::CONTACTS, utils::get_const_byte_span(m_contacts_header), 0);
        }

        error_t check_credentials() {
            // Get the device's long term Ed25519 public key from the stored seed
            bhop::ed25519_key_t rederived_ed25519_pub_key;
            ed25519::get_pub_key_from_seed(m_device_identity.device_ed25519_seed, rederived_ed25519_pub_key);

            // Get the SHA256 of the Ed25519 public key
            bhop::sha256_digest_t digest;
            sha256::hash(rederived_ed25519_pub_key, digest);

            // The device's node ID is the first 16 bytes of the SHA256 of the Ed25519 public key
            bhop::node_id_t rederived_node_id;
            std::memcpy(rederived_node_id.data(), digest.data(), rederived_node_id.size());

            if ((rederived_node_id != m_device_identity.device_node_id) ||
                (rederived_ed25519_pub_key != m_device_identity.device_ed25519_pub_key)) {
                return ERR_INVALID_CREDENTIALS;
            }

            return ERR_OK;
        }

        static void on_packet_reception(void* arg, std::span<uint8_t> packet) {
            auto* node = static_cast<node_t*>(arg);
            if (!node->m_is_initialized || packet.size() > config::MAX_PACKET_SIZE) {
                return;
            }
            scoped_lock_t lock(node->m_config.mutex);

            // Decide whether to drop the packet immediately or further check it
            if (utils::drop_or_cache_packet<system, config::DEDUPE_CACHE_SIZE, sha256>(
                    packet, node->m_cache, node->m_debug_counter)) {
                // Packet dropped. Return. Nothing to do
                return;
            }

            const auto* header = packet::get_header_of(packet);
            if (header == nullptr) [[unlikely]] {
                node->m_debug_counter++;
                return;
            }

            // Determine whether we are the target of the packet
            if (node->m_device_identity.device_node_id == header->target_id) {
                // Check whether we have the sender saved. Drop packet if we don't know the sender
                if (node->is_contact_stored(header->sender_id)) {
                    // Process packet since addressed to us and we know the sender
                    node->m_sessions.process_packet(packet);
                } else {
                    // We don't have the sender's ID saved. Drop
                    node->m_debug_counter++;
                }
            } else {
                // Retransmit packet since not addressed to us
                utils::relay_packet<rng>(packet, node->m_config.transport, node->m_config.timer);
            }
        }
    };

} // namespace bhop::active
