#pragma once


#include "utils/types.hpp"
#include "utils/relay.hpp"
#include "utils/timer.hpp"
#include "utils/cache.hpp"
#include "utils/config.hpp"
#include "utils/packet.hpp"
#include "utils/common.hpp"
#include "active/types.hpp"
#include "active/session.hpp"
#include "utils/platform.hpp"

#include <bit>
#include <span>
#include <array>
#include <cstring>
#include <cstdint>
#include <optional>


namespace bhop::active {

    template<platform::transport   transport_t,
             platform::filesystem  filesystem_t,
             platform::timer       timers_t,
             platform::mutex       mutex_t,
             platform::aes_128_ccm aes_128_ccm_t,
             platform::ed25519     ed25519_t,
             platform::x25519      x25519_t,
             platform::rng         rng_t,
             platform::sha256      sha256_t,
             platform::system      system_t>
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

        // Initialize the library as an active node
        types::error_t init(const config_t<transport_t, filesystem_t, timers_t, mutex_t>& config) {
            if (m_is_initialized) {
                return types::error_t::ERR_INVALID_STATE;
            }

            if (config.event_sink == nullptr) {
                return types::error_t::ERR_INVALID_ARG;
            }

            // Copy passed in configuration
            m_config = config;

            // Initialize the mutex and take it
            m_config.mutex.init();
            m_config.mutex.take();

            // Initialize other used resources
            m_config.transport.init(on_packet_reception, this);
            m_config.filesystem.init();
            m_config.timer.init();

            // Initialize the sessions layer
            m_sessions.init(&m_config, &m_node_timer);

            if (m_config.is_first_boot) [[unlikely]] {
                // Perform one time setup on first boot
                one_time_setup();
            } else [[likely]] {
                // Validate the just read credentials
                if (auto ret = load_then_check_credentials(); ret != types::error_t::ERR_OK) {
                    m_config.mutex.give();
                    cleanup();
                    return ret;
                }
            }

            m_is_initialized = true;
            m_config.mutex.give();
            return types::error_t::ERR_OK;
        }

        // This tears down all active sessions when deinitializing the library.
        // It is also called from the destructor
        types::error_t deinit() {
            if (!m_is_initialized) {
                return types::error_t::ERR_INVALID_STATE;
            }
            cleanup();
            return types::error_t::ERR_OK;
        }

        // Open and close a session and send a message.
        // These all fail if the contact has not been saved before.

        // Opens a connection explictly to another peer
        types::error_t open(const types::node_id_t& peer) {
            if (!m_is_initialized) [[unlikely]] {
                return types::error_t::ERR_INVALID_STATE;
            }

            scoped_lock_t lock(m_config.mutex);
            if (!is_contact_in_filesystem(peer)) [[unlikely]] {
                return types::error_t::ERR_CONTACT_NOT_EXIST;
            }

            return m_sessions.open(peer);
        }

        // close drops all received packets up to that point.
        types::error_t close(const types::node_id_t& peer) {
            if (!m_is_initialized) [[unlikely]] {
                return types::error_t::ERR_INVALID_STATE;
            }

            scoped_lock_t lock(m_config.mutex);
            if (!is_contact_in_filesystem(peer)) [[unlikely]] {
                return types::error_t::ERR_CONTACT_NOT_EXIST;
            }

            return m_sessions.close(peer);
        }

        // Send a message to a peer. If a connection does not exist with a peer,
        // it tries to open a session before sending the message.
        types::error_t send(const types::node_id_t& peer, std::span<const uint8_t> msg) {
            if (!m_is_initialized) [[unlikely]] {
                return types::error_t::ERR_INVALID_STATE;
            }

            scoped_lock_t lock(m_config.mutex);
            if (!is_contact_in_filesystem(peer)) [[unlikely]] {
                return types::error_t::ERR_CONTACT_NOT_EXIST;
            }

            return m_sessions.send(peer, msg);
        }

        // NOTE: For recption of messages, a callback is registered in init(...) and that is called when a message is
        // received. A span to the received message and the node ID of the sender node are passed to the callback.

        // Add a contact with its ID
        types::error_t add_contact(const types::node_id_t& node_id) {
            if (!m_is_initialized) [[unlikely]] {
                return types::error_t::ERR_INVALID_STATE;
            }

            scoped_lock_t lock(m_config.mutex);
            if (is_contact_in_filesystem(node_id)) [[unlikely]] {
                return types::error_t::ERR_CONTACT_ALREADY_EXISTS;
            }

            // Find the first free slot in the file by getting the first 0 bit in the file header bitmask
            const auto index = utils::get_index_of_first_0_bit(m_contacts_header);
            if (index == std::nullopt || index.value() >= config::MAX_CONTACTS) [[unlikely]] {
                // All bits are set or all contact slots are used
                return types::error_t::ERR_CONTACT_LIST_FULL;
            }

            // Construct the new contact and write back to the file with the index as the file offset
            const contact_slot_t contact = {.node_id = node_id, .handshake_counter = 0};
            m_config.filesystem.write(types::file_t::CONTACTS,
                                      utils::get_byte_span(contact),
                                      CONTACTS_FILE_SLOTS_OFFSET +
                                          static_cast<uint32_t>(index.value() * sizeof(contact)));

            // Mark slot as used and write back header to the file
            m_contacts_header[index.value() / 8] |= static_cast<uint8_t>(1UL << (index.value() % 8));
            m_config.filesystem.write(types::file_t::CONTACTS, utils::get_byte_span(m_contacts_header), 0);

            return types::error_t::ERR_OK;
        }

        // Remove a contact with its ID
        types::error_t delete_contact(const types::node_id_t& node_id) {
            if (!m_is_initialized) [[unlikely]] {
                return types::error_t::ERR_INVALID_STATE;
            }
            scoped_lock_t lock(m_config.mutex);

            // Scan the header bitmask to determine which bits are set and which correspond to this contact
            for (auto& byte : m_contacts_header) {
                while (byte != 0) {
                    (void)node_id;
                }
            }

            // Contact is not stored
            return types::error_t::ERR_CONTACT_NOT_EXIST;
        }

        [[nodiscard]] bool is_contact_stored(const types::node_id_t& node_id) {
            if (!m_is_initialized) [[unlikely]] {
                return false;
            }
            scoped_lock_t lock(m_config.mutex);
            return is_contact_in_filesystem(node_id);
        }

        // Gets the number of stored contacts. Don't need to say anything else
        [[nodiscard]] std::optional<uint32_t> get_num_contacts() {
            if (!m_is_initialized) [[unlikely]] {
                return std::nullopt;
            }
            scoped_lock_t lock(m_config.mutex);
            return utils::count_set_bits(m_contacts_header);
        }

        // Get our node ID. Self explantory
        [[nodiscard]] std::optional<types::node_id_t> get_our_node_id() {
            if (!m_is_initialized) [[unlikely]] {
                return std::nullopt;
            }
            scoped_lock_t lock(m_config.mutex);
            return m_device_identity.node_id;
        }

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
        config_t<transport_t, filesystem_t, timers_t, mutex_t> m_config{};

        bool     m_is_initialized{};
        uint32_t m_debug_counter{};

        // The dedupe cache of previously seen packets
        dedupe::cache_t<system_t, config::DEDUPE_CACHE_SIZE> m_cache{};

        // Handles all timers and callback registration
        node_timer_t<mutex_t, timers_t, transport_t, true> m_node_timer{
            m_config.mutex, m_config.timer, m_config.transport};

        // The details of the config file. Read once at boot
        config_file_t m_device_identity{};

        // The contacts file header. Used as a file cache
        contacts_file_header_t m_contacts_header{};

        // Handles all events related to sessions
        session_t<transport_t,
                  filesystem_t,
                  timers_t,
                  mutex_t,
                  aes_128_ccm_t,
                  ed25519_t,
                  x25519_t,
                  rng_t,
                  sha256_t,
                  system_t>
            m_sessions{};

        // Where the contact slots start in the contacts file
        static constexpr uint32_t CONTACTS_FILE_SLOTS_OFFSET = sizeof(contacts_file_header_t);

        class scoped_lock_t {
        public:
            explicit scoped_lock_t(mutex_t& lock) : m_lock(lock) {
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
            mutex_t& m_lock;
        };

        void cleanup() {
            {
                scoped_lock_t lock(m_config.mutex);
                m_sessions.close_all();
                m_cache.erase();
                m_node_timer.cancel_all();
                system_t::secure_memset(utils::get_byte_span(m_device_identity));
                system_t::secure_memset(utils::get_byte_span(m_contacts_header));
                m_config.timer.deinit();
                m_config.filesystem.deinit();
                m_config.transport.deinit();
                m_debug_counter  = {};
                m_is_initialized = false;
            }
            m_config.mutex.deinit();
        }

        void one_time_setup() {
            // Generate the device's long term identity
            rng_t::get(m_device_identity.ed25519_seed);

            // Derive the Ed25519 public key from the seed
            ed25519_t::get_pub_key_from_seed(m_device_identity.ed25519_seed, m_device_identity.ed25519_pub_key);

            // Get the SHA256 of the Ed25519 public key
            types::sha256_digest_t digest{};
            sha256_t::hash(m_device_identity.ed25519_pub_key, digest);

            // The device's node ID is the first 16 bytes of the SHA256 of the Ed25519 public key
            std::memcpy(m_device_identity.node_id.data(), digest.data(), m_device_identity.node_id.size());

            // We now have our complete device identity. Write back to the files
            // The config file is written last so that in the event of power loss mid write, on the next boot,
            // the credentials check will fail and the application would be notified and redo the first boor check.
            m_config.filesystem.write(types::file_t::CONTACTS, utils::get_byte_span(m_contacts_header), 0);
            m_config.filesystem.write(types::file_t::CONFIG, utils::get_byte_span(m_device_identity), 0);
        }

        types::error_t load_then_check_credentials() {
            // Load the config file and contacts file header
            m_config.filesystem.read(types::file_t::CONFIG, utils::get_byte_span(m_device_identity), 0);
            m_config.filesystem.read(types::file_t::CONTACTS, utils::get_byte_span(m_contacts_header), 0);

            // Get the device's long term Ed25519 public key from the stored seed
            types::ed25519_key_t rederived_ed25519_pub_key;
            ed25519_t::get_pub_key_from_seed(m_device_identity.ed25519_seed, rederived_ed25519_pub_key);

            // Get the SHA256 of the Ed25519 public key
            types::sha256_digest_t digest;
            sha256_t::hash(rederived_ed25519_pub_key, digest);

            // The device's node ID is the first 16 bytes of the SHA256 of the Ed25519 public key
            types::node_id_t rederived_node_id;
            std::memcpy(rederived_node_id.data(), digest.data(), rederived_node_id.size());

            if ((rederived_node_id != m_device_identity.node_id) ||
                (rederived_ed25519_pub_key != m_device_identity.ed25519_pub_key)) {
                return types::error_t::ERR_INVALID_CREDENTIALS;
            }

            return types::error_t::ERR_OK;
        }

        bool is_contact_in_filesystem(const types::node_id_t& node_id) {
            // Scan the header bitmask to determine which bits are set and which correspond to this contact
            for (auto& byte : m_contacts_header) {
                while (byte != 0) {
                    (void)node_id;
                }
            }

            // Contact is not stored
            return false;
        }

        static void on_packet_reception(void* arg, std::span<uint8_t> packet) {
            auto* node = static_cast<node_t*>(arg);
            if (!node->m_is_initialized || packet.size() > config::MAX_PACKET_SIZE) {
                return;
            }
            scoped_lock_t lock(node->m_config.mutex);

            // Decide whether to drop the packet immediately or further check it
            if (utils::drop_or_cache_packet<sha256_t>(packet, node->m_cache, node->m_debug_counter)) {
                // Packet dropped.
                return;
            }

            const auto* header = packet::get_header_of(packet);
            if (header == nullptr) [[unlikely]] {
                node->m_debug_counter++;
                return;
            }

            // Determine whether we are the target of the packet
            if (node->m_device_identity.node_id == header->target_id) {
                // Check whether we have the sender saved. Drop packet if we don't know the sender
                if (node->is_contact_in_filesystem(header->sender_id)) {
                    // Process packet since addressed to us and we know the sender
                    node->m_sessions.process_packet(packet);
                } else {
                    // We don't have the sender's ID saved. Drop
                    node->m_debug_counter++;
                }
            } else {
                // Retransmit packet since not addressed to us
                utils::relay_packet<rng_t>(packet, node->m_node_timer, node->m_cache);
            }
        }
    };

} // namespace bhop::active
