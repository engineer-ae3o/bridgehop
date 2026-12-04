#pragma once


#include "utils/mutex.hpp"
#include "utils/types.hpp"
#include "utils/relay.hpp"
#include "utils/timer.hpp"
#include "utils/cache.hpp"
#include "utils/config.hpp"
#include "utils/common.hpp"
#include "active/types.hpp"
#include "active/session.hpp"
#include "utils/platform.hpp"
#include "active/filesystem.hpp"

#include <span>
#include <cstring>
#include <cstdint>
#include <optional>
#include <expected>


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

            // Get the random packet ID salt
            rng_t::get(utils::get_byte_span(m_packet_id_salt));

            m_is_initialized = true;
            m_config.mutex.give();
            return types::error_t::ERR_OK;
        }

        // This tears down all active sessions when deinitializing the library
        types::error_t deinit() {
            if (!m_is_initialized) {
                return types::error_t::ERR_INVALID_STATE;
            }
            cleanup();
            return types::error_t::ERR_OK;
        }

        // Open and close a session and send a message.
        // These all fail if the contact has not been saved before.

        // Open a connection explictly to another peer
        types::error_t open(const types::node_id_t& peer) {
            if (!m_is_initialized) [[unlikely]] {
                return types::error_t::ERR_INVALID_STATE;
            }

            utils::scoped_lock_t lock(m_config.mutex);
            if (peer == m_device_identity.node_id) [[unlikely]] {
                return types::error_t::ERR_INVALID_ARG;
            }
            if (!m_storage.is_contact_stored(peer)) [[unlikely]] {
                return types::error_t::ERR_CONTACT_NOT_EXIST;
            }

            return m_sessions.open(peer);
        }

        // close drops session with peer. If the session is pending, we'll be unable to send
        // a close packet to our peer, so the session would be unable to be closed. Setting
        // `forcefully_drop_session` to true causes us to erase all our state with that peer
        // without sending anything to them. This does mean that we will ignore all packets from
        // them until they send a new handshake. And they won't realize this till they timeout
        // So setting it is not recommended unless an immediate shutdown is needed
        types::error_t close(const types::node_id_t& peer, bool forcefully_drop_session = false) {
            if (!m_is_initialized) [[unlikely]] {
                return types::error_t::ERR_INVALID_STATE;
            }

            utils::scoped_lock_t lock(m_config.mutex);
            if (peer == m_device_identity.node_id) [[unlikely]] {
                return types::error_t::ERR_INVALID_ARG;
            }
            if (!m_storage.is_contact_stored(peer)) [[unlikely]] {
                return types::error_t::ERR_CONTACT_NOT_EXIST;
            }

            return m_sessions.close(peer, types::close_reason_t::CLOSED_BY_USER, forcefully_drop_session);
        }

        // Send a message to a peer. Attempts to open a session if none exists with the peer
        // Returns the ID of the sent message while it waits for a confirmation from the peer
        [[nodiscard]] std::expected<msg_id_t, types::error_t> send(const types::node_id_t&  peer,
                                                                   std::span<const uint8_t> msg) {
            if (!m_is_initialized) [[unlikely]] {
                return std::unexpected(types::error_t::ERR_INVALID_STATE);
            }

            utils::scoped_lock_t lock(m_config.mutex);
            if (peer == m_device_identity.node_id) [[unlikely]] {
                return std::unexpected(types::error_t::ERR_INVALID_ARG);
            }
            if (!m_storage.is_contact_stored(peer)) [[unlikely]] {
                return std::unexpected(types::error_t::ERR_CONTACT_NOT_EXIST);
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

            utils::scoped_lock_t lock(m_config.mutex);
            if (node_id == m_device_identity.node_id) [[unlikely]] {
                return types::error_t::ERR_INVALID_ARG;
            }

            return m_storage.add_contact(node_id);
        }

        // Remove a contact with its ID
        types::error_t delete_contact(const types::node_id_t& node_id) {
            if (!m_is_initialized) [[unlikely]] {
                return types::error_t::ERR_INVALID_STATE;
            }

            utils::scoped_lock_t lock(m_config.mutex);
            if (node_id == m_device_identity.node_id) [[unlikely]] {
                return types::error_t::ERR_INVALID_ARG;
            }
            // Close any session we may have with this contact before deletion
            (void)m_sessions.close(node_id);

            return m_storage.delete_contact(node_id);
        }

        [[nodiscard]] bool is_contact_stored(const types::node_id_t& node_id) {
            if (!m_is_initialized) [[unlikely]] {
                return false;
            }

            utils::scoped_lock_t lock(m_config.mutex);
            if (node_id == m_device_identity.node_id) [[unlikely]] {
                return false;
            }

            return m_storage.is_contact_stored(node_id);
        }

        // Gets the number of stored contacts. Don't need to say anything else
        [[nodiscard]] std::optional<uint32_t> get_num_contacts() {
            if (!m_is_initialized) [[unlikely]] {
                return std::nullopt;
            }
            utils::scoped_lock_t lock(m_config.mutex);
            return m_storage.get_num_contacts();
        }

        // Gets our node ID. Self explantory
        [[nodiscard]] std::optional<types::node_id_t> get_our_node_id() {
            if (!m_is_initialized) [[unlikely]] {
                return std::nullopt;
            }
            utils::scoped_lock_t lock(m_config.mutex);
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
        // Has to be created first since some other members hold a reference to its members
        config_t<transport_t, filesystem_t, timers_t, mutex_t> m_config{};

        bool     m_is_initialized{};
        uint32_t m_debug_counter{};

        // The dedupe cache of previously seen packets
        dedupe::cache_t<system_t, config::DEDUPE_CACHE_SIZE> m_cache{};

        // Random salt generated at init used for packet ID hashing
        types::sha256_salt_t m_packet_id_salt{};

        // The data in the config file. Read once at init
        config_file_t m_device_identity{};

        // Abstracts file operations
        file_storage_t<filesystem_t> m_storage{m_config.filesystem};

        // Handles all timers and callback registration
        node_timer_t<mutex_t, timers_t, transport_t, true> m_node_timer{
            m_config.mutex, m_config.timer, m_config.transport};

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
            m_sessions{
                m_device_identity, m_storage, m_packet_id_salt, m_cache, m_node_timer, m_config, m_debug_counter};

        void cleanup() {
            {
                utils::scoped_lock_t lock(m_config.mutex);
                m_sessions.close_all();
                m_cache.erase();
                m_node_timer.cancel_all();
                system_t::secure_memset(utils::get_byte_span(m_device_identity));
                system_t::secure_memset(utils::get_byte_span(m_packet_id_salt));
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
            sha256_t::hash(m_device_identity.ed25519_pub_key, {}, digest);

            // The device's node ID is the first couple of bytes of the SHA256 of the Ed25519 public key
            std::memcpy(m_device_identity.node_id.data(), digest.data(), m_device_identity.node_id.size());

            // Set the starting handshake counter value
            m_device_identity.handshake_counter = constants::DEVICE_STARTING_HANDSHAKE_COUNTER;

            // We now have our complete device identity. Write back to the config file
            m_config.filesystem.write(types::file_t::CONFIG, utils::get_byte_span(m_device_identity), 0);

            // Zero out the contacts file
            for (uint32_t i = 0; i < config::MAX_CONTACTS; i++) {
                // Construct the new contact and write back to the file with the index as the file offset
                const contact_slot_t contact = {};
                m_config.filesystem.write(
                    types::file_t::CONTACTS, utils::get_byte_span(contact), i * sizeof(contact_slot_t));
            }
        }

        types::error_t load_then_check_credentials() {
            // Load the config file
            m_config.filesystem.read(types::file_t::CONFIG, utils::get_byte_span(m_device_identity), 0);

            // Get the device's long term Ed25519 public key from the stored seed
            types::ed25519_key_t rederived_ed25519_pub_key;
            ed25519_t::get_pub_key_from_seed(m_device_identity.ed25519_seed, rederived_ed25519_pub_key);

            // Get the SHA256 of the Ed25519 public key
            types::sha256_digest_t digest;
            sha256_t::hash(rederived_ed25519_pub_key, {}, digest);

            // The device's node ID is the first 12 bytes of the SHA256 of the Ed25519 public key
            types::node_id_t rederived_node_id;
            std::memcpy(rederived_node_id.data(), digest.data(), rederived_node_id.size());

            if ((rederived_node_id != m_device_identity.node_id) ||
                (rederived_ed25519_pub_key != m_device_identity.ed25519_pub_key) ||
                (m_device_identity.handshake_counter < constants::DEVICE_STARTING_HANDSHAKE_COUNTER)) {
                return types::error_t::ERR_INVALID_CREDENTIALS;
            }

            return types::error_t::ERR_OK;
        }

        static void on_packet_reception(void* arg, std::span<const uint8_t> packet) {
            auto* node = static_cast<node_t*>(arg);
            if (!node->m_is_initialized) {
                return;
            }
            utils::scoped_lock_t lock(node->m_config.mutex);

            if (packet.size() < constants::MINIMUM_PACKET_SIZE || packet.size() > config::TRANSPORT_MTU_BYTES) {
                node->m_debug_counter++;
                return;
            }

            // Decide whether to drop the packet immediately or further process it
            if (utils::drop_or_cache_packet<sha256_t>(
                    packet, node->m_cache, node->m_debug_counter, node->m_packet_id_salt)) {
                // Packet dropped.
                return;
            }

            // Process the packet further and determine whether its for us or to be relayed still
            if (!node->m_sessions.is_packet_for_us(packet)) {
                // Retransmit packet since not addressed to us
                utils::relay_packet<sha256_t, rng_t>(packet, node->m_node_timer, node->m_cache, node->m_packet_id_salt);
            }
        }
    };

} // namespace bhop::active
