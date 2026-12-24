#pragma once


#include "utils/types.hpp"
#include "utils/config.hpp"
#include "utils/common.hpp"
#include "active/types.hpp"
#include "utils/platform.hpp"

#include <ranges>
#include <cstring>
#include <cstdint>
#include <optional>


namespace bhop::active {

    template<platform::filesystem filesystem_t>
    class file_storage_t {
    public:
        explicit file_storage_t(filesystem_t& filesystem) : m_filesystem(filesystem) {
        }

        // Load the contacts file into ram
        void init(bool is_first_boot) {
            if (is_first_boot) [[unlikely]] {
                // Zero out the contacts file
                m_filesystem.write(types::file_t::CONTACTS, utils::get_byte_span(m_contacts_file), 0);
            } else [[likely]] {
                // Load the contacts file
                m_filesystem.read(types::file_t::CONTACTS, utils::get_byte_span(m_contacts_file), 0);
            }
        }

        // Zero out our ram copy
        void deinit() {
            m_contacts_file = {};
        }

        // Add a contact with its ID
        types::error_t add_contact(const types::node_id_t& node_id) {
            if (is_contact_stored(node_id)) [[unlikely]] {
                return types::error_t::ERR_CONTACT_ALREADY_EXISTS;
            }
            for (uint32_t i = 0; i < config::MAX_CONTACTS; i++) {
                if (!m_contacts_file[i].used) {
                    // Construct the new contact
                    const contact_slot_t contact = {
                        .used              = true,
                        .node_id           = node_id,
                        .handshake_counter = 0,
                    };
                    // Update the file first
                    m_filesystem.write(
                        types::file_t::CONTACTS, utils::get_byte_span(contact), i * sizeof(contact_slot_t));
                    // Update our ram copy
                    m_contacts_file[i] = contact;
                    return types::error_t::ERR_OK;
                }
            }
            return types::error_t::ERR_CONTACT_LIST_FULL;
        }

        // Remove a contact with its ID
        types::error_t delete_contact(const types::node_id_t& node_id) {
            for (uint32_t i = 0; i < config::MAX_CONTACTS; i++) {
                if (m_contacts_file[i].used && m_contacts_file[i].node_id == node_id) {
                    // Construct an empty contact slot
                    constexpr contact_slot_t contact = {
                        .used              = false,
                        .node_id           = {},
                        .handshake_counter = 0,
                    };
                    // Update the file first
                    m_filesystem.write(
                        types::file_t::CONTACTS, utils::get_byte_span(contact), i * sizeof(contact_slot_t));
                    // Update our ram copy
                    m_contacts_file[i] = contact;
                    return types::error_t::ERR_OK;
                }
            }
            return types::error_t::ERR_CONTACT_NOT_EXIST;
        }

        // Update the handshake counter for a given peer
        types::error_t update_peer_handshake_counter(const types::node_id_t& node_id, uint64_t handshake_counter) {
            for (uint32_t i = 0; i < config::MAX_CONTACTS; i++) {
                if (m_contacts_file[i].used && m_contacts_file[i].node_id == node_id) {
                    // Create the updated contact slot for the peer
                    const contact_slot_t contact = {
                        .used              = true,
                        .node_id           = node_id,
                        .handshake_counter = handshake_counter,
                    };
                    // Update the file first
                    m_filesystem.write(
                        types::file_t::CONTACTS, utils::get_byte_span(contact), i * sizeof(contact_slot_t));
                    // Update our ram copy
                    m_contacts_file[i] = contact;
                    return types::error_t::ERR_OK;
                }
            }
            return types::error_t::ERR_CONTACT_NOT_EXIST;
        }

        // Checks if a contact is stored. Self explanatory
        [[nodiscard]] bool is_contact_stored(const types::node_id_t& node_id) const {
            for (uint32_t i = 0; i < config::MAX_CONTACTS; i++) {
                if (m_contacts_file[i].used && m_contacts_file[i].node_id == node_id) {
                    return true;
                }
            }
            return false;
        }

        // Gets the number of contacts stored. Also self explanatory
        [[nodiscard]] uint32_t get_num_contacts() const {
            uint32_t num_contacts = 0;
            for (uint32_t i = 0; i < config::MAX_CONTACTS; i++) {
                if (m_contacts_file[i].used) {
                    num_contacts++;
                }
            }
            return num_contacts;
        }

        // These two are to be used together
        // This function returns the number of full IDs that start with this prefix
        [[nodiscard]] uint32_t get_num_contacts_matching_prefix(const types::node_id_prefix_t& prefix) const {
            uint32_t num_contacts_matching_prefix = 0;
            for (uint32_t i = 0; i < config::MAX_CONTACTS; i++) {
                if (m_contacts_file[i].used && get_prefix(m_contacts_file[i].node_id) == prefix) {
                    num_contacts_matching_prefix++;
                }
            }
            return num_contacts_matching_prefix;
        }

        // This function returns the full node ID from a given prefix using the
        // indices gotten from calling get_num_contacts_matching_prefix(...)
        [[nodiscard]] std::optional<contact_slot_t> get_full_id_from_prefix(const types::node_id_prefix_t& prefix,
                                                                            uint32_t                       idx) const {
            uint32_t contact_idx = 0;
            for (uint32_t i = 0; i < config::MAX_CONTACTS; i++) {
                if (m_contacts_file[i].used && get_prefix(m_contacts_file[i].node_id) == prefix) {
                    if (contact_idx == idx) {
                        return m_contacts_file[i];
                    }
                    contact_idx++;
                }
            }
            return std::nullopt;
        }

        // Gets the prefix of a given node ID
        [[nodiscard]] static constexpr types::node_id_prefix_t get_prefix(const types::node_id_t& node_id) {
            types::node_id_prefix_t prefix;
            std::ranges::copy_n(node_id.begin(), prefix.size(), prefix.begin());
            return prefix;
        }

    private:
        filesystem_t& m_filesystem;

        std::array<contact_slot_t, config::MAX_CONTACTS> m_contacts_file{};
    };

} // namespace bhop::active
