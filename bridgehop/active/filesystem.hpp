#pragma once


#include "utils/types.hpp"
#include "utils/config.hpp"
#include "utils/common.hpp"
#include "active/types.hpp"
#include "utils/platform.hpp"

#include <cstring>
#include <cstdint>
#include <optional>


namespace bhop::active {

    template<platform::filesystem filesystem_t>
    class file_storage_t {
    public:
        explicit file_storage_t(filesystem_t& filesystem) : m_filesystem(filesystem) {
            // Get the number of contacts once at startup
            for (uint32_t i = 0; i < config::MAX_CONTACTS; i++) {
                contact_slot_t slot;
                m_filesystem.read(types::file_t::CONTACTS, utils::get_byte_span(slot), i * sizeof(contact_slot_t));
                if (slot.used) {
                    m_num_contacts++;
                }
            }
        }

        // Add a contact with its ID
        types::error_t add_contact(const types::node_id_t& node_id) {
            if (is_contact_stored(node_id)) [[unlikely]] {
                return types::error_t::ERR_CONTACT_ALREADY_EXISTS;
            }
            for (uint32_t i = 0; i < config::MAX_CONTACTS; i++) {
                contact_slot_t slot;
                m_filesystem.read(types::file_t::CONTACTS, utils::get_byte_span(slot), i * sizeof(contact_slot_t));
                if (!slot.used) {
                    // Construct the new contact and write back to the file with the index as the file offset
                    const contact_slot_t contact = {.used = true, .node_id = node_id, .handshake_counter = 0};
                    m_filesystem.write(
                        types::file_t::CONTACTS, utils::get_byte_span(contact), i * sizeof(contact_slot_t));
                    m_num_contacts++;
                    return types::error_t::ERR_OK;
                }
            }
            return types::error_t::ERR_CONTACT_LIST_FULL;
        }

        // Remove a contact with its ID
        types::error_t delete_contact(const types::node_id_t& node_id) {
            for (uint32_t i = 0; i < config::MAX_CONTACTS; i++) {
                contact_slot_t slot;
                m_filesystem.read(types::file_t::CONTACTS, utils::get_byte_span(slot), i * sizeof(contact_slot_t));
                if (slot.used && slot.node_id == node_id) {
                    slot.used = false;
                    m_filesystem.write(types::file_t::CONTACTS, utils::get_byte_span(slot), i * sizeof(contact_slot_t));
                    m_num_contacts--;
                    return types::error_t::ERR_OK;
                }
            }
            return types::error_t::ERR_CONTACT_NOT_EXIST;
        }

        // Checks if a contact is stored. Self explanatory
        [[nodiscard]] bool is_contact_stored(const types::node_id_t& node_id) {
            for (uint32_t i = 0; i < config::MAX_CONTACTS; i++) {
                contact_slot_t slot;
                m_filesystem.read(types::file_t::CONTACTS, utils::get_byte_span(slot), i * sizeof(contact_slot_t));
                if (slot.used && slot.node_id == node_id) {
                    return true;
                }
            }
            return false;
        }

        // Gets the number of contacts stored. Also self explanatory
        [[nodiscard]] uint32_t get_num_contacts() const {
            return m_num_contacts;
        }

        // Returns the byte offset of the given contatct's slot in the contacts file
        [[nodiscard]] std::optional<uint32_t> get_contact_byte_offset(const types::node_id_t& node_id) {
            for (uint32_t i = 0; i < config::MAX_CONTACTS; i++) {
                contact_slot_t slot;
                m_filesystem.read(types::file_t::CONTACTS, utils::get_byte_span(slot), i * sizeof(contact_slot_t));
                if (slot.used && slot.node_id == node_id) {
                    return i * sizeof(contact_slot_t);
                }
            }
            return std::nullopt;
        }

        // Gets the prefix of a given node ID
        [[nodiscard]] static types::node_id_prefix_t get_prefix(const types::node_id_t& node_id) {
            types::node_id_prefix_t prefix;
            std::memcpy(prefix.data(), node_id.data(), prefix.size());
            return prefix;
        }

        // These two are to be used together
        // This function returns the number of full IDs that start with this prefix
        [[nodiscard]] uint32_t get_num_contacts_matching_prefix(const types::node_id_prefix_t& prefix) {
            uint32_t num_contacts_matching_prefix = 0;
            for (uint32_t i = 0; i < config::MAX_CONTACTS; i++) {
                contact_slot_t slot;
                m_filesystem.read(types::file_t::CONTACTS, utils::get_byte_span(slot), i * sizeof(contact_slot_t));
                if (slot.used && get_prefix(slot.node_id) == prefix) {
                    num_contacts_matching_prefix++;
                }
            }
            return num_contacts_matching_prefix;
        }

        // This function returns the full node ID from a given prefix using the
        // indices gotten from calling get_num_contacts_matching_prefix(...)
        [[nodiscard]] std::optional<contact_slot_t> get_full_id_from_prefix(const types::node_id_prefix_t& prefix,
                                                                            uint32_t                       idx) {
            uint32_t contact_idx = 0;
            for (uint32_t i = 0; i < config::MAX_CONTACTS; i++) {
                contact_slot_t slot;
                m_filesystem.read(types::file_t::CONTACTS, utils::get_byte_span(slot), i * sizeof(contact_slot_t));
                if (slot.used && get_prefix(slot.node_id) == prefix) {
                    if (contact_idx == idx) {
                        return slot;
                    }
                    contact_idx++;
                }
            }
            return std::nullopt;
        }

    private:
        filesystem_t& m_filesystem;
        uint32_t      m_num_contacts = 0;
    };

} // namespace bhop::active
