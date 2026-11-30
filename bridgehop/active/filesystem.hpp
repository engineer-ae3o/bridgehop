#pragma once


#include "utils/types.hpp"
#include "utils/config.hpp"
#include "utils/common.hpp"
#include "active/types.hpp"
#include "utils/platform.hpp"

#include <cstdint>
#include <optional>


namespace bhop::active {

    template<platform::filesystem filesystem_t>
    class file_storage_t {
    public:
        explicit file_storage_t(filesystem_t& storage, contacts_file_header_t& contacts_header)
            : m_storage(storage), m_contacts_header(contacts_header) {
        }

        // Add a contact with its ID
        types::error_t add_contact(const types::node_id_t& node_id) {
            if (is_contact_stored(node_id)) [[unlikely]] {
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
            m_storage.write(types::file_t::CONTACTS,
                            utils::get_byte_span(contact),
                            CONTACTS_FILE_SLOTS_OFFSET + static_cast<uint32_t>(index.value() * sizeof(contact)));

            // Mark slot as used and write back header to the file
            m_contacts_header[index.value() / 8] |= static_cast<uint8_t>(1UL << (index.value() % 8));
            m_storage.write(types::file_t::CONTACTS, utils::get_byte_span(m_contacts_header), 0);

            return types::error_t::ERR_OK;
        }

        // TODO: Implement delete_contact(...), is_contact_stored(...),
        // get_num_contacts_matching_prefix(...) and get_full_id_from_prefix(...)

        // Remove a contact with its ID
        types::error_t delete_contact(const types::node_id_t& node_id) {
            // Scan the header bitmask to determine which bits are set and which correspond to this contact
            for (const auto& byte : m_contacts_header) {
                while (byte != 0) {
                    (void)node_id;
                }
            }

            // Contact is not stored
            return types::error_t::ERR_CONTACT_NOT_EXIST;
        }

        bool is_contact_stored(const types::node_id_t& node_id) {
            // Scan the header bitmask to determine which bits are set and which correspond to this contact
            for (const auto& byte : m_contacts_header) {
                while (byte != 0) {
                    (void)node_id;
                }
            }

            // Contact is not stored
            return false;
        }

        // Returns the byte offset of the given node in the contacts file
        // It works because, for a given contact, the node ID is stored first then its handshake counter
        uint32_t get_contact_byte_offset(const types::node_id_t& node_id) {
            (void)node_id;
            return 0;
        }

        // These two are to be used together
        // This function returns the number of full IDs that start with this prefix
        uint32_t get_num_contacts_matching_prefix(const types::node_id_prefix_t& node_id_prefix) {
            uint32_t found = 0;

            for (const auto& byte : m_contacts_header) {
                while (byte != 0) {
                    (void)node_id_prefix;
                }
            }

            return found;
        }

        // This function returns the full node ID from a given prefix using the
        // indices gotten from calling get_num_contacts_matching_prefix(...)
        contact_slot_t get_full_id_from_prefix(const types::node_id_prefix_t& node_id_prefix, uint32_t idx) {
            (void)node_id_prefix;
            (void)idx;
            return {};
        }

    private:
        filesystem_t&           m_storage;
        contacts_file_header_t& m_contacts_header;

        // Where the contact slots start in the contacts file
        static constexpr uint32_t CONTACTS_FILE_SLOTS_OFFSET = sizeof(contacts_file_header_t);
    };

} // namespace bhop::active
