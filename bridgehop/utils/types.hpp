#pragma once


#include "utils/bhop_constants.hpp"
#include "utils/common.hpp"
#include "utils/config.hpp"

#include <cstdint>
#include <variant>


namespace bhop::types {

    // All error codes used by this library
    enum class [[nodiscard]] error_t : uint8_t {
        ERR_OK = 0,
        ERR_INVALID_ARG,
        ERR_INVALID_STATE,
        ERR_SESSION_ALREADY_OPEN,
        ERR_SESSION_FAILED_TO_OPEN,
        ERR_CONTACT_ALREADY_EXISTS,
        ERR_CONTACT_NOT_EXIST,
        ERR_CONTACT_LIST_FULL,
        ERR_BUSY,
        ERR_SESSION_ALREADY_EXIST_WITH_PEER,
        ERR_SESSION_NOT_EXIST_WITH_PEER,
    };

    [[nodiscard]] constexpr const char* error_code_to_string(error_t error) {
        using enum error_t;
        switch (error) {
            case ERR_OK:
                return "ERR_OK";
            case ERR_INVALID_ARG:
                return "ERR_INVALID_ARG";
            case ERR_INVALID_STATE:
                return "ERR_INVALID_STATE";
            case ERR_SESSION_ALREADY_OPEN:
                return "ERR_SESSION_ALREADY_OPEN";
            case ERR_SESSION_FAILED_TO_OPEN:
                return "ERR_SESSION_FAILED_TO_OPEN";
            case ERR_CONTACT_ALREADY_EXISTS:
                return "ERR_CONTACT_ALREADY_EXISTS";
            case ERR_CONTACT_NOT_EXIST:
                return "ERR_CONTACT_NOT_EXIST";
            case ERR_CONTACT_LIST_FULL:
                return "ERR_CONTACT_LIST_FULL";
            case ERR_BUSY:
                return "ERR_BUSY";
            case ERR_SESSION_ALREADY_EXIST_WITH_PEER:
                return "ERR_SESSION_ALREADY_EXIST_WITH_PEER";
            case ERR_SESSION_NOT_EXIST_WITH_PEER:
                return "ERR_SESSION_NOT_EXIST_WITH_PEER";
            default:
                return "ERR_UNKNOWN";
        }
    }

} // namespace bhop::types
