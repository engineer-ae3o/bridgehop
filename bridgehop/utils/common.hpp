#pragma once


#include <bit>
#include <span>
#include <array>
#include <cstdint>
#include <cstddef>
#include <concepts>
#include <optional>


namespace bhop::utils {

    constexpr auto ceil_div(std::unsigned_integral auto top, std::unsigned_integral auto bottom) {
        return (static_cast<decltype(bottom)>(top) + (bottom - 1)) / bottom;
    }

    template<typename T>
    constexpr std::span<uint8_t> get_byte_span(T& object) {
        return std::span<uint8_t>{reinterpret_cast<uint8_t*>(&object), sizeof(object)};
    }

    template<typename T>
    constexpr std::span<const uint8_t> get_byte_span(const T& object) {
        return std::span<const uint8_t>{reinterpret_cast<const uint8_t*>(&object), sizeof(object)};
    }

} // namespace bhop::utils
