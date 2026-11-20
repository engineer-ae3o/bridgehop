// utils/common.hpp: arithmetic and bit helpers

#define DOCTEST_CONFIG_NO_EXCEPTIONS_BUT_WITH_ALL_ASSERTS
#include "doctest.hpp"
#include "test/platform.hpp"

#include <array>
#include <cstdint>
#include <optional>


namespace utils = bhop::utils;

TEST_CASE("common: ceil_div basic values") {
    CHECK(utils::ceil_div(0U, 8U) == 0U);
    CHECK(utils::ceil_div(1U, 8U) == 1U);
    CHECK(utils::ceil_div(7U, 8U) == 1U);
    CHECK(utils::ceil_div(8U, 8U) == 1U);
    CHECK(utils::ceil_div(9U, 8U) == 2U);
    CHECK(utils::ceil_div(500U, 8U) == 63U); // contacts bitmask size from the spec default of 500
    CHECK(utils::ceil_div(16U, 1U) == 16U);
}

TEST_CASE("common: ceil_div must not narrow the dividend to the divisor's type (edge)") {
    // The dividend is cast to the divisor's type, so a wider dividend is silently truncated
    CHECK(utils::ceil_div(300U, uint8_t{8}) == 38U);
    CHECK(utils::ceil_div(5'000'000'000ULL, 2U) == 2'500'000'000ULL);
    CHECK(utils::ceil_div(uint16_t{1000}, uint8_t{3}) == 334U);
}

TEST_CASE("common: ceil_div must not overflow near the type's maximum (edge)") {
    CHECK(utils::ceil_div(0xFFFFFFFFU, 2U) == 0x80000000U);
    CHECK(utils::ceil_div(0xFFFFFFFFU, 0xFFFFFFFFU) == 1U);
}

TEST_CASE("common: count_set_bits") {
    CHECK(utils::count_set_bits(std::array<uint8_t, 0>{}) == 0U);
    CHECK(utils::count_set_bits(std::array<uint8_t, 4>{}) == 0U);
    CHECK(utils::count_set_bits(std::array<uint8_t, 4>{0xFF, 0xFF, 0xFF, 0xFF}) == 32U);
    CHECK(utils::count_set_bits(std::array<uint8_t, 3>{0x01, 0x80, 0x55}) == 6U);
    CHECK(utils::count_set_bits(std::array<uint16_t, 2>{0xFFFF, 0x0001}) == 17U);
    CHECK(utils::count_set_bits(std::array<uint32_t, 1>{0x80000001U}) == 2U);
}

TEST_CASE("common: get_index_of_first_0_bit finds the lowest clear bit, LSB first") {
    CHECK(utils::get_index_of_first_0_bit(std::array<uint8_t, 2>{0x00, 0x00}) == 0U);
    CHECK(utils::get_index_of_first_0_bit(std::array<uint8_t, 2>{0x01, 0x00}) == 1U);
    CHECK(utils::get_index_of_first_0_bit(std::array<uint8_t, 2>{0x07, 0x00}) == 3U);
    CHECK(utils::get_index_of_first_0_bit(std::array<uint8_t, 2>{0xFF, 0x00}) == 8U);
    CHECK(utils::get_index_of_first_0_bit(std::array<uint8_t, 2>{0xFF, 0x0F}) == 12U);
    CHECK(utils::get_index_of_first_0_bit(std::array<uint8_t, 2>{0xFF, 0x7F}) == 15U);
    // A hole in the middle wins over a later hole
    CHECK(utils::get_index_of_first_0_bit(std::array<uint8_t, 3>{0xFF, 0xFD, 0x00}) == 9U);
}

TEST_CASE("common: get_index_of_first_0_bit returns nullopt when every bit is set or the array is empty") {
    CHECK(utils::get_index_of_first_0_bit(std::array<uint8_t, 3>{0xFF, 0xFF, 0xFF}) == std::nullopt);
    CHECK(utils::get_index_of_first_0_bit(std::array<uint8_t, 0>{}) == std::nullopt);
    CHECK(utils::get_index_of_first_0_bit(std::array<uint16_t, 2>{0xFFFF, 0xFFFF}) == std::nullopt);
}

TEST_CASE("common: get_index_of_first_0_bit works for wider element types") {
    CHECK(utils::get_index_of_first_0_bit(std::array<uint16_t, 2>{0xFFFF, 0x0001}) == 17U);
    CHECK(utils::get_index_of_first_0_bit(std::array<uint32_t, 2>{0xFFFFFFFFU, 0x00000003U}) == 34U);
    CHECK(utils::get_index_of_first_0_bit(std::array<uint64_t, 1>{0x7FFFFFFFFFFFFFFFULL}) == 63U);
}

TEST_CASE("common: byte spans alias the object and have its size") {
    uint32_t   value     = 0x04030201;
    const auto byte_span = utils::get_byte_span(value);
    CHECK(byte_span.size() == 4U);
    CHECK(byte_span.data() == reinterpret_cast<uint8_t*>(&value));
    CHECK(byte_span[0] == 0x01); // little endian
    byte_span[3] = 0xFF;
    CHECK(value == 0xFF030201U);

    const std::array<uint8_t, 5> array_value{1, 2, 3, 4, 5};
    const auto                   const_span = utils::get_byte_span(array_value);
    CHECK(const_span.size() == 5U);
    CHECK(const_span[4] == 5);

    struct three_bytes_t {
        uint8_t first;
        uint8_t second;
        uint8_t third;
    };
    const three_bytes_t object{.first = 9, .second = 8, .third = 7};
    CHECK(utils::get_byte_span(object).size() == sizeof(object));
}
