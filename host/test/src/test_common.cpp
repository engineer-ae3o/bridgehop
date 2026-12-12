// Tests for utils/common.hpp

#include "test_platform.hpp"

#include "utils/common.hpp"

#include <concepts>
#include <span>


TEST_CASE("ceil_div rounds up") {
    // ceil_div is consteval, so every call has to be a constant expression
    constexpr auto exact          = bhop::utils::ceil_div(10u, 5u);
    constexpr auto one_over       = bhop::utils::ceil_div(11u, 5u);
    constexpr auto smaller_than   = bhop::utils::ceil_div(1u, 8u);
    constexpr auto zero_top       = bhop::utils::ceil_div(0u, 8u);
    constexpr auto equal          = bhop::utils::ceil_div(8u, 8u);
    constexpr auto one_past_equal = bhop::utils::ceil_div(9u, 8u);

    CHECK(exact == 2u);
    CHECK(one_over == 3u);
    CHECK(smaller_than == 1u);
    CHECK(zero_top == 0u);
    CHECK(equal == 1u);
    CHECK(one_past_equal == 2u);
}

TEST_CASE("get_byte_span covers the whole object") {
    uint32_t value = 0x04030201;
    auto     bytes = bhop::utils::get_byte_span(value);

    REQUIRE(bytes.size() == 4u);
    // Little endian
    CHECK(bytes[0] == 0x01);
    CHECK(bytes[1] == 0x02);
    CHECK(bytes[2] == 0x03);
    CHECK(bytes[3] == 0x04);

    SUBCASE("writing through the span changes the object") {
        bytes[0] = 0xFF;
        CHECK(value == 0x040302FFu);
    }
}

TEST_CASE("get_byte_span on a const object is read only") {
    const uint16_t value = 0xBEEF;
    const auto     bytes = bhop::utils::get_byte_span(value);

    static_assert(std::same_as<decltype(bytes), const std::span<const uint8_t>>);
    REQUIRE(bytes.size() == 2u);
    CHECK(bytes[0] == 0xEF);
    CHECK(bytes[1] == 0xBE);
}

TEST_CASE("get_byte_span works on arrays and structs") {
    std::array<uint8_t, 12> var{};
    var.fill(0x7E);
    CHECK(bhop::utils::get_byte_span(var).size() == 12u);

    struct two_fields_t {
        uint8_t  a;
        uint8_t  b;
        uint16_t c;
    };
    two_fields_t fields{};
    CHECK(bhop::utils::get_byte_span(fields).size() == sizeof(two_fields_t));
}
