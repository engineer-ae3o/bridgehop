// Tests for utils/platform.hpp
// The concepts are the contract between the library and a port. These tests check that a good
// port is accepted and that a port with a missing or wrong piece is rejected.

#include "platform.hpp"

#include <cstdint>
#include <span>


namespace {

    // deliberately broken platform pieces

    struct mutex_without_give_t {
        void init();
        void deinit();
        void take();
    };

    struct transport_without_transmit_t {
        void init(void (*)(void*, std::span<const uint8_t>), void*);
        void deinit();
    };

    struct timer_without_delete_t {
        using timer_handle_t = uint32_t;
        void           init();
        void           deinit();
        timer_handle_t create_start_timer(void (*)(void*, timer_handle_t), void*, uint32_t);
    };

    struct system_with_16_bit_ticks_t {
        using tick_type_t = uint16_t;
        static uint16_t now_ms();
        static void     secure_memset(std::span<uint8_t>);
    };

    struct rng_without_get_t {};

    struct x25519_that_returns_void_t {
        static void generate_keys(bhop::types::x25519_key_t&, bhop::types::x25519_key_t&);
        static void get_shared_secret(const bhop::types::x25519_key_t&,
                                      const bhop::types::x25519_key_t&,
                                      bhop::types::x25519_key_t&);
    };

} // namespace

TEST_CASE("the fake platform satisfies every concept") {
    CHECK(bhop::platform::transport<fake::transport_t>);
    CHECK(bhop::platform::timer<fake::timers_t>);
    CHECK(bhop::platform::filesystem<fake::filesystem_t>);
    CHECK(bhop::platform::mutex<fake::mutex_t>);
    CHECK(bhop::platform::aes_128_ccm<fake::aes_t>);
    CHECK(bhop::platform::ed25519<fake::ed25519_t>);
    CHECK(bhop::platform::x25519<fake::x25519_t>);
    CHECK(bhop::platform::rng<fake::rng_t>);
    CHECK(bhop::platform::sha256<fake::sha256_t>);
    CHECK(bhop::platform::system<fake::system_t>);
}

TEST_CASE("a mutex needs init, deinit, take and give") {
    CHECK_FALSE(bhop::platform::mutex<mutex_without_give_t>);
}

TEST_CASE("a transport needs transmit") {
    CHECK_FALSE(bhop::platform::transport<transport_without_transmit_t>);
}

TEST_CASE("a timer needs delete_timer") {
    CHECK_FALSE(bhop::platform::timer<timer_without_delete_t>);
}

TEST_CASE("a rng needs get") {
    CHECK_FALSE(bhop::platform::rng<rng_without_get_t>);
}

TEST_CASE("x25519 secret derivation has to report success with a bool") {
    CHECK_FALSE(bhop::platform::x25519<x25519_that_returns_void_t>);
}

TEST_CASE("system ticks are 32 or 64 bits") {
    CHECK(bhop::platform::tick_type<uint32_t>);
    CHECK(bhop::platform::tick_type<uint64_t>);
    CHECK_FALSE(bhop::platform::tick_type<uint16_t>);
    CHECK_FALSE(bhop::platform::tick_type<int>);
    CHECK_FALSE(bhop::platform::system<system_with_16_bit_ticks_t>);
}
