// Sanity checks for the test harness itself. If these fail, nothing else can be trusted.

#define DOCTEST_CONFIG_NO_EXCEPTIONS_BUT_WITH_ALL_ASSERTS
#include "doctest.hpp"
#include "test/platform.hpp"

#include <span>
#include <array>
#include <ranges>
#include <string>
#include <cstddef>
#include <cstdint>
#include <algorithm>
#include <string_view>


namespace {

    std::string hex(std::span<const uint8_t> data) {
        static constexpr std::string_view DIGITS = "0123456789abcdef";
        std::string                       text;
        text.reserve(data.size() * 2);
        for (const std::size_t byte_value : data) {
            text += DIGITS[byte_value >> 4];
            text += DIGITS[byte_value & 0x0F];
        }
        return text;
    }

    // Array of any fixed-size byte type with every element set to `value`
    template<typename array_t>
    array_t filled(uint8_t value) {
        array_t result{};
        std::ranges::fill(result, value);
        return result;
    }

    // Copy of `original` with the low bit of one element flipped
    template<typename container_t>
    container_t with_flipped_bit(container_t original, std::size_t index) {
        original[index] = static_cast<uint8_t>(original[index] ^ 1U);
        return original;
    }

} // namespace

TEST_CASE("fakes: all fakes satisfy the platform concepts") {
    static_assert(bhop::platform::transport<fake::transport_t>);
    static_assert(bhop::platform::timer<fake::timer_t>);
    static_assert(bhop::platform::filesystem<fake::filesystem_t>);
    static_assert(bhop::platform::mutex<fake::mutex_t>);
    static_assert(bhop::platform::aes_128_ccm<fake::aes_t>);
    static_assert(bhop::platform::ed25519<fake::ed25519_t>);
    static_assert(bhop::platform::x25519<fake::x25519_t>);
    static_assert(bhop::platform::rng<fake::rng_t>);
    static_assert(bhop::platform::sha256<fake::sha256_t>);
    static_assert(bhop::platform::system<fake::system_t>);
    static_assert(bhop::platform::system<fake::system64_t>);
    CHECK(true);
}

TEST_CASE("fakes: SHA-256 known answers") {
    const auto empty_digest = fake::sha256_of(fake::vec_bytes_t{});
    CHECK(hex(empty_digest) == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");

    const auto abc_digest = fake::sha256_of(fake::ascii("abc"));
    CHECK(hex(abc_digest) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");

    const auto two_block_digest =
        fake::sha256_of(fake::ascii("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"));
    CHECK(hex(two_block_digest) == "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");

    const fake::vec_bytes_t million(1'000'000, uint8_t{'a'});
    const auto              million_digest = fake::sha256_of(million);
    CHECK(hex(million_digest) == "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
}

TEST_CASE("fakes: HMAC-SHA256 known answer (RFC 4231 case 2)") {
    const auto mac = fake::hmac_sha256(fake::ascii("Jefe"), fake::ascii("what do ya want for nothing?"));
    CHECK(hex(mac) == "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
}

TEST_CASE("fakes: HKDF-SHA256 known answer (RFC 5869 case 1)") {
    const fake::vec_bytes_t ikm(22, uint8_t{0x0b});
    const fake::vec_bytes_t salt = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c};
    const fake::vec_bytes_t info = {0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9};
    const auto              okm  = fake::hkdf_sha256(salt, info, ikm, 42);
    CHECK(hex(okm) == "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865");
}

TEST_CASE("fakes: platform hkdf produces 56 fake::bytes matching the reference") {
    bhop::types::x25519_key_t ikm{};
    std::ranges::transform(std::views::iota(0uz, ikm.size()), ikm.begin(), [](std::size_t index) {
        return static_cast<uint8_t>(index);
    });
    const fake::vec_bytes_t    salt = {1, 2, 3};
    const fake::vec_bytes_t    info = {9, 9};
    bhop::types::sha256_hkdf_t out{};
    fake::sha256_t::hkdf(salt, info, ikm, out);
    const auto reference = fake::hkdf_sha256(salt, info, fake::vec_bytes_t(ikm.begin(), ikm.end()), 56);
    CHECK(fake::vec_bytes_t(out.begin(), out.end()) == reference);
}

TEST_CASE("fakes: AES toy round trips and rejects tampering") {
    const auto              key   = filled<bhop::types::aes_key_t>(7);
    const auto              nonce = filled<bhop::types::aes_nonce_t>(3);
    const fake::vec_bytes_t aad   = {1, 2, 3};
    const fake::vec_bytes_t plain = fake::payload_of_size(100);
    fake::vec_bytes_t       cipher(100);
    fake::vec_bytes_t       decrypted(100);

    bhop::types::aes_auth_tag_t tag{};
    fake::aes_t::encrypt(key, nonce, aad, tag, plain, cipher);
    CHECK(cipher != plain);
    CHECK(fake::aes_t::decrypt(key, nonce, aad, tag, decrypted, cipher));
    CHECK(decrypted == plain);

    const auto bad_cipher = with_flipped_bit(cipher, 5);
    CHECK_FALSE(fake::aes_t::decrypt(key, nonce, aad, tag, decrypted, bad_cipher));

    const fake::vec_bytes_t bad_aad = {1, 2, 4};
    CHECK_FALSE(fake::aes_t::decrypt(key, nonce, bad_aad, tag, decrypted, cipher));

    const auto bad_nonce = with_flipped_bit(nonce, 11);
    CHECK_FALSE(fake::aes_t::decrypt(key, bad_nonce, aad, tag, decrypted, cipher));

    const auto bad_key = with_flipped_bit(key, 0);
    CHECK_FALSE(fake::aes_t::decrypt(bad_key, nonce, aad, tag, decrypted, cipher));

    const auto bad_tag = with_flipped_bit(tag, 15);
    CHECK_FALSE(fake::aes_t::decrypt(key, nonce, aad, bad_tag, decrypted, cipher));
}

TEST_CASE("fakes: Ed25519 toy signs and verifies, rejects wrong key or data") {
    const auto seed  = filled<bhop::types::ed25519_seed_t>(1);
    const auto seed2 = filled<bhop::types::ed25519_seed_t>(2);

    bhop::types::ed25519_key_t pub{};
    bhop::types::ed25519_key_t pub2{};
    fake::ed25519_t::get_pub_key_from_seed(seed, pub);
    fake::ed25519_t::get_pub_key_from_seed(seed2, pub2);
    CHECK(pub != pub2);

    const fake::vec_bytes_t          msg = {1, 2, 3, 4};
    bhop::types::ed25519_signature_t sig{};
    fake::ed25519_t::generate_signature(seed, msg, sig);
    CHECK(fake::ed25519_t::verify_signature(pub, msg, sig));
    CHECK_FALSE(fake::ed25519_t::verify_signature(pub2, msg, sig));

    const fake::vec_bytes_t msg2 = {1, 2, 3, 5};
    CHECK_FALSE(fake::ed25519_t::verify_signature(pub, msg2, sig));

    const auto bad_sig = [&sig] {
        auto copy = sig;
        copy.S    = with_flipped_bit(copy.S, 0);
        return copy;
    }();
    CHECK_FALSE(fake::ed25519_t::verify_signature(pub, msg, bad_sig));
}

TEST_CASE("fakes: X25519 toy agrees on both sides and rejects an all-zero peer key") {
    // NOLINTNEXTLINE(readability-isolate-declaration)
    bhop::types::x25519_key_t pub_a{}, priv_a{}, pub_b{}, priv_b{}, secret_a{}, secret_b{};

    fake::x25519_t::generate_keys(pub_a, priv_a);
    fake::x25519_t::generate_keys(pub_b, priv_b);

    CHECK(pub_a != pub_b);
    CHECK(fake::x25519_t::get_shared_secret(pub_b, priv_a, secret_a));
    CHECK(fake::x25519_t::get_shared_secret(pub_a, priv_b, secret_b));
    CHECK(secret_a == secret_b);

    const bhop::types::x25519_key_t zero{};
    bhop::types::x25519_key_t       out{};
    CHECK_FALSE(fake::x25519_t::get_shared_secret(zero, priv_a, out));
}

TEST_CASE("fakes: rng serves scripted fake::bytes first, then a deterministic stream") {
    [[maybe_unused]] const fake::env_t environment;

    fake::rng_t::push_u32(0xDEADBEEF);
    uint32_t value = 0;
    fake::rng_t::get(bhop::utils::get_byte_span(value));
    CHECK(value == 0xDEADBEEFU);

    std::array<uint8_t, 8> first_stream{};
    std::array<uint8_t, 8> second_stream{};
    fake::rng_t::get(first_stream);

    fake::rng_t::reset();
    fake::rng_t::push_u32(0);
    uint32_t skip = 0;
    fake::rng_t::get(bhop::utils::get_byte_span(skip));
    fake::rng_t::get(second_stream);
    CHECK(std::ranges::equal(first_stream, second_stream));
}

TEST_CASE("fakes: packet builder follows spec 5.1 offsets and packet ID rule") {
    fake::build_opts_t opts;
    opts.sender = fake::id_of(0x11);
    opts.target = fake::id_of(0x22);
    opts.hop    = 7;

    const auto pkt = build_packet(fake::type_byte(fake::type_t::CLOSE), fake::payload_of_size(17), opts);
    CHECK(pkt.size() == 60uz);
    CHECK(pkt[0] == 7);
    CHECK(pkt[9] == 0x41); // type 4, version 1
    CHECK(pkt[10] == 0);
    CHECK(pkt[11] == 0x11);
    CHECK(pkt[26] == 0x11);
    CHECK(pkt[27] == 0x22);
    CHECK(pkt[42] == 0x22);

    // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-pointer-arithmetic)
    const auto reference = fake::sha256_raw(pkt.data() + 9, pkt.size() - 9);
    CHECK(std::ranges::equal(reference | std::views::take(8), pkt | std::views::drop(1) | std::views::take(8)));

    // The hop count is NOT covered by the packet ID
    const auto modified = [&pkt] {
        auto copy = pkt;
        copy[0]   = 3;
        return copy;
    }();
    CHECK(fake::id_matches(modified));
}

TEST_CASE("fakes: mesh advances time, fires timers and floods transmissions") {
    [[maybe_unused]] const fake::env_t environment;

    fake::network_t::link(0, 1);
    const fake::transport_t sender_transport{0};
    const fake::transport_t receiver_transport{1};

    int received = 0;
    receiver_transport.init(
        [](void* ctx, std::span<uint8_t>) {
            ++*static_cast<int*>(ctx);
        },
        &received);

    struct transmit_context {
        const fake::transport_t* sender;
    };
    transmit_context context{&sender_transport};

    const fake::timer_t sender_timer{0};
    sender_timer.create_start_timer(
        [](void* ctx, uint32_t) {
            const fake::vec_bytes_t payload = {1};
            static_cast<const transmit_context*>(ctx)->sender->transmit(payload);
        },
        &context,
        50);

    fake::network_t::advance(49);
    CHECK(received == 0);
    fake::network_t::advance(1);
    CHECK(received == 1);
}
