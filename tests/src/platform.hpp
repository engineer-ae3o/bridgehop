#pragma once

// Fake platform layer shared by every test file.
//
// Everything here is deliberately dumb. The "crypto" is NOT crypto. It is deterministic and sensitive
// to every input byte, which is all the library logic needs in order to be tested:
//   - same inputs -> same outputs
//   - change any input byte -> output changes
//   - both sides of a handshake derive the same keys
//
// All fakes keep their state in static members, because the library copies the config
// (and with it the transport/timer/filesystem objects) into the node. Call fake::reset_all()
// at the top of every TEST_CASE.

#include "../doctest/doctest.hpp"

#include "utils/types.hpp"
#include "utils/common.hpp"
#include "utils/config.hpp"
#include "utils/platform.hpp"

#include <span>
#include <array>
#include <utility>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <algorithm>


namespace fake {

    namespace {

        constexpr void feed(uint64_t& hash, std::span<const uint8_t> bytes) {
            for (uint8_t byte : bytes) {
                hash ^= byte;
                hash *= 0x100000001b3ULL;
            }
        }

        // Makes one output byte (lane) out of up to 4 input byte ranges
        // NOLINTBEGIN(readability-identifier-length)
        constexpr uint8_t mix_byte(uint32_t                 lane,
                                   std::span<const uint8_t> a,
                                   std::span<const uint8_t> b = {},
                                   std::span<const uint8_t> c = {},
                                   std::span<const uint8_t> d = {})
        // NOLINTEND(readability-identifier-length)
        {
            uint64_t hash = 0xcbf29ce484222325ULL ^ ((lane + 1) * 0x9E3779B97F4A7C15ULL);
            feed(hash, a);
            feed(hash, b);
            feed(hash, c);
            feed(hash, d);
            hash ^= hash >> 32;
            hash *= 0xff51afd7ed558ccdULL;
            hash ^= hash >> 29;
            return static_cast<uint8_t>(hash);
        }

    } // namespace

    // system: millisecond clock and secure wipe. Set `now` yourself to "move" time.
    struct system_t {
        using tick_type_t = uint32_t;

        static inline uint32_t time_now_ms = 1000; // 0 is reserved by the library, so start above it

        static uint32_t now_ms() {
            return time_now_ms;
        }

        static constexpr void secure_memset(std::span<uint8_t> bytes) {
            volatile uint8_t* ptr = bytes.data();
            for (std::size_t i = 0; i < bytes.size(); i++) {
                ptr[i] = 0;
            }
        }

        static void reset() {
            time_now_ms = 1000;
        }
    };

    // rng: xorshift. Determininstic for a given seed
    // fixed_byte = 0x00 -> relay delay at its minimum, fixed_byte = 0xFF -> relay delay at its maximum
    struct rng_t {
        static constexpr uint32_t state_begin = 0x12345678;

        static inline uint8_t  fixed_byte = 0xAE;
        static inline uint32_t seed       = state_begin;
        static inline bool     use_fixed  = false;

        static void get(std::span<uint8_t> bytes) {
            for (auto& byte : bytes) {
                if (use_fixed) {
                    byte = fixed_byte;
                } else {
                    seed ^= seed << 13;
                    seed ^= seed >> 17;
                    seed ^= seed << 5;
                    byte = static_cast<uint8_t>(seed >> 8);
                }
            }
        }

        static void reset() {
            seed       = state_begin;
            fixed_byte = 0xAE;
            use_fixed  = false;
        }
    };

    // sha256 + hkdf
    struct sha256_t {
        static constexpr void
        hash(std::span<const uint8_t> data, std::span<const uint8_t> salt, bhop::types::sha256_digest_t& digest) {
            for (uint32_t i = 0; i < digest.size(); i++) {
                digest[i] = mix_byte(i, salt, data);
            }
        }

        static constexpr void hkdf(const bhop::types::x25519_key_t& ikm,
                                   const bhop::types::hkdf_info_t&  info,
                                   const bhop::types::hkdf_salt_t&  salt,
                                   bhop::types::hkdf_output_t&      output) {
            const auto out = bhop::utils::get_byte_span(output);
            for (uint32_t i = 0; i < out.size(); i++) {
                out[i] = mix_byte(1000 + i, bhop::utils::get_byte_span(salt), ikm, bhop::utils::get_byte_span(info));
            }
        }

        static constexpr auto get_hash(std::span<const uint8_t> data, std::span<const uint8_t> salt) {
            bhop::types::sha256_digest_t digest;
            hash(data, salt, digest);
            return digest;
        }
    };

    // x25519: public = private ^ 0xA5, shared = peer_public_key ^ my_private_key ^ 0xA5.
    // Symmetric, so both sides get the same secret. Equal public keys give an all zero secret.
    struct x25519_t {
        static inline bool force_all_zero_secret = false;

        static constexpr void generate_keys(bhop::types::x25519_key_t& pub, bhop::types::x25519_key_t& priv) {
            rng_t::get(priv);
            for (std::size_t i = 0; i < pub.size(); i++) {
                pub[i] = static_cast<uint8_t>(priv[i] ^ 0xA5);
            }
        }

        static constexpr bool get_shared_secret(const bhop::types::x25519_key_t& peer_pub,
                                                const bhop::types::x25519_key_t& my_priv,
                                                bhop::types::x25519_key_t&       secret) {
            bool all_zero = true;
            for (std::size_t i = 0; i < secret.size(); i++) {
                secret[i] = peer_pub[i] ^ my_priv[i] ^ 0xA5U;
                if (force_all_zero_secret) {
                    secret[i] = 0;
                    continue;
                }
                if (secret[i] != 0) {
                    all_zero = false;
                }
            }
            return !all_zero;
        }
    };

    // ed25519: public = seed ^ 0x3C. The signature is a function of (public key, data).
    struct ed25519_t {
        static constexpr void get_pub_key_from_seed(const bhop::types::ed25519_seed_t& seed,
                                                    bhop::types::ed25519_key_t&        pub) {
            for (std::size_t i = 0; i < pub.size(); i++) {
                pub[i] = static_cast<uint8_t>(seed[i] ^ 0x3C);
            }
        }

        static constexpr void generate_signature(const bhop::types::ed25519_seed_t& seed,
                                                 std::span<const uint8_t>           data,
                                                 bhop::types::ed25519_signature_t&  signature) {
            bhop::types::ed25519_key_t pub{};
            get_pub_key_from_seed(seed, pub);
            compute(pub, data, signature);
        }

        static constexpr bool verify_signature(const bhop::types::ed25519_key_t&       pub,
                                               std::span<const uint8_t>                data,
                                               const bhop::types::ed25519_signature_t& signature) {
            bhop::types::ed25519_signature_t expected{};
            compute(pub, data, expected);
            return std::memcmp(&expected, &signature, sizeof(expected)) == 0;
        }

    private:
        static constexpr void compute(const bhop::types::ed25519_key_t& pub,
                                      std::span<const uint8_t>          data,
                                      bhop::types::ed25519_signature_t& signature) {
            auto bytes = bhop::utils::get_byte_span(signature);
            for (uint32_t i = 0; i < bytes.size(); i++) {
                bytes[i] = mix_byte(2000 + i, pub, data);
            }
        }
    };

    // aes-128-ccm: xor keystream + a tag over (key, nonce, aad, plaintext). 8 byte tag.
    struct aes_t {
        static constexpr void encrypt(const bhop::types::aes_key_t&      key,
                                      const bhop::types::aes_nonce_t&    nonce,
                                      const bhop::types::aes_aad_data_t& aad,
                                      bhop::types::aes_auth_tag_t&       tag,
                                      std::span<const uint8_t>           plaintext,
                                      std::span<uint8_t>                 ciphertext) {
            apply_keystream(key, nonce, plaintext, ciphertext);
            make_tag(key, nonce, aad, plaintext, tag);
        }

        static constexpr bool decrypt(const bhop::types::aes_key_t&      key,
                                      const bhop::types::aes_nonce_t&    nonce,
                                      const bhop::types::aes_aad_data_t& aad,
                                      const bhop::types::aes_auth_tag_t& tag,
                                      std::span<uint8_t>                 plaintext,
                                      std::span<const uint8_t>           ciphertext) {
            apply_keystream(key, nonce, ciphertext, plaintext);
            bhop::types::aes_auth_tag_t expected;
            make_tag(key, nonce, aad, plaintext.first(ciphertext.size()), expected);
            return expected == tag;
        }

    private:
        static constexpr void apply_keystream(const bhop::types::aes_key_t&   key,
                                              const bhop::types::aes_nonce_t& nonce,
                                              std::span<const uint8_t>        input,
                                              std::span<uint8_t>              output) {
            for (std::size_t i = 0; i < input.size(); i++) {
                output[i] =
                    static_cast<uint8_t>(input[i] ^ key[i % key.size()] ^ nonce[i % nonce.size()] ^ ((i * 31) + 7));
            }
        }

        static constexpr void make_tag(const bhop::types::aes_key_t&      key,
                                       const bhop::types::aes_nonce_t&    nonce,
                                       const bhop::types::aes_aad_data_t& aad,
                                       std::span<const uint8_t>           plaintext,
                                       bhop::types::aes_auth_tag_t&       tag) {
            for (uint32_t i = 0; i < tag.size(); i++) {
                tag[i] = mix_byte(3000 + i, key, nonce, bhop::utils::get_byte_span(aad), plaintext);
            }
        }
    };

    // NOLINTBEGIN(readability-convert-member-functions-to-static)
    // transport: records every transmitted packet. inject() acts like the radio receiving one.
    struct transport_record_t {
        std::array<uint8_t, bhop::config::TRANSPORT_MTU_BYTES> bytes{};
        std::size_t                                            size{};
    };

    struct transport_t {
        using rx_callback_t = void (*)(void*, std::span<const uint8_t>);

        transport_t()  = default;
        ~transport_t() = default;

        transport_t(const transport_t&)            = delete;
        transport_t& operator=(const transport_t&) = delete;

        transport_t(transport_t&&)            = default;
        transport_t& operator=(transport_t&&) = default;

        static constexpr uint32_t MAX_RECORDS = 64;

        static inline std::array<transport_record_t, MAX_RECORDS> sent{};

        static inline uint32_t      sent_count     = 0;
        static inline rx_callback_t callback       = nullptr;
        static inline void*         context        = nullptr;
        static inline bool          is_initialized = false;

        void init(rx_callback_t rx_callback, void* ctx) {
            REQUIRE_FALSE(is_initialized);
            callback       = rx_callback;
            context        = ctx;
            is_initialized = true;
        }

        void deinit() {
            REQUIRE(is_initialized);
            callback       = nullptr;
            context        = nullptr;
            is_initialized = false;
        }

        void transmit(std::span<const uint8_t> packet) {
            REQUIRE(sent_count < MAX_RECORDS);
            REQUIRE(packet.size() <= sent[0].bytes.size());
            auto& record = sent[sent_count++];
            std::ranges::copy_n(packet.data(), static_cast<long>(packet.size()), record.bytes.data());
            record.size = packet.size();
        }

        // Test side helpers
        static std::span<const uint8_t> sent_packet(uint32_t index) {
            REQUIRE(index < sent_count);
            return {sent[index].bytes.data(), sent[index].size};
        }

        static void inject(std::span<const uint8_t> packet) {
            REQUIRE(callback != nullptr);
            callback(context, packet);
        }

        static void reset() {
            sent_count     = 0;
            callback       = nullptr;
            context        = nullptr;
            is_initialized = false;
        }
    };

    // timers: a pool of one shot timers. Nothing fires on its own. The test fires them.
    struct timer_entry_t {
        bool     active{};
        uint32_t handle{};
        uint32_t timeout_ms{};
        void (*callback)(void*, uint32_t){};
        void* ctx{};
    };

    struct timers_t {
        using timer_handle_t = uint32_t;
        using callback_t     = void (*)(void*, timer_handle_t);
        using entry_t        = timer_entry_t;

        timers_t()  = default;
        ~timers_t() = default;

        timers_t(const timers_t&)            = delete;
        timers_t& operator=(const timers_t&) = delete;

        timers_t(timers_t&&)            = default;
        timers_t& operator=(timers_t&&) = default;

        static constexpr uint32_t MAX_TIMERS = 64;

        static inline std::array<entry_t, MAX_TIMERS> entries{};

        static inline uint32_t count           = 0;
        static inline uint32_t last_timeout_ms = 0;
        static inline bool     is_initialized  = false;

        void init() {
            REQUIRE_FALSE(is_initialized);
            is_initialized = true;
        }

        void deinit() {
            REQUIRE(is_initialized);
            entries.fill({});
            is_initialized = false;
        }

        timer_handle_t create_start_timer(callback_t callback, void* ctx, uint32_t timeout_ms) {
            for (uint32_t i = 0; i < entries.size(); i++) {
                if (!entries[i].active) {
                    entries[i] = {
                        .active     = true,
                        .handle     = i,
                        .timeout_ms = timeout_ms,
                        .callback   = callback,
                        .ctx        = ctx,
                    };
                    last_timeout_ms = timeout_ms;
                    count++;
                    return i;
                }
            }
            FAIL("fake timer pool is full");
            return 0;
        }

        void delete_timer(timer_handle_t handle) {
            REQUIRE(entries[handle].active);
            entries[handle].active = false;
            count--;
        }

        // Test side helpers
        static bool is_active(timer_handle_t handle) {
            return entries[handle].active;
        }

        static bool fire(timer_handle_t handle) {
            if (entries[handle].active) {
                callback_t callback    = entries[handle].callback;
                void*      ctx         = entries[handle].ctx;
                entries[handle].active = false;
                count--;
                callback(ctx, handle);
                return true;
            }
            return false;
        }

        static bool fire_first() {
            for (const auto& entry : entries) {
                if (entry.active) {
                    return fire(entry.handle);
                }
            }
            return false;
        }

        static void fire_all() {
            for (uint32_t i = 0; i < MAX_TIMERS; i++) {
                if (entries[i].active) {
                    (void)fire(entries[i].handle);
                }
            }
        }

        static void reset() {
            entries         = {};
            count           = 0;
            last_timeout_ms = 0;
            is_initialized  = false;
        }
    };

    // filesystem: two files in RAM. Contents survive deinit() so a "reboot" can be tested.
    struct filesystem_t {
        filesystem_t()  = default;
        ~filesystem_t() = default;

        filesystem_t(const filesystem_t&)            = delete;
        filesystem_t& operator=(const filesystem_t&) = delete;

        filesystem_t(filesystem_t&&)            = default;
        filesystem_t& operator=(filesystem_t&&) = default;

        static constexpr std::size_t FILE_SIZE = 16uz * 1024;

        static inline std::array<std::array<uint8_t, FILE_SIZE>, 2> files{};

        static inline uint32_t write_count = 0;

        void init() {
        }

        void deinit() {
        }

        void read(bhop::types::file_t file, std::span<uint8_t> data, uint32_t offset) {
            REQUIRE((offset + data.size()) <= FILE_SIZE);
            std::ranges::copy_n(
                files[std::to_underlying(file)].data() + offset, static_cast<long>(data.size()), data.data());
        }

        void write(bhop::types::file_t file, std::span<const uint8_t> data, uint32_t offset) {
            REQUIRE((offset + data.size()) <= FILE_SIZE);
            std::ranges::copy_n(
                data.data(), static_cast<long>(data.size()), files[std::to_underlying(file)].data() + offset);
            write_count++;
        }

        // Test side helpers
        static std::span<const uint8_t, FILE_SIZE> contents(bhop::types::file_t file) {
            return files[std::to_underlying(file)];
        }

        static void reset() {
            files.fill({});
            write_count = 0;
        }
    };

    // mutex: counts takes and gives. depth/max_depth catch a library that takes it twice in a row.
    struct mutex_t {
        mutex_t()  = default;
        ~mutex_t() = default;

        mutex_t(const mutex_t&)            = delete;
        mutex_t& operator=(const mutex_t&) = delete;

        mutex_t(mutex_t&&)            = default;
        mutex_t& operator=(mutex_t&&) = default;

        static inline uint32_t init_count   = 0;
        static inline uint32_t deinit_count = 0;
        static inline uint32_t take_count   = 0;
        static inline uint32_t give_count   = 0;
        static inline uint32_t depth        = 0;
        static inline uint32_t max_depth    = 0;

        void init() {
            init_count++;
        }

        void deinit() {
            deinit_count++;
        }

        void take() {
            take_count++;
            depth++;
            max_depth = std::max(depth, max_depth);
            REQUIRE(depth == 1);
            REQUIRE(max_depth == 1);
        }

        void give() {
            give_count++;
            depth--;
            REQUIRE(depth == 0);
        }

        static bool is_locked() {
            return depth > 0;
        }

        static void reset() {
            init_count   = 0;
            deinit_count = 0;
            take_count   = 0;
            give_count   = 0;
            depth        = 0;
            max_depth    = 0;
        }
    };
    // NOLINTEND(readability-convert-member-functions-to-static)

    // To be called at the top of every TEST_CASE
    inline void reset_all() {
        system_t::reset();
        rng_t::reset();
        x25519_t::force_all_zero_secret = false;
        transport_t::reset();
        timers_t::reset();
        filesystem_t::reset();
        mutex_t::reset();
    }

    // If one of these fails, the fake is wrong, not the library
    static_assert(bhop::platform::transport<transport_t>);
    static_assert(bhop::platform::timer<timers_t>);
    static_assert(bhop::platform::filesystem<filesystem_t>);
    static_assert(bhop::platform::mutex<mutex_t>);
    static_assert(bhop::platform::aes_128_ccm<aes_t>);
    static_assert(bhop::platform::ed25519<ed25519_t>);
    static_assert(bhop::platform::x25519<x25519_t>);
    static_assert(bhop::platform::rng<rng_t>);
    static_assert(bhop::platform::sha256<sha256_t>);
    static_assert(bhop::platform::system<system_t>);

} // namespace fake
