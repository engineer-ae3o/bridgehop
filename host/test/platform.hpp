#pragma once

// Test doubles for every platform concept in utils/platform.hpp, plus helpers for building
// protocol-correct packets from the spec (NOT from the library's own code).
//
// Design:
//  * Stateless instance types (transport, timer, mutex, filesystem) carry only a `node_index`, and all
//    of their state lives in fake::world(node_index). A node copies its config, so instances must be
//    cheap to copy; a node index lets one process host many nodes (see fake::net).
//  * Static types (rng, sha256, aes, ed25519, x25519, system) keep static state, cleared by
//    fake::reset_all().
//  * Crypto is REAL for SHA-256/HMAC/HKDF (so packet IDs and node IDs are the real thing) and a
//    deterministic toy for AES-CCM / Ed25519 / X25519 that keeps the properties the protocol
//    relies on (tag binds key+nonce+aad+ciphertext, signatures bind key+data, DH is symmetric).

#include "utils/constants.hpp"
#include "utils/platform.hpp"
#include "utils/packet.hpp"
#include "utils/config.hpp"
#include "active/types.hpp"
#include "passive/node.hpp"
#include "utils/common.hpp"
#include "active/node.hpp"
#include "utils/types.hpp"
#include "utils/relay.hpp"

#include <map>
#include <bit>
#include <span>
#include <array>
#include <deque>
#include <tuple>
#include <vector>
#include <ranges>
#include <variant>
#include <utility>
#include <cstddef>
#include <cstdint>
#include <iterator>
#include <algorithm>
#include <functional>
#include <string_view>


namespace fake {

    namespace types   = bhop::types;
    namespace cfg     = bhop::config;
    namespace consts  = bhop::constants;
    using vec_bytes_t = std::vector<uint8_t>;

    inline constexpr std::size_t MAX_NODES = 16;

    // Byte-buffer helpers
    inline vec_bytes_t ascii(std::string_view text) {
        vec_bytes_t out;
        out.reserve(text.size());
        std::ranges::transform(text, std::back_inserter(out), [](char character) {
            return static_cast<uint8_t>(character);
        });
        return out;
    }

    template<std::ranges::input_range Range>
    void append(vec_bytes_t& destination, const Range& source) {
        std::ranges::copy(source, std::back_inserter(destination));
    }

    inline void append_le32(vec_bytes_t& destination, std::size_t value) {
        for (const auto idx : std::views::iota(0uz, 4uz)) {
            destination.push_back(static_cast<uint8_t>(value >> (8 * idx)));
        }
    }

    // First out.size() bytes of a digest, for the fixed-size array types the protocol truncates to
    template<typename out_t>
    out_t truncated(const std::array<uint8_t, 32>& digest) {
        out_t out{};
        std::ranges::copy(digest | std::views::take(out.size()), out.begin());
        return out;
    }

    // Clock + secure wipe
    template<typename tick_t>
    struct basic_system_t {
        using tick_type_t                     = tick_t;
        static inline tick_t      now         = 1000;
        static inline std::size_t wipe_calls  = 0;
        static inline std::size_t wiped_bytes = 0;
        static tick_t             now_ms() {
            return now;
        }
        static void secure_memset(std::span<uint8_t> buffer) {
            std::ranges::fill(buffer, uint8_t{0});
            wipe_calls++;
            wiped_bytes += buffer.size();
        }
        static void reset() {
            now         = 1000;
            wipe_calls  = 0;
            wiped_bytes = 0;
        }
    };

    using system_t   = basic_system_t<uint32_t>;
    using system64_t = basic_system_t<uint64_t>;

    // RNG: scripted bytes first, then a deterministic xorshift stream
    struct rng_t {
        static inline std::deque<uint8_t> script{};
        static inline uint64_t            state = 0x9E3779B97F4A7C15ULL;
        static inline std::size_t         calls = 0;

        static void get(std::span<uint8_t> out) {
            calls++;
            for (auto& out_byte : out) {
                if (!script.empty()) {
                    out_byte = script.front();
                    script.pop_front();
                    continue;
                }
                state ^= state >> 12;
                state ^= state << 25;
                state ^= state >> 27;
                out_byte = static_cast<uint8_t>((state * 0x2545F4914F6CDD1DULL) >> 56);
            }
        }
        static void push_u32(uint32_t value) {
            for (const auto idx : std::views::iota(0uz, 4uz)) {
                script.push_back(static_cast<uint8_t>(value >> (8 * idx)));
            }
        }
        static void push_bytes(const vec_bytes_t& data) {
            std::ranges::copy(data, std::back_inserter(script));
        }
        static void reset() {
            script.clear();
            state = 0x9E3779B97F4A7C15ULL;
            calls = 0;
        }
    };

    // SHA-256 / HMAC / HKDF (real)
    inline std::array<uint8_t, 32> sha256_raw(const uint8_t* data, std::size_t length) {
        static constexpr std::array<uint32_t, 64> ROUND_CONSTANTS = {
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
            0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
            0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
            0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
            0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
            0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
            0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
            0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
        };
        std::array<uint32_t, 8> hash_state = {
            0x6a09e667,
            0xbb67ae85,
            0x3c6ef372,
            0xa54ff53a,
            0x510e527f,
            0x9b05688c,
            0x1f83d9ab,
            0x5be0cd19,
        };

        const std::span<const uint8_t> input(data, length);
        vec_bytes_t                    padded(input.begin(), input.end());
        padded.push_back(0x80);
        padded.resize((((length + 72) / 64) * 64) - 8, 0); // leave room for the 64-bit length
        const uint64_t bit_length = static_cast<uint64_t>(length) * 8;
        for (const auto shift : std::views::iota(0uz, 8uz) | std::views::reverse) {
            padded.push_back(static_cast<uint8_t>(bit_length >> (8 * shift)));
        }

        for (std::size_t off = 0; off < padded.size(); off += 64) {
            const std::span<const uint8_t> block = std::span<const uint8_t>(padded).subspan(off, 64);

            std::array<uint32_t, 64> schedule{};
            for (const auto idx : std::views::iota(0uz, 16uz)) {
                schedule[idx] = (static_cast<uint32_t>(block[4 * idx]) << 24) |
                                (static_cast<uint32_t>(block[(4 * idx) + 1]) << 16) |
                                (static_cast<uint32_t>(block[(4 * idx) + 2]) << 8) |
                                static_cast<uint32_t>(block[(4 * idx) + 3]);
            }
            for (const auto idx : std::views::iota(16uz, 64uz)) {
                const uint32_t sigma0 =
                    std::rotr(schedule[idx - 15], 7) ^ std::rotr(schedule[idx - 15], 18) ^ (schedule[idx - 15] >> 3);
                const uint32_t sigma1 =
                    std::rotr(schedule[idx - 2], 17) ^ std::rotr(schedule[idx - 2], 19) ^ (schedule[idx - 2] >> 10);
                schedule[idx] = schedule[idx - 16] + sigma0 + schedule[idx - 7] + sigma1;
            }

            uint32_t reg_a = hash_state[0];
            uint32_t reg_b = hash_state[1];
            uint32_t reg_c = hash_state[2];
            uint32_t reg_d = hash_state[3];
            uint32_t reg_e = hash_state[4];
            uint32_t reg_f = hash_state[5];
            uint32_t reg_g = hash_state[6];
            uint32_t reg_h = hash_state[7];

            for (const auto idx : std::views::iota(0uz, 64uz)) {
                const uint32_t big_sigma1 = std::rotr(reg_e, 6) ^ std::rotr(reg_e, 11) ^ std::rotr(reg_e, 25);
                const uint32_t choose     = (reg_e & reg_f) ^ (~reg_e & reg_g);
                const uint32_t temp1      = reg_h + big_sigma1 + choose + ROUND_CONSTANTS[idx] + schedule[idx];
                const uint32_t big_sigma0 = std::rotr(reg_a, 2) ^ std::rotr(reg_a, 13) ^ std::rotr(reg_a, 22);
                const uint32_t majority   = (reg_a & reg_b) ^ (reg_a & reg_c) ^ (reg_b & reg_c);
                const uint32_t temp2      = big_sigma0 + majority;
                reg_h                     = reg_g;
                reg_g                     = reg_f;
                reg_f                     = reg_e;
                reg_e                     = reg_d + temp1;
                reg_d                     = reg_c;
                reg_c                     = reg_b;
                reg_b                     = reg_a;
                reg_a                     = temp1 + temp2;
            }
            const std::array<uint32_t, 8> working{reg_a, reg_b, reg_c, reg_d, reg_e, reg_f, reg_g, reg_h};
            std::ranges::transform(hash_state, working, hash_state.begin(), std::plus<>{});
        }

        std::array<uint8_t, 32> out{};
        for (const auto word_idx : std::views::iota(0uz, 8uz)) {
            for (const auto byte_idx : std::views::iota(0uz, 4uz)) {
                out[(4 * word_idx) + byte_idx] = static_cast<uint8_t>(hash_state[word_idx] >> (24 - (8 * byte_idx)));
            }
        }
        return out;
    }
    inline std::array<uint8_t, 32> sha256_of(const vec_bytes_t& data) {
        return sha256_raw(data.data(), data.size());
    }

    inline std::array<uint8_t, 32> hmac_sha256(const vec_bytes_t& key_in, const vec_bytes_t& msg) {
        vec_bytes_t key = key_in;
        if (key.size() > 64) {
            const auto key_hash = sha256_of(key);
            key.assign(key_hash.begin(), key_hash.end());
        }
        key.resize(64, 0);

        const auto xor_pad = [&key](uint8_t pad) {
            vec_bytes_t padded_key(key.size());
            std::ranges::transform(key, padded_key.begin(), [pad](uint8_t key_byte) {
                return static_cast<uint8_t>(key_byte ^ pad);
            });
            return padded_key;
        };
        vec_bytes_t inner = xor_pad(0x36);
        append(inner, msg);
        const auto  inner_hash = sha256_of(inner);
        vec_bytes_t outer      = xor_pad(0x5c);
        append(outer, inner_hash);
        return sha256_of(outer);
    }

    // HKDF-SHA256 (RFC 5869): Extract(salt, ikm) then Expand(prk, info, len)
    inline vec_bytes_t
    hkdf_sha256(const vec_bytes_t& salt, const vec_bytes_t& info, const vec_bytes_t& ikm, std::size_t len) {
        const auto        prk_array = hmac_sha256(salt, ikm);
        const vec_bytes_t prk(prk_array.begin(), prk_array.end());
        vec_bytes_t       okm;
        vec_bytes_t       block;
        for (uint8_t counter = 1; okm.size() < len; counter++) {
            vec_bytes_t block_input = block;
            append(block_input, info);
            block_input.push_back(counter);
            const auto next_block = hmac_sha256(prk, block_input);
            block.assign(next_block.begin(), next_block.end());
            append(okm, block);
        }
        okm.resize(len);
        return okm;
    }

    struct sha256_t {
        static inline std::size_t hash_calls = 0;
        static void               hash(std::span<const uint8_t> data, types::sha256_digest_t& digest) {
            hash_calls++;
            digest = sha256_raw(data.data(), data.size());
        }
        static void hkdf(std::span<const uint8_t>   salt,
                         std::span<const uint8_t>   info,
                         const types::x25519_key_t& ikm,
                         types::sha256_hkdf_t&      out) {
            const auto okm = hkdf_sha256(vec_bytes_t(salt.begin(), salt.end()),
                                         vec_bytes_t(info.begin(), info.end()),
                                         vec_bytes_t(ikm.begin(), ikm.end()),
                                         out.size());
            std::ranges::copy(okm, out.begin());
        }
        static void reset() {
            hash_calls = 0;
        }
    };

    // Toy AES-128-CCM (keeps: tag binds key, nonce, aad, ciphertext; wrong anything => reject)
    struct aes_t {
        struct call_t {
            bool                  encrypt{};
            bool                  succeeded{true};
            types::aes_key_t      key{};
            types::aes_nonce_t    nonce{};
            vec_bytes_t           aad;
            vec_bytes_t           plain;
            vec_bytes_t           cipher;
            types::aes_auth_tag_t tag{};
        };
        static inline std::vector<call_t> calls{};

        static vec_bytes_t
        xor_stream(const types::aes_key_t& key, const types::aes_nonce_t& nonce, const vec_bytes_t& input) {
            vec_bytes_t out(input.size());
            for (std::size_t blk = 0; blk * 32 < input.size(); blk++) {
                vec_bytes_t seed = ascii("ks");
                append(seed, key);
                append(seed, nonce);
                append_le32(seed, blk);
                const auto        keystream = sha256_of(seed);
                const std::size_t base      = blk * 32;
                const std::size_t chunk     = std::min<std::size_t>(keystream.size(), input.size() - base);
                for (const auto pos : std::views::iota(0uz, chunk)) {
                    out[base + pos] = static_cast<uint8_t>(input[base + pos] ^ keystream[pos]);
                }
            }
            return out;
        }
        static types::aes_auth_tag_t mac(const types::aes_key_t&   key,
                                         const types::aes_nonce_t& nonce,
                                         const vec_bytes_t&        aad,
                                         const vec_bytes_t&        cipher) {
            vec_bytes_t preimage = ascii("tg");
            append(preimage, key);
            append(preimage, nonce);
            append_le32(preimage, aad.size());
            append(preimage, aad);
            append(preimage, cipher);
            return truncated<types::aes_auth_tag_t>(sha256_of(preimage));
        }

        static void encrypt(const types::aes_key_t&   key,
                            const types::aes_nonce_t& nonce,
                            std::span<const uint8_t>  aad,
                            types::aes_auth_tag_t&    tag_out,
                            std::span<const uint8_t>  input,
                            std::span<uint8_t>        output) {
            const vec_bytes_t plain(input.begin(), input.end());
            const vec_bytes_t aad_bytes(aad.begin(), aad.end());
            const vec_bytes_t cipher_bytes = xor_stream(key, nonce, plain);
            std::ranges::copy(cipher_bytes, output.begin());
            tag_out = mac(key, nonce, aad_bytes, cipher_bytes);
            calls.push_back({
                .encrypt   = true,
                .succeeded = true,
                .key       = key,
                .nonce     = nonce,
                .aad       = aad_bytes,
                .plain     = plain,
                .cipher    = cipher_bytes,
                .tag       = tag_out,
            });
        }
        static bool decrypt(const types::aes_key_t&      key,
                            const types::aes_nonce_t&    nonce,
                            std::span<const uint8_t>     aad,
                            const types::aes_auth_tag_t& tag_in,
                            std::span<uint8_t>           output,
                            std::span<const uint8_t>     input) {
            const vec_bytes_t cipher_bytes(input.begin(), input.end());
            const vec_bytes_t aad_bytes(aad.begin(), aad.end());
            const bool        tag_valid = (mac(key, nonce, aad_bytes, cipher_bytes) == tag_in);
            vec_bytes_t       plain_bytes;
            if (tag_valid) {
                plain_bytes = xor_stream(key, nonce, cipher_bytes);
                std::ranges::copy(plain_bytes, output.begin());
            }
            calls.push_back({
                .encrypt   = false,
                .succeeded = tag_valid,
                .key       = key,
                .nonce     = nonce,
                .aad       = aad_bytes,
                .plain     = plain_bytes,
                .cipher    = cipher_bytes,
                .tag       = tag_in,
            });
            return tag_valid;
        }
        static void reset() {
            calls.clear();
        }
    };

    // Toy Ed25519: pub = H(seed); sig binds pub + data
    struct ed25519_t {
        static inline std::size_t sign_calls = 0, verify_calls = 0;

        static void get_pub_key_from_seed(const types::ed25519_seed_t& seed, types::ed25519_key_t& out) {
            vec_bytes_t preimage = ascii("edp");
            append(preimage, seed);
            out = sha256_of(preimage);
        }
        static types::ed25519_signature_t sign_with_pub(const types::ed25519_key_t& pub,
                                                        std::span<const uint8_t>    data) {
            vec_bytes_t body;
            append(body, pub);
            append(body, data);

            vec_bytes_t nonce_preimage = ascii("edR");
            append(nonce_preimage, body);

            types::ed25519_signature_t sig{};
            sig.R = sha256_of(nonce_preimage);

            vec_bytes_t s_preimage = ascii("edS");
            append(s_preimage, sig.R);
            append(s_preimage, body);
            sig.S = sha256_of(s_preimage);
            return sig;
        }
        static void generate_signature(const types::ed25519_seed_t& seed,
                                       std::span<const uint8_t>     data,
                                       types::ed25519_signature_t&  out) {
            sign_calls++;
            types::ed25519_key_t pub{};
            get_pub_key_from_seed(seed, pub);
            out = sign_with_pub(pub, data);
        }
        static bool verify_signature(const types::ed25519_key_t&       pub,
                                     std::span<const uint8_t>          data,
                                     const types::ed25519_signature_t& sig) {
            verify_calls++;
            const auto expect = sign_with_pub(pub, data);
            return expect.R == sig.R && expect.S == sig.S;
        }
        static void reset() {
            sign_calls = verify_calls = 0;
        }
    };

    // Toy X25519: pub = H(priv); secret = H(sorted pair of pubs) so both sides agree
    struct x25519_t {
        static inline std::size_t  keygen_calls = 0;
        static types::x25519_key_t pub_of(const types::x25519_key_t& priv) {
            vec_bytes_t preimage = ascii("xp");
            append(preimage, priv);
            return sha256_of(preimage);
        }
        static void generate_keys(types::x25519_key_t& pub, types::x25519_key_t& priv) {
            keygen_calls++;
            rng_t::get(priv);
            pub = pub_of(priv);
        }
        static bool get_shared_secret(const types::x25519_key_t& peer_pub,
                                      const types::x25519_key_t& my_priv,
                                      types::x25519_key_t&       out) {
            const types::x25519_key_t zero{};
            if (peer_pub == zero) {
                return false;
            }
            const auto  mine     = pub_of(my_priv);
            const auto  lower    = std::ranges::min(mine, peer_pub);
            const auto  upper    = std::ranges::max(mine, peer_pub);
            vec_bytes_t preimage = ascii("xs");
            append(preimage, lower);
            append(preimage, upper);
            out = sha256_of(preimage);
            return true;
        }
        static void reset() {
            keygen_calls = 0;
        }
    };

    // Per-node world: everything the instance-based fakes touch
    struct pending_timer_t {
        uint32_t handle{};
        uint64_t deadline{};
        void (*callback)(void*, uint32_t){};
        void* ctx{};
    };
    struct write_rec_t {
        types::file_t file{};
        uint32_t      offset{};
        uint32_t      size{};
    };

    struct world_t {
        // transport
        void (*rx_cb)(void*, std::span<uint8_t>){};
        void*                    rx_ctx{};
        int                      transport_inits{}, transport_deinits{};
        std::vector<vec_bytes_t> sent;
        std::vector<int>         sent_mutex_depth; // mutex depth at the moment of each transmit
        // timer
        int                          timer_inits{}, timer_deinits{};
        uint32_t                     next_handle{};
        std::vector<pending_timer_t> timers;
        std::vector<uint32_t>        requested_timeouts;
        int                          cancels{}, bad_cancels{};
        bool                         sync_fire{}; // fire the callback inside create_start_timer
        // mutex
        int mutex_inits{}, mutex_deinits{}, depth{}, max_depth{}, takes{}, gives{}, unbalanced{};
        // filesystem
        int                        fs_inits{}, fs_deinits{};
        std::map<int, vec_bytes_t> files;
        std::vector<write_rec_t>   writes;
        int                        reads{};

        void reset() {
            *this = world_t{};
        }

        // Deliver a packet to this node as if the radio had heard it
        void inject(vec_bytes_t pkt) const {
            if (rx_cb != nullptr) {
                rx_cb(rx_ctx, std::span<uint8_t>(pkt));
            }
        }

        [[nodiscard]] std::size_t pending() const {
            return timers.size();
        }

        // Fire the timers due at or before `now`, earliest first. Returns how many fired.
        int fire_due(uint64_t now) {
            int fired = 0;
            while (true) {
                const auto earliest = std::ranges::min_element(timers, std::less<>{}, [](const pending_timer_t& timer) {
                    return std::tie(timer.deadline, timer.handle);
                });
                if (earliest == timers.end() || earliest->deadline > now) {
                    break;
                }
                const pending_timer_t due = *earliest;
                timers.erase(earliest);
                due.callback(due.ctx, due.handle);
                fired++;
            }
            return fired;
        }
        // Fire everything regardless of deadline
        int fire_all() {
            return fire_due(~uint64_t{0});
        }
    };

    inline world_t& world(std::size_t node_index) {
        static std::array<world_t, MAX_NODES> worlds{};
        return worlds[node_index];
    }

    // Multi-node network (optional): flood every transmission to the adjacent nodes
    struct network_t {
        static inline bool                                               enabled = false;
        static inline std::array<std::array<bool, MAX_NODES>, MAX_NODES> adj{};
        static inline std::deque<std::pair<std::size_t, vec_bytes_t>>    queue{};
        static inline std::array<int, MAX_NODES>                         tx_count{};
        static inline std::array<int, MAX_NODES>                         rx_count{};

        static void link(std::size_t node_a, std::size_t node_b) {
            adj[node_a][node_b] = adj[node_b][node_a] = true;
            enabled                                   = true;
        }
        static void reset() {
            enabled = false;
            for (auto& row : adj) {
                std::ranges::fill(row, false);
            }
            queue.clear();
            std::ranges::fill(tx_count, 0);
            std::ranges::fill(rx_count, 0);
        }
        static void deliver_queue() {
            while (!queue.empty()) {
                const auto [from, pkt] = queue.front();
                queue.pop_front();
                for (const auto dest : std::views::iota(0uz, MAX_NODES)) {
                    if (!adj[from][dest] || world(dest).rx_cb == nullptr) {
                        continue;
                    }
                    rx_count[dest]++;
                    world(dest).inject(pkt); // each receiver gets its own mutable copy
                }
            }
        }
        // Advance virtual time by `ms`, one millisecond at a time, running timers and radio delivery
        static void advance(uint32_t time_ms) {
            for ([[maybe_unused]] const auto step : std::views::iota(0u, time_ms)) {
                system_t::now++;
                for ([[maybe_unused]] const auto guard : std::views::iota(0, 100000)) {
                    int fired = 0;
                    for (const auto node : std::views::iota(0uz, MAX_NODES)) {
                        fired += world(node).fire_due(system_t::now);
                    }
                    const bool had = !queue.empty();
                    deliver_queue();
                    if (fired == 0 && !had) {
                        break;
                    }
                }
            }
        }
    };

    // Instance-based platform fakes
    struct transport_t {
        std::size_t node_index = 0;
        void        init(void (*callback)(void*, std::span<uint8_t>), void* ctx) const {
            auto& node_world  = world(node_index);
            node_world.rx_cb  = callback;
            node_world.rx_ctx = ctx;
            node_world.transport_inits++;
        }
        void deinit() const {
            auto& node_world  = world(node_index);
            node_world.rx_cb  = nullptr;
            node_world.rx_ctx = nullptr;
            node_world.transport_deinits++;
        }
        void transmit(std::span<const uint8_t> packet) const {
            auto& node_world = world(node_index);
            node_world.sent.emplace_back(packet.begin(), packet.end());
            node_world.sent_mutex_depth.push_back(node_world.depth);
            if (network_t::enabled) {
                network_t::tx_count[node_index]++;
                network_t::queue.emplace_back(node_index, vec_bytes_t(packet.begin(), packet.end()));
            }
        }
    };

    struct timer_t {
        using timer_handle_t   = uint32_t;
        std::size_t node_index = 0;
        void        init() const {
            world(node_index).timer_inits++;
        }
        void deinit() const {
            auto& node_world = world(node_index);
            node_world.timer_deinits++;
            node_world.timers.clear();
        }
        timer_handle_t
        create_start_timer(void (*callback)(void*, timer_handle_t), void* ctx, uint32_t timeout_ms) const {
            auto&                node_world = world(node_index);
            const timer_handle_t handle     = ++node_world.next_handle;
            node_world.requested_timeouts.push_back(timeout_ms);
            if (node_world.sync_fire) {
                // Worst case a real backend can legally do: the callback runs before we return
                callback(ctx, handle);
                return handle;
            }
            node_world.timers.push_back({
                .handle   = handle,
                .deadline = static_cast<uint64_t>(system_t::now) + timeout_ms,
                .callback = callback,
                .ctx      = ctx,
            });
            return handle;
        }
        void cancel_callback(timer_handle_t handle) const {
            auto& node_world = world(node_index);
            node_world.cancels++;
            const auto found = std::ranges::find(node_world.timers, handle, &pending_timer_t::handle);
            if (found == node_world.timers.end()) {
                node_world.bad_cancels++; // cancelling something that is not live (already fired or never existed)
                return;
            }
            node_world.timers.erase(found);
        }
    };

    struct mutex_t {
        std::size_t node_index = 0;
        void        init() const {
            world(node_index).mutex_inits++;
        }
        void deinit() const {
            world(node_index).mutex_deinits++;
        }
        void take() const {
            auto& node_world = world(node_index);
            node_world.takes++;
            node_world.depth++;
            node_world.max_depth = std::max(node_world.max_depth, node_world.depth);
        }
        void give() const {
            auto& node_world = world(node_index);
            node_world.gives++;
            if (node_world.depth == 0) {
                node_world.unbalanced++;
            } else {
                node_world.depth--;
            }
        }
    };

    struct filesystem_t {
        std::size_t node_index = 0;
        void        init() const {
            world(node_index).fs_inits++;
        }
        void deinit() const {
            world(node_index).fs_deinits++;
        }
        void read(types::file_t file_id, std::span<uint8_t> out, uint32_t off) const {
            auto& node_world = world(node_index);
            node_world.reads++;
            std::ranges::fill(out, uint8_t{0});
            const vec_bytes_t& contents = node_world.files[static_cast<int>(file_id)];
            if (off < contents.size()) {
                const std::size_t available = std::min<std::size_t>(out.size(), contents.size() - off);
                std::ranges::copy(std::span<const uint8_t>(contents).subspan(off, available), out.begin());
            }
        }
        void write(types::file_t file_id, std::span<const uint8_t> input, uint32_t off) const {
            auto&        node_world = world(node_index);
            vec_bytes_t& contents   = node_world.files[static_cast<int>(file_id)];
            if (contents.size() < off + input.size()) {
                contents.resize(off + input.size(), 0);
            }
            std::ranges::copy(input, contents.begin() + static_cast<std::ptrdiff_t>(off));
            node_world.writes.push_back({.file = file_id, .offset = off, .size = static_cast<uint32_t>(input.size())});
        }
    };

    inline void reset_all() {
        for (const auto node : std::views::iota(0uz, MAX_NODES)) {
            world(node).reset();
        }
        network_t::reset();
        system_t::reset();
        system64_t::reset();
        rng_t::reset();
        sha256_t::reset();
        aes_t::reset();
        ed25519_t::reset();
        x25519_t::reset();
    }
    struct env_t {
        env_t() {
            reset_all();
        }
    };

    // Node type aliases
    using passive_node_t = bhop::passive::node_t<transport_t, timer_t, mutex_t, rng_t, sha256_t, system_t>;
    using passive_cfg_t  = bhop::passive::config_t<transport_t, timer_t, mutex_t>;

    using active_node_t = bhop::active::
        node_t<transport_t, filesystem_t, timer_t, mutex_t, aes_t, ed25519_t, x25519_t, rng_t, sha256_t, system_t>;
    using active_cfg_t = bhop::active::config_t<transport_t, filesystem_t, timer_t, mutex_t>;

    using active_node_timer_t  = bhop::node_timer_t<mutex_t, timer_t, transport_t, true>;
    using passive_node_timer_t = bhop::node_timer_t<mutex_t, timer_t, transport_t, false>;

    // Event sink for active nodes
    struct event_rec_t {
        bhop::active::event_t      event{};
        bhop::active::event_data_t data;
        vec_bytes_t                message; // copy of the payload for MESSAGE_RECEIVED
    };

    struct event_log_t {
        std::vector<event_rec_t> records;
    };

    // Default log for single-node tests; cleared by event_reset_t
    inline event_log_t& default_event_log() {
        static event_log_t log;
        return log;
    }

    inline void event_sink(void* ctx, bhop::active::event_t event, bhop::active::event_data_t data) {
        auto&       log = *static_cast<event_log_t*>(ctx);
        event_rec_t record{.event = event, .data = data, .message = {}};
        if (const auto* msg_data = std::get_if<bhop::active::msg_recv_data_t>(&data)) {
            record.message.assign(msg_data->second.begin(), msg_data->second.end());
        }
        log.records.push_back(std::move(record));
    }

    struct event_reset_t {
        event_reset_t() {
            default_event_log().records.clear();
        }
    };

    inline active_cfg_t
    make_active_cfg(std::size_t node_index = 0, bool first_boot = true, event_log_t* log = &default_event_log()) {
        active_cfg_t config{};
        config.is_first_boot        = first_boot;
        config.event_sink           = event_sink;
        config.arg                  = log;
        config.transport.node_index = config.timer.node_index = config.mutex.node_index = config.filesystem.node_index =
            node_index;
        return config;
    }

    inline passive_cfg_t make_passive_cfg(std::size_t node_index = 0) {
        passive_cfg_t config{};
        config.transport.node_index = config.timer.node_index = config.mutex.node_index = node_index;
        return config;
    }

    // Packet builder: constructs wire packets straight from spec sections 5.1 - 5.5
    inline types::node_id_t id_of(uint8_t fill) {
        types::node_id_t node_id{};
        node_id.fill(fill);
        return node_id;
    }

    inline types::node_id_t node_id_from_pub(const types::ed25519_key_t& pub) {
        return truncated<types::node_id_t>(sha256_raw(pub.data(), pub.size()));
    }

    inline types::packet_id_t packet_id_of(const vec_bytes_t& pkt) {
        // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-pointer-arithmetic)
        return truncated<types::packet_id_t>(sha256_raw(pkt.data() + 9, pkt.size() - 9));
    }

    inline void fix_packet_id(vec_bytes_t& pkt) {
        const auto packet_id = packet_id_of(pkt);
        std::ranges::copy(packet_id, pkt.begin() + 1);
    }

    struct build_opts_t {
        uint8_t          hop           = static_cast<uint8_t>(cfg::MAX_HOPS_PER_PACKET);
        uint8_t          reserved_bits = 0; // upper nibble of byte 0
        uint8_t          version       = 1;
        uint8_t          reserved_byte = 0; // byte 10
        types::node_id_t sender        = id_of(0xAA);
        types::node_id_t target        = id_of(0xBB);
        bool             valid_id      = true;
    };

    // type is the raw 4-bit value so tests can build unassigned types too
    inline vec_bytes_t build_packet(uint8_t type, const vec_bytes_t& payload, const build_opts_t& opts = {}) {
        vec_bytes_t pkt(consts::HEADER_PACKET_SIZE, 0);
        pkt[0]  = static_cast<uint8_t>((opts.reserved_bits << 4) | (opts.hop & 0x0F));
        pkt[9]  = static_cast<uint8_t>((type << 4) | (opts.version & 0x0F));
        pkt[10] = opts.reserved_byte;
        std::ranges::copy(opts.sender, pkt.begin() + 11);
        std::ranges::copy(opts.target, pkt.begin() + 27);
        append(pkt, payload);
        if (opts.valid_id) {
            fix_packet_id(pkt);
        }
        return pkt;
    }

    inline vec_bytes_t payload_of_size(std::size_t count, uint8_t seed = 0x11) {
        vec_bytes_t result(count);
        std::ranges::transform(std::views::iota(0uz, count), result.begin(), [seed](std::size_t idx) {
            return static_cast<uint8_t>(seed + (idx * 7));
        });
        return result;
    }

    using bhop::packet::type_t;
    constexpr uint8_t type_byte(type_t type) {
        return static_cast<uint8_t>(type);
    }

    inline vec_bytes_t data_packet(std::size_t chunk_bytes, const build_opts_t& opts = {}) {
        return build_packet(
            type_byte(type_t::MESSAGE_DATA), payload_of_size(consts::DATA_PACKET_SIZE + chunk_bytes), opts);
    }

    inline vec_bytes_t handshake_packet(bool initiator, const build_opts_t& opts = {}) {
        return build_packet(type_byte(initiator ? type_t::HANDSHAKE_INITIATE : type_t::HANDSHAKE_RESPOND),
                            payload_of_size(consts::HANDSHAKE_PACKET_SIZE),
                            opts);
    }

    inline vec_bytes_t ack_packet(const build_opts_t& opts = {}) {
        return build_packet(type_byte(type_t::MESSAGE_ACK), payload_of_size(consts::MESSAGE_ACK_PACKET_SIZE), opts);
    }

    inline vec_bytes_t close_packet(const build_opts_t& opts = {}) {
        return build_packet(type_byte(type_t::CLOSE), payload_of_size(consts::CLOSE_PACKET_SIZE), opts);
    }

    inline uint8_t hop_of(const vec_bytes_t& pkt) {
        return static_cast<uint8_t>(pkt[0] & 0x0F);
    }

    // A packet "validates" for a downstream node if it passes the stateless checks of spec section 6
    inline bool id_matches(const vec_bytes_t& pkt) {
        if (pkt.size() < consts::HEADER_PACKET_SIZE) {
            return false;
        }
        const auto expected = packet_id_of(pkt);
        return std::ranges::equal(expected, pkt | std::views::drop(1) | std::views::take(expected.size()));
    }

} // namespace fake
