#pragma once

// Test doubles for every platform concept in utils/platform.hpp, plus helpers for building
// protocol-correct packets from the spec (NOT from the library's own code).
//
// Design:
//  * Stateless instance types (transport, timer, mutex, filesystem) carry only an `id`, and all
//    of their state lives in fake::world(id). A node copies its config, so instances must be
//    cheap to copy; a node id lets one process host many nodes (see fake::net).
//  * Static types (rng, sha256, aes, ed25519, x25519, system) keep static state, cleared by
//    fake::reset_all().
//  * Crypto is REAL for SHA-256/HMAC/HKDF (so packet IDs and node IDs are the real thing) and a
//    deterministic toy for AES-CCM / Ed25519 / X25519 that keeps the properties the protocol
//    relies on (tag binds key+nonce+aad+ciphertext, signatures bind key+data, DH is symmetric).

#include "utils/platform.hpp"
#include "utils/packet.hpp"
#include "utils/config.hpp"
#include "utils/constants.hpp"
#include "utils/types.hpp"
#include "active/types.hpp"
#include "active/node.hpp"
#include "passive/node.hpp"

#include <map>
#include <tuple>
#include <deque>
#include <array>
#include <vector>
#include <cstring>
#include <cstdint>
#include <functional>
#include <algorithm>

namespace fake {

    namespace types = bhop::types;
    namespace cfg   = bhop::config;
    namespace k     = bhop::constants;
    using bytes     = std::vector<uint8_t>;

    inline constexpr int MAX_NODES = 16;

    // ------------------------------------------------------------------------------------------
    // Clock + secure wipe
    // ------------------------------------------------------------------------------------------
    template<typename Tick>
    struct basic_system {
        using tick_type_t                     = Tick;
        static inline Tick        now         = 1000;
        static inline std::size_t wipe_calls  = 0;
        static inline std::size_t wiped_bytes = 0;
        static Tick               now_ms() {
            return now;
        }
        static void secure_memset(std::span<uint8_t> s) {
            std::memset(s.data(), 0, s.size());
            wipe_calls++;
            wiped_bytes += s.size();
        }
        static void reset() {
            now         = 1000;
            wipe_calls  = 0;
            wiped_bytes = 0;
        }
    };
    using system   = basic_system<uint32_t>;
    using system64 = basic_system<uint64_t>;

    // ------------------------------------------------------------------------------------------
    // RNG: scripted bytes first, then a deterministic xorshift stream
    // ------------------------------------------------------------------------------------------
    struct rng {
        static inline std::deque<uint8_t> script{};
        static inline uint64_t            state = 0x9E3779B97F4A7C15ULL;
        static inline std::size_t         calls = 0;

        static void get(std::span<uint8_t> out) {
            calls++;
            for (auto& b : out) {
                if (!script.empty()) {
                    b = script.front();
                    script.pop_front();
                    continue;
                }
                state ^= state >> 12;
                state ^= state << 25;
                state ^= state >> 27;
                b = static_cast<uint8_t>((state * 0x2545F4914F6CDD1DULL) >> 56);
            }
        }
        static void push_u32(uint32_t v) {
            for (int i = 0; i < 4; i++) {
                script.push_back(static_cast<uint8_t>(v >> (8 * i)));
            }
        }
        static void push_bytes(const bytes& b) {
            script.insert(script.end(), b.begin(), b.end());
        }
        static void reset() {
            script.clear();
            state = 0x9E3779B97F4A7C15ULL;
            calls = 0;
        }
    };

    // ------------------------------------------------------------------------------------------
    // SHA-256 / HMAC / HKDF (real)
    // ------------------------------------------------------------------------------------------
    inline std::array<uint8_t, 32> sha256_raw(const uint8_t* d, std::size_t n) {
        static constexpr uint32_t K[64] = {
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
            0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
            0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
            0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
            0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
            0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
            0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
            0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};
        uint32_t h[8] = {
            0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};

        bytes m(d, d + n);
        m.push_back(0x80);
        while (m.size() % 64 != 56) {
            m.push_back(0);
        }
        const uint64_t bits = static_cast<uint64_t>(n) * 8;
        for (int i = 7; i >= 0; i--) {
            m.push_back(static_cast<uint8_t>(bits >> (8 * i)));
        }

        auto rotr = [](uint32_t x, int c) {
            return (x >> c) | (x << (32 - c));
        };
        for (std::size_t off = 0; off < m.size(); off += 64) {
            uint32_t w[64];
            for (int i = 0; i < 16; i++) {
                w[i] = (uint32_t(m[off + 4 * i]) << 24) | (uint32_t(m[off + 4 * i + 1]) << 16) |
                       (uint32_t(m[off + 4 * i + 2]) << 8) | uint32_t(m[off + 4 * i + 3]);
            }
            for (int i = 16; i < 64; i++) {
                const uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
                const uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
                w[i]              = w[i - 16] + s0 + w[i - 7] + s1;
            }
            uint32_t a = h[0], b = h[1], c = h[2], dd = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
            for (int i = 0; i < 64; i++) {
                const uint32_t S1  = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
                const uint32_t ch  = (e & f) ^ (~e & g);
                const uint32_t t1  = hh + S1 + ch + K[i] + w[i];
                const uint32_t S0  = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
                const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
                const uint32_t t2  = S0 + maj;
                hh                 = g;
                g                  = f;
                f                  = e;
                e                  = dd + t1;
                dd                 = c;
                c                  = b;
                b                  = a;
                a                  = t1 + t2;
            }
            h[0] += a;
            h[1] += b;
            h[2] += c;
            h[3] += dd;
            h[4] += e;
            h[5] += f;
            h[6] += g;
            h[7] += hh;
        }
        std::array<uint8_t, 32> out{};
        for (int i = 0; i < 8; i++) {
            out[4 * i]     = static_cast<uint8_t>(h[i] >> 24);
            out[4 * i + 1] = static_cast<uint8_t>(h[i] >> 16);
            out[4 * i + 2] = static_cast<uint8_t>(h[i] >> 8);
            out[4 * i + 3] = static_cast<uint8_t>(h[i]);
        }
        return out;
    }
    inline std::array<uint8_t, 32> sha256_of(const bytes& b) {
        return sha256_raw(b.data(), b.size());
    }

    inline std::array<uint8_t, 32> hmac_sha256(const bytes& key_in, const bytes& msg) {
        bytes key = key_in;
        if (key.size() > 64) {
            auto h = sha256_of(key);
            key.assign(h.begin(), h.end());
        }
        key.resize(64, 0);
        bytes ipad(64), opad(64);
        for (int i = 0; i < 64; i++) {
            ipad[i] = key[i] ^ 0x36;
            opad[i] = key[i] ^ 0x5c;
        }
        bytes inner = ipad;
        inner.insert(inner.end(), msg.begin(), msg.end());
        auto  ih    = sha256_of(inner);
        bytes outer = opad;
        outer.insert(outer.end(), ih.begin(), ih.end());
        return sha256_of(outer);
    }

    // HKDF-SHA256 (RFC 5869): Extract(salt, ikm) then Expand(prk, info, len)
    inline bytes hkdf_sha256(const bytes& salt, const bytes& info, const bytes& ikm, std::size_t len) {
        auto  prk_a = hmac_sha256(salt, ikm);
        bytes prk(prk_a.begin(), prk_a.end());
        bytes okm, t;
        for (uint8_t i = 1; okm.size() < len; i++) {
            bytes in = t;
            in.insert(in.end(), info.begin(), info.end());
            in.push_back(i);
            auto n = hmac_sha256(prk, in);
            t.assign(n.begin(), n.end());
            okm.insert(okm.end(), t.begin(), t.end());
        }
        okm.resize(len);
        return okm;
    }

    struct sha256 {
        static inline std::size_t hash_calls = 0;
        static void               hash(std::span<const uint8_t> data, types::sha256_digest_t& digest) {
            hash_calls++;
            digest = sha256_raw(data.data(), data.size());
        }
        static void hkdf(std::span<const uint8_t>   salt,
                         std::span<const uint8_t>   info,
                         const types::x25519_key_t& ikm,
                         types::sha256_hkdf_t&      out) {
            auto okm = hkdf_sha256(bytes(salt.begin(), salt.end()),
                                   bytes(info.begin(), info.end()),
                                   bytes(ikm.begin(), ikm.end()),
                                   out.size());
            std::copy(okm.begin(), okm.end(), out.begin());
        }
        static void reset() {
            hash_calls = 0;
        }
    };

    // ------------------------------------------------------------------------------------------
    // Toy AES-128-CCM (keeps: tag binds key, nonce, aad, ciphertext; wrong anything => reject)
    // ------------------------------------------------------------------------------------------
    struct aes {
        struct call {
            bool                  encrypt{};
            bool                  ok{true};
            types::aes_key_t      key{};
            types::aes_nonce_t    nonce{};
            bytes                 aad;
            bytes                 plain;
            bytes                 cipher;
            types::aes_auth_tag_t tag{};
        };
        static inline std::vector<call> calls{};

        static bytes xor_stream(const types::aes_key_t& key, const types::aes_nonce_t& nonce, const bytes& in) {
            bytes out(in.size());
            for (std::size_t blk = 0; blk * 32 < in.size(); blk++) {
                bytes seed = {'k', 's'};
                seed.insert(seed.end(), key.begin(), key.end());
                seed.insert(seed.end(), nonce.begin(), nonce.end());
                for (int i = 0; i < 4; i++) {
                    seed.push_back(static_cast<uint8_t>(blk >> (8 * i)));
                }
                auto ks = sha256_of(seed);
                for (std::size_t j = 0; j < 32 && blk * 32 + j < in.size(); j++) {
                    out[blk * 32 + j] = in[blk * 32 + j] ^ ks[j];
                }
            }
            return out;
        }
        static types::aes_auth_tag_t
        mac(const types::aes_key_t& key, const types::aes_nonce_t& nonce, const bytes& aad, const bytes& cipher) {
            bytes m = {'t', 'g'};
            m.insert(m.end(), key.begin(), key.end());
            m.insert(m.end(), nonce.begin(), nonce.end());
            for (int i = 0; i < 4; i++) {
                m.push_back(static_cast<uint8_t>(aad.size() >> (8 * i)));
            }
            m.insert(m.end(), aad.begin(), aad.end());
            m.insert(m.end(), cipher.begin(), cipher.end());
            auto                  h = sha256_of(m);
            types::aes_auth_tag_t t{};
            std::copy_n(h.begin(), t.size(), t.begin());
            return t;
        }

        static void encrypt(const types::aes_key_t&   key,
                            const types::aes_nonce_t& nonce,
                            std::span<const uint8_t>  aad,
                            types::aes_auth_tag_t&    tag_out,
                            std::span<const uint8_t>  input,
                            std::span<uint8_t>        output) {
            const bytes plain(input.begin(), input.end());
            const bytes a(aad.begin(), aad.end());
            const bytes c = xor_stream(key, nonce, plain);
            std::copy(c.begin(), c.end(), output.begin());
            tag_out = mac(key, nonce, a, c);
            calls.push_back({true, true, key, nonce, a, plain, c, tag_out});
        }
        static bool decrypt(const types::aes_key_t&      key,
                            const types::aes_nonce_t&    nonce,
                            std::span<const uint8_t>     aad,
                            const types::aes_auth_tag_t& tag_in,
                            std::span<uint8_t>           output,
                            std::span<const uint8_t>     input) {
            const bytes c(input.begin(), input.end());
            const bytes a(aad.begin(), aad.end());
            const bool  ok = (mac(key, nonce, a, c) == tag_in);
            bytes       p;
            if (ok) {
                p = xor_stream(key, nonce, c);
                std::copy(p.begin(), p.end(), output.begin());
            }
            calls.push_back({false, ok, key, nonce, a, p, c, tag_in});
            return ok;
        }
        static void reset() {
            calls.clear();
        }
    };

    // ------------------------------------------------------------------------------------------
    // Toy Ed25519: pub = H(seed); sig binds pub + data
    // ------------------------------------------------------------------------------------------
    struct ed25519 {
        static inline std::size_t sign_calls = 0, verify_calls = 0;

        static void get_pub_key_from_seed(const types::ed25519_seed_t& seed, types::ed25519_key_t& out) {
            bytes m = {'e', 'd', 'p'};
            m.insert(m.end(), seed.begin(), seed.end());
            out = sha256_of(m);
        }
        static types::ed25519_signature_t sign_with_pub(const types::ed25519_key_t& pub,
                                                        std::span<const uint8_t>    data) {
            bytes m = {'e', 'd', 'R'};
            m.insert(m.end(), pub.begin(), pub.end());
            m.insert(m.end(), data.begin(), data.end());
            types::ed25519_signature_t sig{};
            sig.R    = sha256_of(m);
            bytes m2 = {'e', 'd', 'S'};
            m2.insert(m2.end(), sig.R.begin(), sig.R.end());
            m2.insert(m2.end(), m.begin() + 3, m.end());
            sig.S = sha256_of(m2);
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

    // ------------------------------------------------------------------------------------------
    // Toy X25519: pub = H(priv); secret = H(sorted pair of pubs) so both sides agree
    // ------------------------------------------------------------------------------------------
    struct x25519 {
        static inline std::size_t  keygen_calls = 0;
        static types::x25519_key_t pub_of(const types::x25519_key_t& priv) {
            bytes m = {'x', 'p'};
            m.insert(m.end(), priv.begin(), priv.end());
            return sha256_of(m);
        }
        static void generate_keys(types::x25519_key_t& pub, types::x25519_key_t& priv) {
            keygen_calls++;
            rng::get(priv);
            pub = pub_of(priv);
        }
        static bool get_shared_secret(const types::x25519_key_t& peer_pub,
                                      const types::x25519_key_t& my_priv,
                                      types::x25519_key_t&       out) {
            const types::x25519_key_t zero{};
            if (peer_pub == zero) {
                return false;
            }
            const auto mine = pub_of(my_priv);
            const auto lo   = std::min(mine, peer_pub);
            const auto hi   = std::max(mine, peer_pub);
            bytes      m    = {'x', 's'};
            m.insert(m.end(), lo.begin(), lo.end());
            m.insert(m.end(), hi.begin(), hi.end());
            out = sha256_of(m);
            return true;
        }
        static void reset() {
            keygen_calls = 0;
        }
    };

    // ------------------------------------------------------------------------------------------
    // Per-node world: everything the instance-based fakes touch
    // ------------------------------------------------------------------------------------------
    struct pending_timer {
        uint32_t handle{};
        uint64_t deadline{};
        void (*cb)(void*, uint32_t){};
        void* ctx{};
    };
    struct write_rec {
        types::file_t file{};
        uint32_t      offset{};
        uint32_t      size{};
    };

    struct world_t {
        // transport
        void (*rx_cb)(void*, std::span<uint8_t>){};
        void*              rx_ctx{};
        int                transport_inits{}, transport_deinits{};
        std::vector<bytes> sent;
        std::vector<int>   sent_mutex_depth; // mutex depth at the moment of each transmit
        // timer
        int                        timer_inits{}, timer_deinits{};
        uint32_t                   next_handle{};
        std::vector<pending_timer> timers;
        std::vector<uint32_t>      requested_timeouts;
        int                        cancels{}, bad_cancels{};
        bool                       sync_fire{}; // fire the callback inside register_callback
        // mutex
        int mutex_inits{}, mutex_deinits{}, depth{}, max_depth{}, takes{}, gives{}, unbalanced{};
        // filesystem
        int                    fs_inits{}, fs_deinits{};
        std::map<int, bytes>   files;
        std::vector<write_rec> writes;
        int                    reads{};

        void reset() {
            *this = world_t{};
        }

        // Deliver a packet to this node as if the radio had heard it
        void inject(bytes pkt) const {
            if (rx_cb != nullptr) {
                rx_cb(rx_ctx, std::span<uint8_t>(pkt.data(), pkt.size()));
            }
        }
        std::size_t pending() const {
            return timers.size();
        }

        // Fire the timers due at or before `now`, earliest first. Returns how many fired.
        int fire_due(uint64_t now) {
            int fired = 0;
            for (;;) {
                auto it = std::min_element(timers.begin(), timers.end(), [](const auto& a, const auto& b) {
                    return std::tie(a.deadline, a.handle) < std::tie(b.deadline, b.handle);
                });
                if (it == timers.end() || it->deadline > now) {
                    break;
                }
                const auto t = *it;
                timers.erase(it);
                t.cb(t.ctx, t.handle);
                fired++;
            }
            return fired;
        }
        // Fire everything regardless of deadline
        int fire_all() {
            return fire_due(~uint64_t{0});
        }
    };

    inline world_t& world(int id) {
        static std::array<world_t, MAX_NODES> w{};
        return w[static_cast<std::size_t>(id)];
    }

    // ------------------------------------------------------------------------------------------
    // Multi-node network (optional): flood every transmission to the adjacent nodes
    // ------------------------------------------------------------------------------------------
    struct net {
        static inline bool                                               enabled = false;
        static inline std::array<std::array<bool, MAX_NODES>, MAX_NODES> adj{};
        static inline std::deque<std::pair<int, bytes>>                  queue{};
        static inline std::array<int, MAX_NODES>                         tx_count{};
        static inline std::array<int, MAX_NODES>                         rx_count{};

        static void link(int a, int b) {
            adj[a][b] = adj[b][a] = true;
            enabled               = true;
        }
        static void reset() {
            enabled = false;
            for (auto& r : adj) {
                r.fill(false);
            }
            queue.clear();
            tx_count.fill(0);
            rx_count.fill(0);
        }
        static void deliver_queue() {
            while (!queue.empty()) {
                auto [from, pkt] = queue.front();
                queue.pop_front();
                for (int to = 0; to < MAX_NODES; to++) {
                    if (!adj[from][to] || world(to).rx_cb == nullptr) {
                        continue;
                    }
                    rx_count[to]++;
                    world(to).inject(pkt); // each receiver gets its own mutable copy
                }
            }
        }
        // Advance virtual time by `ms`, one millisecond at a time, running timers and radio delivery
        static void advance(uint32_t ms) {
            for (uint32_t t = 0; t < ms; t++) {
                system::now++;
                for (int guard = 0; guard < 100000; guard++) {
                    int fired = 0;
                    for (int i = 0; i < MAX_NODES; i++) {
                        fired += world(i).fire_due(system::now);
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

    // ------------------------------------------------------------------------------------------
    // Instance-based platform fakes
    // ------------------------------------------------------------------------------------------
    struct transport {
        int  id = 0;
        void init(void (*cb)(void*, std::span<uint8_t>), void* ctx) {
            auto& w  = world(id);
            w.rx_cb  = cb;
            w.rx_ctx = ctx;
            w.transport_inits++;
        }
        void deinit() {
            auto& w  = world(id);
            w.rx_cb  = nullptr;
            w.rx_ctx = nullptr;
            w.transport_deinits++;
        }
        void transmit(std::span<const uint8_t> p) {
            auto& w = world(id);
            w.sent.emplace_back(p.begin(), p.end());
            w.sent_mutex_depth.push_back(w.depth);
            if (net::enabled) {
                net::tx_count[static_cast<std::size_t>(id)]++;
                net::queue.emplace_back(id, bytes(p.begin(), p.end()));
            }
        }
    };

    struct timer {
        using timer_handle_t = uint32_t;
        int  id              = 0;
        void init() {
            world(id).timer_inits++;
        }
        void deinit() {
            auto& w = world(id);
            w.timer_deinits++;
            w.timers.clear();
        }
        timer_handle_t register_callback(void (*cb)(void*, timer_handle_t), void* ctx, uint32_t timeout_ms) {
            auto&          w = world(id);
            const uint32_t h = ++w.next_handle;
            w.requested_timeouts.push_back(timeout_ms);
            if (w.sync_fire) {
                // Worst case a real backend can legally do: the callback runs before we return
                cb(ctx, h);
                return h;
            }
            w.timers.push_back({h, uint64_t{system::now} + timeout_ms, cb, ctx});
            return h;
        }
        void cancel_callback(timer_handle_t h) {
            auto& w = world(id);
            w.cancels++;
            auto it = std::find_if(w.timers.begin(), w.timers.end(), [h](const auto& t) {
                return t.handle == h;
            });
            if (it == w.timers.end()) {
                w.bad_cancels++; // cancelling something that is not live (already fired or never existed)
                return;
            }
            w.timers.erase(it);
        }
    };

    struct mutex {
        int  id = 0;
        void init() {
            world(id).mutex_inits++;
        }
        void deinit() {
            world(id).mutex_deinits++;
        }
        void take() {
            auto& w = world(id);
            w.takes++;
            w.depth++;
            w.max_depth = std::max(w.max_depth, w.depth);
        }
        void give() {
            auto& w = world(id);
            w.gives++;
            if (w.depth == 0) {
                w.unbalanced++;
            } else {
                w.depth--;
            }
        }
    };

    struct filesystem {
        int  id = 0;
        void init() {
            world(id).fs_inits++;
        }
        void deinit() {
            world(id).fs_deinits++;
        }
        void read(types::file_t f, std::span<uint8_t> out, uint32_t off) {
            auto& w = world(id);
            w.reads++;
            std::fill(out.begin(), out.end(), 0);
            auto& file = w.files[static_cast<int>(f)];
            for (std::size_t i = 0; i < out.size() && off + i < file.size(); i++) {
                out[i] = file[off + i];
            }
        }
        void write(types::file_t f, std::span<const uint8_t> in, uint32_t off) {
            auto& w    = world(id);
            auto& file = w.files[static_cast<int>(f)];
            if (file.size() < off + in.size()) {
                file.resize(off + in.size(), 0);
            }
            std::copy(in.begin(), in.end(), file.begin() + off);
            w.writes.push_back({f, off, static_cast<uint32_t>(in.size())});
        }
    };

    inline void reset_all() {
        for (int i = 0; i < MAX_NODES; i++) {
            world(i).reset();
        }
        net::reset();
        system::reset();
        system64::reset();
        rng::reset();
        sha256::reset();
        aes::reset();
        ed25519::reset();
        x25519::reset();
    }
    struct env {
        env() {
            reset_all();
        }
    };

    // ------------------------------------------------------------------------------------------
    // Node type aliases
    // ------------------------------------------------------------------------------------------
    using passive_node = bhop::passive::node_t<transport, timer, mutex, rng, sha256, system>;
    using passive_cfg  = bhop::passive::config_t<transport, timer, mutex>;
    using active_node =
        bhop::active::node_t<transport, filesystem, timer, mutex, aes, ed25519, x25519, rng, sha256, system>;
    using active_cfg         = bhop::active::config_t<transport, filesystem, timer, mutex>;
    using node_timer         = bhop::node_timer_t<timer, transport, true>;
    using passive_node_timer = bhop::node_timer_t<timer, transport, false>;

    // Event sink for active nodes (the library's sink has no context pointer, so it is global)
    struct event_rec {
        bhop::active::event_t      event;
        bhop::active::event_data_t data;
        bytes                      message; // copy of the payload for MESSAGE_RECEIVED
    };
    inline std::vector<event_rec>& events() {
        static std::vector<event_rec> e;
        return e;
    }
    inline void event_sink(bhop::active::event_t ev, bhop::active::event_data_t data) {
        event_rec r{ev, data, {}};
        if (auto* m = std::get_if<bhop::active::msg_recv_data_t>(&data)) {
            r.message.assign(m->second.begin(), m->second.end());
        }
        events().push_back(std::move(r));
    }
    struct event_reset {
        event_reset() {
            events().clear();
        }
    };

    inline passive_cfg make_passive_cfg(int id = 0) {
        passive_cfg c{};
        c.transport.id = c.timer.id = c.mutex.id = id;
        return c;
    }
    inline active_cfg make_active_cfg(int id = 0, bool first_boot = true) {
        active_cfg c{};
        c.is_first_boot = first_boot;
        c.event_sink    = event_sink;
        c.transport.id = c.timer.id = c.mutex.id = c.filesystem.id = id;
        return c;
    }

    // ------------------------------------------------------------------------------------------
    // Packet builder: constructs wire packets straight from spec sections 5.1 - 5.5
    // ------------------------------------------------------------------------------------------
    inline types::node_id_t id_of(uint8_t fill) {
        types::node_id_t id{};
        id.fill(fill);
        return id;
    }
    inline types::node_id_t node_id_from_pub(const types::ed25519_key_t& pub) {
        const auto       h = sha256_raw(pub.data(), pub.size());
        types::node_id_t id{};
        std::copy_n(h.begin(), id.size(), id.begin());
        return id;
    }
    inline types::packet_id_t packet_id_of(const bytes& pkt) {
        const auto         h = sha256_raw(pkt.data() + 9, pkt.size() - 9);
        types::packet_id_t id{};
        std::copy_n(h.begin(), id.size(), id.begin());
        return id;
    }
    inline void fix_packet_id(bytes& pkt) {
        const auto id = packet_id_of(pkt);
        std::copy(id.begin(), id.end(), pkt.begin() + 1);
    }

    struct build_opts {
        uint8_t          hop           = static_cast<uint8_t>(cfg::MAX_HOPS_PER_PACKET);
        uint8_t          reserved_bits = 0; // upper nibble of byte 0
        uint8_t          version       = 1;
        uint8_t          reserved_byte = 0; // byte 10
        types::node_id_t sender        = id_of(0xAA);
        types::node_id_t target        = id_of(0xBB);
        bool             valid_id      = true;
    };

    // type is the raw 4-bit value so tests can build unassigned types too
    inline bytes build_packet(uint8_t type, const bytes& payload, const build_opts& o = {}) {
        bytes p(k::HEADER_PACKET_SIZE, 0);
        p[0]  = static_cast<uint8_t>((o.reserved_bits << 4) | (o.hop & 0x0F));
        p[9]  = static_cast<uint8_t>((type << 4) | (o.version & 0x0F));
        p[10] = o.reserved_byte;
        std::copy(o.sender.begin(), o.sender.end(), p.begin() + 11);
        std::copy(o.target.begin(), o.target.end(), p.begin() + 27);
        p.insert(p.end(), payload.begin(), payload.end());
        if (o.valid_id) {
            fix_packet_id(p);
        }
        return p;
    }
    inline bytes payload_of_size(std::size_t n, uint8_t seed = 0x11) {
        bytes b(n);
        for (std::size_t i = 0; i < n; i++) {
            b[i] = static_cast<uint8_t>(seed + i * 7);
        }
        return b;
    }
    using bhop::packet::type_t;
    inline uint8_t T(type_t t) {
        return static_cast<uint8_t>(t);
    }

    inline bytes data_packet(std::size_t chunk_bytes, const build_opts& o = {}) {
        return build_packet(T(type_t::MESSAGE_DATA), payload_of_size(k::DATA_PACKET_SIZE + chunk_bytes), o);
    }
    inline bytes handshake_packet(bool initiator, const build_opts& o = {}) {
        return build_packet(T(initiator ? type_t::HANDSHAKE_INITIATE : type_t::HANDSHAKE_RESPOND),
                            payload_of_size(k::HANDSHAKE_PACKET_SIZE),
                            o);
    }
    inline bytes ack_packet(const build_opts& o = {}) {
        return build_packet(T(type_t::MESSAGE_ACK), payload_of_size(k::MESSAGE_ACK_PACKET_SIZE), o);
    }
    inline bytes close_packet(const build_opts& o = {}) {
        return build_packet(T(type_t::CLOSE), payload_of_size(k::CLOSE_PACKET_SIZE), o);
    }

    inline uint8_t hop_of(const bytes& p) {
        return p[0] & 0x0F;
    }

    // A packet "validates" for a downstream node if it passes the stateless checks of spec section 6
    inline bool id_matches(const bytes& p) {
        return p.size() >= k::HEADER_PACKET_SIZE && packet_id_of(p) == [&] {
            types::packet_id_t id{};
            std::copy_n(p.begin() + 1, id.size(), id.begin());
            return id;
        }();
    }

} // namespace fake
