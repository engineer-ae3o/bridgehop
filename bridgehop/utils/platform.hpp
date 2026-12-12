#pragma once


#include "utils/types.hpp"

#include <bit>
#include <span>
#include <cstdint>
#include <concepts>


// This file contains the platform specific functions to be provided
// for this implementation of BridgeHop to function properly

// These include the transport layer (LoRa, sockets etc), AES-128-CCM, SHA256
// X25519 (ECDHE with Curve25519), Ed25519 (EdDSA) and filesystem ops.
// NOTE: The library is guaranteed to use these functions properly.


namespace bhop::platform {

    // The protocol spec enforces a byte order of little endian
    // This library only supports little endian systems
    static_assert(std::endian::native == std::endian::little);

    template<class T>
    concept transport =
        std::copy_constructible<T> && std::default_initializable<T> &&
        requires(
            T& type, std::span<const uint8_t> packet, void (*callback)(void*, std::span<const uint8_t>), void* ctx) {
            // init initializes necessary state used by the transport object and deinit tears them down
            // Since reception is an inherently asynchronous event, we register a callback that gets
            // called when a packet is received, and the app passes a span to packet to our callback
            // init should also register the packet reception callback. It is NOT ISR safe.
            // deinit should unregister the callback so as not to hold a dangling reference to the node object
            { type.init(callback, ctx) };
            { type.deinit() };
            // Transfer data over the physical layer.
            { type.transmit(packet) };
        };

    template<class T>
    concept timer = std::copy_constructible<T> && std::default_initializable<T> &&
                    requires(T&                type,
                             T::timer_handle_t timer,
                             void (*callback)(void*, typename T::timer_handle_t),
                             void*    ctx,
                             uint32_t timeout_ms) {
                        typename T::timer_handle_t;
                        // init should initialize necessary state used by the timer object and deinit tears them down
                        // deinit should also cancel all pending timers if there are any left. The timers should
                        // be created as oneshot timers. The library will re-register them when needed.
                        { type.init() };
                        { type.deinit() };
                        // Register a callback to be called after a timeout. Returns the handle of the created timer.
                        // The timer for the callback should be started immediately.
                        // The number of timers an application should provide for use of the library is
                        // equal to MAX_ACTIVE_SESSIONS + MAX_PENDING_PACKETS_TO_RELAY (utils/config.hpp)
                        // Since the timer is oneshot, its resources should be freed after the callback has run
                        {
                            type.create_start_timer(callback, ctx, timeout_ms)
                        } -> std::same_as<typename T::timer_handle_t>;
                        // Cancels and deletes an already created and running timer with its handle
                        { type.delete_timer(timer) };
                    };

    template<class T>
    concept filesystem = std::copy_constructible<T> && std::default_initializable<T> &&
                         requires(T&                       type,
                                  types::file_t            file,
                                  std::span<uint8_t>       rw_data,
                                  std::span<const uint8_t> ro_data,
                                  uint32_t                 offset) {
                             // init opens (or creates on first boot) used files by the library and deinits closes them
                             { type.init() };
                             { type.deinit() };
                             // Read and write into files used by this library. By the time the application calls into this
                             // library, these files should have already been opened. Errors on file ops should be handled by
                             // the caller since those failure modes are invisible to the library and are implementation details.
                             { type.read(file, rw_data, offset) };
                             { type.write(file, ro_data, offset) };
                         };

    template<class T>
    concept mutex = std::copy_constructible<T> && std::default_initializable<T> && requires(T& type) {
        // init sets up the mutex object and deinit tears them down
        { type.init() };
        { type.deinit() };
        // Should block indefinitely till the mutex is released
        { type.take() };
        // Straightforward. Releases the taken mutex
        { type.give() };
    };

    template<class T>
    concept aes_128_ccm = requires(const types::aes_key_t&      key,
                                   const types::aes_nonce_t&    nonce,
                                   const types::aes_aad_data_t& aad,
                                   const types::aes_auth_tag_t& auth_tag_input,
                                   types::aes_auth_tag_t&       auth_tag_output,
                                   std::span<const uint8_t>     input,
                                   std::span<uint8_t>           output) {
        // Encrypt data with AES-128-CCM and get the authentication tag
        // input is the plaintext and output is the ciphertext.
        // The ciphertext buffer is guaranteed be at least the size of the plaintext buffer
        // That is, the plaintext buffer size takes priority
        { T::encrypt(key, nonce, aad, auth_tag_output, input, output) };
        // Returns true if the data is decrypted and authenticated successfully, false otherwise
        // input is the ciphertext and output is the plaintext
        // The plaintext buffer is guaranteed be at least the size of the ciphertext buffer
        // That is, the ciphertext buffer size takes priority
        { T::decrypt(key, nonce, aad, auth_tag_input, output, input) } -> std::same_as<bool>;
    };

    template<class T>
    concept ed25519 = requires(const types::ed25519_seed_t&      seed,
                               std::span<const uint8_t>          data,
                               types::ed25519_key_t&             pub_key_output,
                               const types::ed25519_key_t&       peer_pub_key,
                               const types::ed25519_signature_t& signature_input,
                               types::ed25519_signature_t&       signature_output) {
        // Derive the public key from the node's seed
        { T::get_pub_key_from_seed(seed, pub_key_output) };
        // The API takes in the seed and handles the derivation of the public
        // and private keys from the seed and does the necessary operation(s)
        // Generate the (R, S) EdDSA signature
        { T::generate_signature(seed, data, signature_output) };
        // Returns true if the data and signature are verified successfully, false otherwise
        { T::verify_signature(peer_pub_key, data, signature_input) } -> std::same_as<bool>;
    };

    template<class T>
    concept x25519 = requires(types::x25519_key_t& output, const types::x25519_key_t& input) {
        // Generate a session's ECDHE keys
        // The first parameter is our public key, the second is our private key
        { T::generate_keys(output, output) };
        // Get the shared secret from our private key and the peer's public keys
        // The first parameter is the peer's public key, the second our private key and the third, the shared secret
        // Return true if the secret is generated successfully, false if the secret is all zeros
        { T::get_shared_secret(input, input, output) } -> std::same_as<bool>;
    };

    template<class T>
    concept rng = requires(std::span<uint8_t> bytes) {
        // Generate random bytes
        { T::get(bytes) };
    };

    template<class T>
    concept sha256 = requires(std::span<const uint8_t>   data,
                              std::span<const uint8_t>   hash_salt,
                              types::sha256_digest_t&    digest,
                              const types::x25519_key_t& ikm,
                              const types::hkdf_info_t&  info,
                              const types::hkdf_salt_t&  hkdf_salt,
                              types::hkdf_output_t&      output) {
        // Hash data with SHA256
        { T::hash(data, hash_salt, digest) };
        // Expand the X25519 shared secret into the data to serve as the session keys
        { T::hkdf(ikm, info, hkdf_salt, output) };
    };

    // Used so systems with 32 bit system ticks don't implicitly promote to uint64_t
    template<class T>
    concept tick = std::same_as<T, uint32_t> || std::same_as<T, uint64_t>;

    template<class T>
    concept system = requires(std::span<uint8_t> src, const void* ptr1, const void* ptr2, std::size_t size) {
        typename T::tick_type_t;
        requires tick<typename T::tick_type_t>;
        // Get the value of the system tick in milliseconds
        { T::now_ms() } -> std::same_as<typename T::tick_type_t>;
        // Wipe a memory region to 0s securely.
        // NOTE: Do NOT use memset from the stdlib
        { T::secure_memset(src) };
    };

} // namespace bhop::platform
