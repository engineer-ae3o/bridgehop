#pragma once

// OpenSSL backed implementations of the crypto platform concepts.
// Needs OpenSSL 1.1.1 or newer (tested against the 4.x API docs).
//
//   sha256_t              hash (salt, then data) and HKDF-SHA256
//   x25519_t<rng_t>       key generation takes its private key from rng_t, so a test can make it deterministic
//   ed25519_t             pure Ed25519 (RFC 8032) through EVP_DigestSign / EVP_DigestVerify
//   aes_t                 AES-128-CCM, 12 byte nonce, 8 byte tag
//   rng_t                 RAND_bytes

#include "../doctest/doctest.hpp"

#include "utils/types.hpp"
#include "utils/platform.hpp"

#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/rand.h>

#include <span>
#include <array>
#include <memory>
#include <cstddef>
#include <cstdint>
#include <utility>
#include <algorithm>


namespace ossl {

    namespace {

        struct pkey_free_t {
            static void operator()(EVP_PKEY* key) {
                EVP_PKEY_free(key);
            }
        };

        struct pkey_ctx_free_t {
            static void operator()(EVP_PKEY_CTX* ctx) {
                EVP_PKEY_CTX_free(ctx);
            }
        };

        struct md_ctx_free_t {
            static void operator()(EVP_MD_CTX* ctx) {
                EVP_MD_CTX_free(ctx);
            }
        };

        struct cipher_ctx_free_t {
            static void operator()(EVP_CIPHER_CTX* ctx) {
                EVP_CIPHER_CTX_free(ctx);
            }
        };

        using pkey_t       = std::unique_ptr<EVP_PKEY, pkey_free_t>;
        using pkey_ctx_t   = std::unique_ptr<EVP_PKEY_CTX, pkey_ctx_free_t>;
        using md_ctx_t     = std::unique_ptr<EVP_MD_CTX, md_ctx_free_t>;
        using cipher_ctx_t = std::unique_ptr<EVP_CIPHER_CTX, cipher_ctx_free_t>;

        // Aborts the test if an OpenSSL call that must work did not
        inline void must(bool ok, const char* what) {
            if (!ok) {
                // cppcheck-suppress constStatement
                FAIL("OpenSSL call failed: " << what);
            }
        }

        // If the span is empty, return a pointer to a placeholder byte whose value is 0
        inline const uint8_t* non_null(std::span<const uint8_t> bytes) {
            static const uint8_t placeholder = 0;
            return bytes.empty() ? &placeholder : bytes.data();
        }

        // Checks if the span contains all zeros
        inline bool all_zero(std::span<const uint8_t> bytes) {
            uint8_t seen = 0;
            for (const uint8_t byte : bytes) {
                seen |= byte;
            }
            return seen == 0;
        }

    } // namespace

    // rng
    struct rng_t {
        static void get(std::span<uint8_t> bytes) {
            must(RAND_bytes(bytes.data(), static_cast<int>(bytes.size())) == 1, "RAND_bytes");
        }
    };

    // sha256 + hkdf
    struct sha256_t {
        // SHA256(salt || data)
        static void
        hash(std::span<const uint8_t> data, std::span<const uint8_t> salt, bhop::types::sha256_digest_t& digest) {
            md_ctx_t     ctx(EVP_MD_CTX_new());
            unsigned int digest_len = 0;

            // Initialization
            must(ctx != nullptr, "EVP_MD_CTX_new");
            must(EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr) == 1, "EVP_DigestInit_ex");

            // Add the salt and data to be hashed
            if (!salt.empty()) {
                must(EVP_DigestUpdate(ctx.get(), salt.data(), salt.size()) == 1, "EVP_DigestUpdate (salt)");
            }
            if (!data.empty()) {
                must(EVP_DigestUpdate(ctx.get(), data.data(), data.size()) == 1, "EVP_DigestUpdate (data)");
            }

            // Get the SHA256 digest
            must(EVP_DigestFinal_ex(ctx.get(), digest.data(), &digest_len) == 1, "EVP_DigestFinal_ex");
            must(digest_len == digest.size(), "digest length");
        }

        // HKDF-SHA256 (RFC 5869): extract with `hkdf_salt`, expand with `info`, output fills `output`
        static void hkdf(const bhop::types::x25519_key_t& ikm,
                         const bhop::types::hkdf_info_t&  info,
                         const bhop::types::hkdf_salt_t&  hkdf_salt,
                         bhop::types::hkdf_output_t&      output) {
            pkey_ctx_t ctx(EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, nullptr));
            size_t     out_len = sizeof(output);

            // Initialization
            must(ctx != nullptr, "EVP_PKEY_CTX_new_id(HKDF)");
            must(EVP_PKEY_derive_init(ctx.get()) > 0, "EVP_PKEY_derive_init");
            must(EVP_PKEY_CTX_set_hkdf_md(ctx.get(), EVP_sha256()) > 0, "set_hkdf_md");

            // Add the salt, input keying material and info bytes
            must(EVP_PKEY_CTX_set1_hkdf_salt(
                     ctx.get(), reinterpret_cast<const uint8_t*>(&hkdf_salt), sizeof(hkdf_salt)) > 0,
                 "set1_hkdf_salt");
            must(EVP_PKEY_CTX_set1_hkdf_key(ctx.get(), ikm.data(), ikm.size()) > 0, "set1_hkdf_key");
            must(EVP_PKEY_CTX_add1_hkdf_info(ctx.get(), reinterpret_cast<const uint8_t*>(&info), sizeof(info)) > 0,
                 "add1_hkdf_info");

            // Get the HKDF-SHA256 output
            must(EVP_PKEY_derive(ctx.get(), reinterpret_cast<uint8_t*>(&output), &out_len) > 0, "EVP_PKEY_derive");
            must(out_len == sizeof(output), "HKDF output length");
        }
    };

    // x25519
    template<bhop::platform::rng rng_t>
    struct x25519_t {
        static void generate_keys(bhop::types::x25519_key_t& pub, bhop::types::x25519_key_t& priv) {
            rng_t::get(priv);

            pkey_t key(EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr, priv.data(), priv.size()));
            must(key != nullptr, "EVP_PKEY_new_raw_private_key(X25519)");

            size_t pub_len = pub.size();
            must(EVP_PKEY_get_raw_public_key(key.get(), pub.data(), &pub_len) == 1, "EVP_PKEY_get_raw_public_key");
            must(pub_len == pub.size(), "X25519 public key length");
        }

        // false if the peer key is not usable or the secret comes out all zero (spec 7.3)
        static bool get_shared_secret(const bhop::types::x25519_key_t& peer_pub,
                                      const bhop::types::x25519_key_t& my_priv,
                                      bhop::types::x25519_key_t&       secret) {
            pkey_t priv(EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr, my_priv.data(), my_priv.size()));
            pkey_t peer(EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, nullptr, peer_pub.data(), peer_pub.size()));
            if (priv == nullptr || peer == nullptr) {
                return false;
            }

            pkey_ctx_t ctx(EVP_PKEY_CTX_new(priv.get(), nullptr));
            if (ctx == nullptr || EVP_PKEY_derive_init(ctx.get()) <= 0 ||
                EVP_PKEY_derive_set_peer(ctx.get(), peer.get()) <= 0) {
                return false;
            }

            // Get the shared secret and check it for all 0s
            size_t secret_len = secret.size();
            if (EVP_PKEY_derive(ctx.get(), secret.data(), &secret_len) <= 0 || secret_len != secret.size()) {
                return false;
            }
            return !all_zero(secret);
        }
    };

    // ed25519 (pure, RFC 8032). Signature is R (32 bytes) then S (32 bytes).
    struct ed25519_t {
        static void get_pub_key_from_seed(const bhop::types::ed25519_seed_t& seed, bhop::types::ed25519_key_t& pub) {
            pkey_t key(EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr, seed.data(), seed.size()));
            must(key != nullptr, "EVP_PKEY_new_raw_private_key(ED25519)");

            size_t pub_len = pub.size();
            must(EVP_PKEY_get_raw_public_key(key.get(), pub.data(), &pub_len) == 1, "EVP_PKEY_get_raw_public_key");
            must(pub_len == pub.size(), "Ed25519 public key length");
        }

        static void generate_signature(const bhop::types::ed25519_seed_t& seed,
                                       std::span<const uint8_t>           data,
                                       bhop::types::ed25519_signature_t&  signature) {
            pkey_t key(EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr, seed.data(), seed.size()));
            must(key != nullptr, "EVP_PKEY_new_raw_private_key(ED25519)");

            md_ctx_t ctx(EVP_MD_CTX_new());
            must(ctx != nullptr, "EVP_MD_CTX_new");
            must(EVP_DigestSignInit(ctx.get(), nullptr, nullptr, nullptr, key.get()) == 1, "EVP_DigestSignInit");

            // Raw signature bytes
            std::array<uint8_t, 64> raw{};
            size_t                  raw_len = raw.size();

            must(EVP_DigestSign(ctx.get(), raw.data(), &raw_len, non_null(data), data.size()) == 1, "EVP_DigestSign");
            must(raw_len == raw.size(), "Ed25519 signature length");

            std::ranges::copy_n(raw.data(), signature.R.size(), signature.R.data());
            std::ranges::copy_n(raw.data() + signature.R.size(), signature.S.size(), signature.S.data());
        }

        static bool verify_signature(const bhop::types::ed25519_key_t&       pub,
                                     std::span<const uint8_t>                data,
                                     const bhop::types::ed25519_signature_t& signature) {
            pkey_t key(EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, nullptr, pub.data(), pub.size()));
            if (key == nullptr) {
                return false;
            }

            md_ctx_t ctx(EVP_MD_CTX_new());
            if (ctx == nullptr || EVP_DigestVerifyInit(ctx.get(), nullptr, nullptr, nullptr, key.get()) != 1) {
                return false;
            }

            std::array<uint8_t, 64> raw{};
            std::ranges::copy_n(signature.R.data(), signature.R.size(), raw.data());
            std::ranges::copy_n(signature.S.data(), signature.S.size(), raw.data() + signature.R.size());

            return EVP_DigestVerify(ctx.get(), raw.data(), raw.size(), non_null(data), data.size()) == 1;
        }
    };

    // aes-128-ccm. CCM needs its calls in this order (see EVP_aes_128_ccm in the OpenSSL docs):
    //   cipher, nonce length, tag length, key + nonce, total data length, AAD, data, tag
    // and it cannot take its data in pieces.
    struct aes_t {
        static void encrypt(const bhop::types::aes_key_t&      key,
                            const bhop::types::aes_nonce_t&    nonce,
                            const bhop::types::aes_aad_data_t& aad,
                            bhop::types::aes_auth_tag_t&       auth_tag,
                            std::span<const uint8_t>           plaintext,
                            std::span<uint8_t>                 ciphertext) {
            cipher_ctx_t ctx(EVP_CIPHER_CTX_new());
            must(ctx != nullptr, "EVP_CIPHER_CTX_new");

            // Initialization, and set the nonce and authentication tag sizes
            must(EVP_EncryptInit_ex(ctx.get(), EVP_aes_128_ccm(), nullptr, nullptr, nullptr) == 1,
                 "EncryptInit (cipher)");
            must(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_CCM_SET_IVLEN, nonce.size(), nullptr) == 1, "CCM_SET_IVLEN");
            must(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_CCM_SET_TAG, auth_tag.size(), nullptr) == 1,
                 "CCM_SET_TAG (length)");

            // Apply the AES key, nonce, plaintext length and AAD
            int len = 0;
            must(EVP_EncryptInit_ex(ctx.get(), nullptr, nullptr, key.data(), nonce.data()) == 1,
                 "EncryptInit (key, nonce)");
            must(EVP_EncryptUpdate(ctx.get(), nullptr, &len, nullptr, static_cast<int>(plaintext.size())) == 1,
                 "EncryptUpdate (data length)");
            must(EVP_EncryptUpdate(ctx.get(), nullptr, &len, reinterpret_cast<const uint8_t*>(&aad), sizeof(aad)) == 1,
                 "EncryptUpdate (AAD)");

            // Get the ciphertext and the authentication tag
            must(EVP_EncryptUpdate(
                     ctx.get(), ciphertext.data(), &len, plaintext.data(), static_cast<int>(plaintext.size())) == 1,
                 "EncryptUpdate (data)");
            must(std::cmp_equal(len, plaintext.size()), "ciphertext length");
            must(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_CCM_GET_TAG, auth_tag.size(), auth_tag.data()) == 1,
                 "CCM_GET_TAG");
        }

        // false if the tag does not verify. `plaintext` is not trustworthy then.
        static bool decrypt(const bhop::types::aes_key_t&      key,
                            const bhop::types::aes_nonce_t&    nonce,
                            const bhop::types::aes_aad_data_t& aad,
                            const bhop::types::aes_auth_tag_t& auth_tag,
                            std::span<uint8_t>                 plaintext,
                            std::span<const uint8_t>           ciphertext) {
            cipher_ctx_t ctx(EVP_CIPHER_CTX_new());
            must(ctx != nullptr, "EVP_CIPHER_CTX_new");

            int  len = 0;
            auto tag = auth_tag;

            // Initialization, and set the nonce and authentication tag sizes
            must(EVP_DecryptInit_ex(ctx.get(), EVP_aes_128_ccm(), nullptr, nullptr, nullptr) == 1,
                 "DecryptInit (cipher)");
            must(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_CCM_SET_IVLEN, static_cast<int>(nonce.size()), nullptr) == 1,
                 "CCM_SET_IVLEN");
            must(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_CCM_SET_TAG, sizeof(tag), reinterpret_cast<void*>(&tag)) == 1,
                 "CCM_SET_TAG (expected tag)");

            // Apply the AES key, nonce, ciphertext length and AAD
            must(EVP_DecryptInit_ex(ctx.get(), nullptr, nullptr, key.data(), nonce.data()) == 1,
                 "DecryptInit (key, nonce)");
            must(EVP_DecryptUpdate(ctx.get(), nullptr, &len, nullptr, static_cast<int>(ciphertext.size())) == 1,
                 "DecryptUpdate (data length)");
            must(EVP_DecryptUpdate(ctx.get(), nullptr, &len, reinterpret_cast<const uint8_t*>(&aad), sizeof(aad)) == 1,
                 "DecryptUpdate (AAD)");

            // For CCM, the tag is checked by this call. A value of 0 or less means the packet is not authentic.
            const int ret = EVP_DecryptUpdate(
                ctx.get(), plaintext.data(), &len, ciphertext.data(), static_cast<int>(ciphertext.size()));
            return ret > 0 && std::cmp_equal(len, ciphertext.size());
        }
    };

    static_assert(bhop::platform::rng<rng_t>);
    static_assert(bhop::platform::sha256<sha256_t>);
    static_assert(bhop::platform::x25519<x25519_t<rng_t>>);
    static_assert(bhop::platform::ed25519<ed25519_t>);
    static_assert(bhop::platform::aes_128_ccm<aes_t>);

} // namespace ossl
