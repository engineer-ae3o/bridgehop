#pragma once

// OpenSSL backed implementations of the crypto platform concepts.
// Needs OpenSSL 1.1.1 or newer (tested against the 3.x API docs).
//
//   sha256_t              hash (salt, then data) and HKDF-SHA256
//   x25519_t<rng_t>       key generation takes its private key from rng_t, so a test can make it deterministic
//   ed25519_t             pure Ed25519 (RFC 8032) through EVP_DigestSign / EVP_DigestVerify
//   aes_t                 AES-128-CCM, 12 byte nonce, 8 byte tag
//   rng_t                 RAND_bytes

#include "../doctest/doctest.hpp"

#include "utils/types.hpp"
#include "utils/common.hpp"
#include "utils/platform.hpp"

#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/rand.h>

#include <span>
#include <array>
#include <memory>
#include <cstddef>
#include <cstdint>
#include <cstring>


namespace ossl {

    namespace detail {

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
                FAIL("OpenSSL call failed: ", what);
            }
        }

        // OpenSSL does not like a null pointer with length 0
        inline const uint8_t* non_null(std::span<const uint8_t> bytes) {
            static const uint8_t placeholder = 0;
            return bytes.empty() ? &placeholder : bytes.data();
        }

        inline bool all_zero(std::span<const uint8_t> bytes) {
            uint8_t seen = 0;
            for (const uint8_t byte : bytes) {
                seen |= byte;
            }
            return seen == 0;
        }

    } // namespace detail

    // rng
    struct rng_t {
        static void get(std::span<uint8_t> bytes) {
            detail::must(RAND_bytes(bytes.data(), static_cast<int>(bytes.size())) == 1, "RAND_bytes");
        }
    };

    // sha256 + hkdf
    struct sha256_t {
        // SHA256(salt || data)
        static void
        hash(std::span<const uint8_t> data, std::span<const uint8_t> salt, bhop::types::sha256_digest_t& digest) {
            detail::md_ctx_t ctx(EVP_MD_CTX_new());
            unsigned int     digest_len = 0;

            detail::must(ctx != nullptr, "EVP_MD_CTX_new");
            detail::must(EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr) == 1, "EVP_DigestInit_ex");
            if (!salt.empty()) {
                detail::must(EVP_DigestUpdate(ctx.get(), salt.data(), salt.size()) == 1, "EVP_DigestUpdate (salt)");
            }
            if (!data.empty()) {
                detail::must(EVP_DigestUpdate(ctx.get(), data.data(), data.size()) == 1, "EVP_DigestUpdate (data)");
            }
            detail::must(EVP_DigestFinal_ex(ctx.get(), digest.data(), &digest_len) == 1, "EVP_DigestFinal_ex");
            detail::must(digest_len == digest.size(), "digest length");
        }

        // HKDF-SHA256 (RFC 5869): extract with `hkdf_salt`, expand with `info`, output fills `output`
        static void hkdf(const bhop::types::x25519_key_t& ikm,
                         const bhop::types::hkdf_info_t&  info,
                         const bhop::types::hkdf_salt_t&  hkdf_salt,
                         bhop::types::hkdf_output_t&      output) {
            detail::pkey_ctx_t ctx(EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, nullptr));
            detail::must(ctx != nullptr, "EVP_PKEY_CTX_new_id(HKDF)");

            // The setters take a non const pointer, they do not modify it
            const auto salt_bytes = bhop::utils::get_byte_span(hkdf_salt);
            const auto info_bytes = bhop::utils::get_byte_span(info);
            const auto out_bytes  = bhop::utils::get_byte_span(output);
            size_t     out_len    = out_bytes.size();

            detail::must(EVP_PKEY_derive_init(ctx.get()) > 0, "EVP_PKEY_derive_init");
            detail::must(EVP_PKEY_CTX_set_hkdf_md(ctx.get(), EVP_sha256()) > 0, "set_hkdf_md");
            detail::must(
                EVP_PKEY_CTX_set1_hkdf_salt(ctx.get(), (salt_bytes.data()), static_cast<int>(salt_bytes.size())) > 0,
                "set1_hkdf_salt");
            detail::must(EVP_PKEY_CTX_set1_hkdf_key(ctx.get(), ikm.data(), static_cast<int>(ikm.size())) > 0,
                         "set1_hkdf_key");
            detail::must(
                EVP_PKEY_CTX_add1_hkdf_info(ctx.get(), info_bytes.data(), static_cast<int>(info_bytes.size())) > 0,
                "add1_hkdf_info");
            detail::must(EVP_PKEY_derive(ctx.get(), out_bytes.data(), &out_len) > 0, "EVP_PKEY_derive");
            detail::must(out_len == out_bytes.size(), "HKDF output length");
        }
    };

    // x25519
    template<bhop::platform::rng rng_t>
    struct x25519_t {
        static void generate_keys(bhop::types::x25519_key_t& pub, bhop::types::x25519_key_t& priv) {
            rng_t::get(priv);

            detail::pkey_t key(EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr, priv.data(), priv.size()));
            detail::must(key != nullptr, "EVP_PKEY_new_raw_private_key(X25519)");

            size_t pub_len = pub.size();
            detail::must(EVP_PKEY_get_raw_public_key(key.get(), pub.data(), &pub_len) == 1,
                         "EVP_PKEY_get_raw_public_key");
            detail::must(pub_len == pub.size(), "X25519 public key length");
        }

        // false if the peer key is not usable or the secret comes out all zero (spec 7.3)
        static bool get_shared_secret(const bhop::types::x25519_key_t& peer_pub,
                                      const bhop::types::x25519_key_t& my_priv,
                                      bhop::types::x25519_key_t&       secret) {
            detail::pkey_t priv(EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr, my_priv.data(), my_priv.size()));
            detail::pkey_t peer(
                EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, nullptr, peer_pub.data(), peer_pub.size()));
            if (priv == nullptr || peer == nullptr) {
                return false;
            }

            detail::pkey_ctx_t ctx(EVP_PKEY_CTX_new(priv.get(), nullptr));
            if (ctx == nullptr || EVP_PKEY_derive_init(ctx.get()) <= 0 ||
                EVP_PKEY_derive_set_peer(ctx.get(), peer.get()) <= 0) {
                return false;
            }

            // OpenSSL refuses a low order point by itself. The all zero check is the spec's rule, so do it as well.
            size_t secret_len = secret.size();
            if (EVP_PKEY_derive(ctx.get(), secret.data(), &secret_len) <= 0 || secret_len != secret.size()) {
                return false;
            }
            return !detail::all_zero(secret);
        }
    };

    // ed25519 (pure, RFC 8032). Signature is R (32 bytes) then S (32 bytes).
    struct ed25519_t {
        static void get_pub_key_from_seed(const bhop::types::ed25519_seed_t& seed, bhop::types::ed25519_key_t& pub) {
            detail::pkey_t key(EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr, seed.data(), seed.size()));
            detail::must(key != nullptr, "EVP_PKEY_new_raw_private_key(ED25519)");

            size_t pub_len = pub.size();
            detail::must(EVP_PKEY_get_raw_public_key(key.get(), pub.data(), &pub_len) == 1,
                         "EVP_PKEY_get_raw_public_key");
            detail::must(pub_len == pub.size(), "Ed25519 public key length");
        }

        static void generate_signature(const bhop::types::ed25519_seed_t& seed,
                                       std::span<const uint8_t>           data,
                                       bhop::types::ed25519_signature_t&  signature) {
            detail::pkey_t key(EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr, seed.data(), seed.size()));
            detail::must(key != nullptr, "EVP_PKEY_new_raw_private_key(ED25519)");

            detail::md_ctx_t ctx(EVP_MD_CTX_new());
            detail::must(ctx != nullptr, "EVP_MD_CTX_new");
            detail::must(EVP_DigestSignInit(ctx.get(), nullptr, nullptr, nullptr, key.get()) == 1,
                         "EVP_DigestSignInit");

            std::array<uint8_t, 64> raw{};
            size_t                  raw_len = raw.size();
            detail::must(EVP_DigestSign(ctx.get(), raw.data(), &raw_len, detail::non_null(data), data.size()) == 1,
                         "EVP_DigestSign");
            detail::must(raw_len == raw.size(), "Ed25519 signature length");

            std::memcpy(signature.R.data(), raw.data(), signature.R.size());
            std::memcpy(signature.S.data(), raw.data() + signature.R.size(), signature.S.size());
        }

        static bool verify_signature(const bhop::types::ed25519_key_t&       pub,
                                     std::span<const uint8_t>                data,
                                     const bhop::types::ed25519_signature_t& signature) {
            detail::pkey_t key(EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, nullptr, pub.data(), pub.size()));
            if (key == nullptr) {
                return false;
            }

            detail::md_ctx_t ctx(EVP_MD_CTX_new());
            if (ctx == nullptr || EVP_DigestVerifyInit(ctx.get(), nullptr, nullptr, nullptr, key.get()) != 1) {
                return false;
            }

            std::array<uint8_t, 64> raw{};
            std::memcpy(raw.data(), signature.R.data(), signature.R.size());
            std::memcpy(raw.data() + signature.R.size(), signature.S.data(), signature.S.size());
            return EVP_DigestVerify(ctx.get(), raw.data(), raw.size(), detail::non_null(data), data.size()) == 1;
        }
    };

    // aes-128-ccm. CCM needs its calls in this order (see EVP_aes_128_ccm in the OpenSSL docs):
    //   cipher, nonce length, tag length, key + nonce, total data length, AAD, data, final, tag
    // and it cannot take its data in pieces.
    struct aes_t {
        static void encrypt(const bhop::types::aes_key_t&      key,
                            const bhop::types::aes_nonce_t&    nonce,
                            const bhop::types::aes_aad_data_t& aad,
                            bhop::types::aes_auth_tag_t&       auth_tag,
                            std::span<const uint8_t>           input,
                            std::span<uint8_t>                 output) {
            detail::cipher_ctx_t ctx(EVP_CIPHER_CTX_new());
            detail::must(ctx != nullptr, "EVP_CIPHER_CTX_new");

            const auto aad_bytes = bhop::utils::get_byte_span(aad);
            int        len       = 0;
            int        final_len = 0;

            std::array<uint8_t, 16> final_block{};

            detail::must(EVP_EncryptInit_ex(ctx.get(), EVP_aes_128_ccm(), nullptr, nullptr, nullptr) == 1,
                         "EncryptInit (cipher)");
            detail::must(
                EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_CCM_SET_IVLEN, static_cast<int>(nonce.size()), nullptr) == 1,
                "CCM_SET_IVLEN");
            detail::must(
                EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_CCM_SET_TAG, static_cast<int>(auth_tag.size()), nullptr) == 1,
                "CCM_SET_TAG (length)");
            detail::must(EVP_EncryptInit_ex(ctx.get(), nullptr, nullptr, key.data(), nonce.data()) == 1,
                         "EncryptInit (key, nonce)");
            detail::must(EVP_EncryptUpdate(ctx.get(), nullptr, &len, nullptr, static_cast<int>(input.size())) == 1,
                         "EncryptUpdate (data length)");
            detail::must(
                EVP_EncryptUpdate(ctx.get(), nullptr, &len, aad_bytes.data(), static_cast<int>(aad_bytes.size())) == 1,
                "EncryptUpdate (AAD)");
            detail::must(
                EVP_EncryptUpdate(ctx.get(), output.data(), &len, input.data(), static_cast<int>(input.size())) == 1,
                "EncryptUpdate (data)");
            detail::must(len == static_cast<int>(input.size()), "ciphertext length");
            detail::must(EVP_EncryptFinal_ex(ctx.get(), final_block.data(), &final_len) == 1, "EncryptFinal");
            detail::must(EVP_CIPHER_CTX_ctrl(
                             ctx.get(), EVP_CTRL_CCM_GET_TAG, static_cast<int>(auth_tag.size()), auth_tag.data()) == 1,
                         "CCM_GET_TAG");
        }

        // false if the tag does not verify. `output` is not trustworthy then.
        static bool decrypt(const bhop::types::aes_key_t&      key,
                            const bhop::types::aes_nonce_t&    nonce,
                            const bhop::types::aes_aad_data_t& aad,
                            const bhop::types::aes_auth_tag_t& auth_tag,
                            std::span<uint8_t>                 output,
                            std::span<const uint8_t>           input) {
            detail::cipher_ctx_t ctx(EVP_CIPHER_CTX_new());
            detail::must(ctx != nullptr, "EVP_CIPHER_CTX_new");

            const auto                  aad_bytes = bhop::utils::get_byte_span(aad);
            bhop::types::aes_auth_tag_t tag_copy  = auth_tag; // the control call wants a non const pointer
            int                         len       = 0;

            detail::must(EVP_DecryptInit_ex(ctx.get(), EVP_aes_128_ccm(), nullptr, nullptr, nullptr) == 1,
                         "DecryptInit (cipher)");
            detail::must(
                EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_CCM_SET_IVLEN, static_cast<int>(nonce.size()), nullptr) == 1,
                "CCM_SET_IVLEN");
            detail::must(EVP_CIPHER_CTX_ctrl(
                             ctx.get(), EVP_CTRL_CCM_SET_TAG, static_cast<int>(tag_copy.size()), tag_copy.data()) == 1,
                         "CCM_SET_TAG (expected tag)");
            detail::must(EVP_DecryptInit_ex(ctx.get(), nullptr, nullptr, key.data(), nonce.data()) == 1,
                         "DecryptInit (key, nonce)");
            detail::must(EVP_DecryptUpdate(ctx.get(), nullptr, &len, nullptr, static_cast<int>(input.size())) == 1,
                         "DecryptUpdate (data length)");
            detail::must(
                EVP_DecryptUpdate(ctx.get(), nullptr, &len, aad_bytes.data(), static_cast<int>(aad_bytes.size())) == 1,
                "DecryptUpdate (AAD)");

            // For CCM the tag is checked by this call. A value of 0 or less means the packet is not authentic.
            const int result =
                EVP_DecryptUpdate(ctx.get(), output.data(), &len, input.data(), static_cast<int>(input.size()));
            return result > 0 && len == static_cast<int>(input.size());
        }
    };

    static_assert(bhop::platform::rng<rng_t>);
    static_assert(bhop::platform::sha256<sha256_t>);
    static_assert(bhop::platform::x25519<x25519_t<rng_t>>);
    static_assert(bhop::platform::ed25519<ed25519_t>);
    static_assert(bhop::platform::aes_128_ccm<aes_t>);

} // namespace ossl
