#define DOCTEST_CONFIG_IMPLEMENT
#include "doctest.hpp"
#include "test/runner.hpp"

#include "active/node.hpp"
#include "passive/node.hpp"

#include <print>
#include <algorithm>


namespace test {

    struct stateful_t {
    private:
        // To silence clangd warnings
        int internal = 0;

    public:
        // For all
        void init() {
            (void)internal;
        }
        void deinit() {
            (void)internal;
        }

        // concept transport_t
        void init(void (*callback)(void*, std::span<const uint8_t>), void* ctx) {
            (void)callback;
            (void)ctx;
            (void)internal;
        }
        void transmit(std::span<const uint8_t> packet) {
            (void)packet;
            (void)internal;
        }

        // concept timers_t
        using timer_handle_t = int;
        timer_handle_t create_start_timer(void (*callback)(void*, timer_handle_t), void* ctx, uint32_t timeout_ms) {
            (void)callback;
            (void)ctx;
            (void)timeout_ms;
            (void)internal;
            return 0;
        }
        void delete_timer(timer_handle_t timer) {
            (void)timer;
            (void)internal;
        }

        // concept filesystem_t
        using file_t = bhop::types::file_t;
        void read(file_t file, std::span<uint8_t> rw_data, uint32_t offset) {
            (void)file;
            (void)rw_data;
            (void)offset;
            (void)internal;
        }
        void write(file_t file, std::span<const uint8_t> ro_data, uint32_t offset) {
            (void)file;
            (void)ro_data;
            (void)offset;
            (void)internal;
        }

        // concept mutex_t
        void take() {
            (void)internal;
        }
        void give() {
            (void)internal;
        }
    };

    struct stateless_t {
        // concept aes_128_ccm_t
        static void encrypt(const bhop::types::aes_key_t&      key,
                            const bhop::types::aes_nonce_t&    nonce,
                            const bhop::types::aes_aad_data_t& aad,
                            bhop::types::aes_auth_tag_t&       auth_tag_input,
                            std::span<const uint8_t>           input,
                            std::span<uint8_t>                 output) {
            (void)key;
            (void)nonce;
            (void)aad;
            (void)auth_tag_input;
            (void)input;
            (void)output;
        }
        static bool decrypt(const bhop::types::aes_key_t&      key,
                            const bhop::types::aes_nonce_t&    nonce,
                            const bhop::types::aes_aad_data_t& aad,
                            const bhop::types::aes_auth_tag_t& auth_tag_input,
                            std::span<uint8_t>                 output,
                            std::span<const uint8_t>           input) {
            (void)key;
            (void)nonce;
            (void)aad;
            (void)auth_tag_input;
            (void)input;
            (void)output;
            return true;
        }

        // concept ed25519_t
        static void get_pub_key_from_seed(const bhop::types::ed25519_seed_t& seed,
                                          bhop::types::ed25519_key_t&        pub_key_output) {
            (void)seed;
            (void)pub_key_output;
        }
        static void generate_signature(const bhop::types::ed25519_seed_t&      seed,
                                       std::span<const uint8_t>                data,
                                       const bhop::types::ed25519_signature_t& signature_output) {
            (void)seed;
            (void)data;
            (void)signature_output;
        }
        static bool verify_signature(const bhop::types::ed25519_key_t&       peer_pub_key,
                                     std::span<const uint8_t>                data,
                                     const bhop::types::ed25519_signature_t& signature_input) {
            (void)peer_pub_key;
            (void)data;
            (void)signature_input;
            return true;
        }

        // concept x25519_t
        static void generate_keys(bhop::types::x25519_key_t& pub, bhop::types::x25519_key_t& priv) {
            (void)pub;
            (void)priv;
        }
        static bool get_shared_secret(const bhop::types::x25519_key_t& peer_pub,
                                      const bhop::types::x25519_key_t& our_priv,
                                      bhop::types::x25519_key_t&       secret) {
            (void)peer_pub;
            (void)our_priv;
            (void)secret;
            return true;
        }

        // concept rng_t
        static void get(std::span<uint8_t> bytes) {
            std::ranges::fill(bytes, 0);
        }

        // concept sha256_t
        static void
        hash(std::span<const uint8_t> data, std::span<const uint8_t> salt, bhop::types::sha256_digest_t& digest) {
            (void)data;
            (void)salt;
            (void)digest;
        }
        static void hkdf(const bhop::types::x25519_key_t& ikm,
                         std::span<const uint8_t>         info,
                         std::span<const uint8_t>         salt,
                         bhop::types::sha256_hkdf_t&      hkdf_output) {
            (void)ikm;
            (void)info;
            (void)salt;
            (void)hkdf_output;
        }

        // concept system_t
        using tick_type_t = uint64_t;
        static tick_type_t now_ms() {
            return 0;
        }
        static void secure_memset(std::span<uint8_t> src) {
            std::ranges::fill(src, 0);
        }
        static bool constant_time_memcmp(const void* ptr1, const void* ptr2, std::size_t size) {
            (void)ptr1;
            (void)ptr2;
            (void)size;
            return true;
        }
    };

    template<bhop::platform::transport  transport_t,
             bhop::platform::filesystem filesystem_t,
             bhop::platform::timer      timers_t,
             bhop::platform::mutex      mutex_t>
    using active_node_t = bhop::active::node_t<transport_t,
                                               filesystem_t,
                                               timers_t,
                                               mutex_t,
                                               stateless_t,
                                               stateless_t,
                                               stateless_t,
                                               stateless_t,
                                               stateless_t,
                                               stateless_t>;

    template<bhop::platform::transport transport_t, bhop::platform::timer timers_t, bhop::platform::mutex mutex_t>
    using passive_node_t = bhop::passive::node_t<transport_t, timers_t, mutex_t, stateless_t, stateless_t, stateless_t>;

    static_assert(bhop::platform::transport<stateful_t>);
    static_assert(bhop::platform::filesystem<stateful_t>);
    static_assert(bhop::platform::timer<stateful_t>);
    static_assert(bhop::platform::mutex<stateful_t>);
    static_assert(bhop::platform::aes_128_ccm<stateless_t>);
    static_assert(bhop::platform::ed25519<stateless_t>);
    static_assert(bhop::platform::x25519<stateless_t>);
    static_assert(bhop::platform::rng<stateless_t>);
    static_assert(bhop::platform::sha256<stateless_t>);
    static_assert(bhop::platform::system<stateless_t>);

    [[nodiscard]] int runner(int argc, char** argv) {
        // Do nothing for now. Just a check to make sure everything compiles fine.
        {
            active_node_t<stateful_t, stateful_t, stateful_t, stateful_t> node;
            (void)node.init({});
            (void)node.is_contact_stored({});
            (void)node.add_contact({});
            (void)node.open({});
            (void)node.send({}, {});
            (void)node.get_num_contacts();
            (void)node.get_our_node_id();
            (void)node.get_debug_counter();
            (void)node.close({});
            (void)node.delete_contact({});
            (void)node.deinit();
            std::println("Active node size: {} bytes ({}KB)", sizeof(node), ((sizeof(node) + 512) / 1024));
        }
        {
            passive_node_t<stateful_t, stateful_t, stateful_t> node;
            (void)node.init({});
            (void)node.get_debug_counter();
            (void)node.deinit();
            std::println("Passive node size: {} bytes ({}KB)", sizeof(node), ((sizeof(node) + 512) / 1024));
        }
        return doctest::Context(argc, argv).run();
    }

} // namespace test
