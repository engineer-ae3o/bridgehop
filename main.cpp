#include "active/node.hpp"
#include "passive/node.hpp"
#include <print>
#include <cstdlib>


struct others_t {
    // concept aes_128_ccm_t
    static void encrypt(const bhop::types::aes_key_t&   key,
                        const bhop::types::aes_nonce_t& nonce,
                        std::span<const uint8_t>        aad,
                        bhop::types::aes_auth_tag_t&    auth_tag_input,
                        std::span<const uint8_t>        input,
                        std::span<uint8_t>              output) {
        (void)key;
        (void)nonce;
        (void)aad;
        (void)auth_tag_input;
        (void)input;
        (void)output;
    }
    static bool decrypt(const bhop::types::aes_key_t&      key,
                        const bhop::types::aes_nonce_t&    nonce,
                        std::span<const uint8_t>           aad,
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
    static void hash(std::span<const uint8_t> data, bhop::types::sha256_digest_t& digest) {
        (void)data;
        (void)digest;
    }
    static void hkdf(std::span<const uint8_t>         salt,
                     std::span<const uint8_t>         info_str,
                     const bhop::types::x25519_key_t& ikm,
                     bhop::types::sha256_hkdf_t&      hkdf_output) {
        (void)salt;
        (void)info_str;
        (void)ikm;
        (void)hkdf_output;
    }

    // concept system_t
    using tick_type_t = uint64_t;
    static tick_type_t now_ms() {
        return 0;
    }
    static void sleep() {
        while (true);
    }
    static void secure_memset(std::span<uint8_t> src) {
        std::ranges::fill(src, 0);
    }
};

template<bhop::platform::transport  transport_t,
         bhop::platform::filesystem filesystem_t,
         bhop::platform::timer      timers_t,
         bhop::platform::mutex      mutex_t>
using active_node_t = bhop::active::
    node_t<transport_t, filesystem_t, timers_t, mutex_t, others_t, others_t, others_t, others_t, others_t, others_t>;

template<bhop::platform::transport transport_t, bhop::platform::timer timers_t, bhop::platform::mutex mutex_t>
using passive_node_t = bhop::passive::node_t<transport_t, timers_t, mutex_t, others_t, others_t, others_t>;

struct stateful {
private:
    // To silence warnings
    int internal = 0;

public:
    // concept transport_t
    void init(void (*callback)(void*, std::span<uint8_t>), void* ctx) {
        (void)callback;
        (void)ctx;
        (void)internal;
    }
    void deinit() {
        (void)internal;
    }
    void transmit(std::span<const uint8_t> packet) {
        (void)packet;
        (void)internal;
    }

    // concept filesystem_t
    using file_t = bhop::types::file_t;
    void init() {
        (void)internal;
    }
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

    // concept timers_t
    using timer_handle_t = int;
    timer_handle_t register_callback(void (*callback)(void*, timer_handle_t), void* ctx, uint32_t timeout_ms) {
        (void)callback;
        (void)ctx;
        (void)timeout_ms;
        (void)internal;
        return 0;
    }
    void cancel_callback(timer_handle_t timer) {
        (void)timer;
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

static_assert(bhop::platform::transport<stateful>);
static_assert(bhop::platform::filesystem<stateful>);
static_assert(bhop::platform::timer<stateful>);
static_assert(bhop::platform::mutex<stateful>);
static_assert(bhop::platform::aes_128_ccm<others_t>);
static_assert(bhop::platform::ed25519<others_t>);
static_assert(bhop::platform::x25519<others_t>);
static_assert(bhop::platform::rng<others_t>);
static_assert(bhop::platform::sha256<others_t>);
static_assert(bhop::platform::system<others_t>);

int main() {
    // Do nothing for now. Just a check to make sure everything compiles fine.
    {
        active_node_t<stateful, stateful, stateful, stateful> node;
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
        std::println("Active node size: {} bytes", sizeof(node));
    }
    {
        passive_node_t<stateful, stateful, stateful> node;
        (void)node.init({});
        (void)node.get_debug_counter();
        (void)node.deinit();
        std::println("Passive node size: {} bytes", sizeof(node));
    }
    return EXIT_SUCCESS;
}
