#include "active/node.hpp"
#include "passive/node.hpp"
#include "utils/platform.hpp"

#ifdef BUILD_TESTS
#include "tests/runner.hpp"
#endif

#include <print>
#include <unistd.h>


// Vey minimal implementation (non-functional) of the platform concepts
// Needed to the actual sizes of the active and passive node sizes
struct stateful_t {
private:
    // To silence clangd warnings
    uint8_t internal = 0;

public:
    stateful_t()  = default;
    ~stateful_t() = default;

    stateful_t(const stateful_t&)            = delete;
    stateful_t& operator=(const stateful_t&) = delete;

    stateful_t(stateful_t&&)            = default;
    stateful_t& operator=(stateful_t&&) = default;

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
    using timer_handle_t = uint32_t;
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

template<bhop::platform::tick_type T>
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
        (void)bytes;
    }

    // concept sha256_t
    static void
    hash(std::span<const uint8_t> data, std::span<const uint8_t> salt, bhop::types::sha256_digest_t& digest) {
        (void)data;
        (void)salt;
        (void)digest;
    }
    static void hkdf(const bhop::types::x25519_key_t& ikm,
                     const bhop::types::hkdf_info_t&  info,
                     const bhop::types::hkdf_salt_t&  hkdf_salt,
                     bhop::types::hkdf_output_t&      output) {
        (void)ikm;
        (void)info;
        (void)hkdf_salt;
        (void)output;
    }

    // concept system_t
    using tick_type_t = T;
    static tick_type_t now_ms() {
        return 0;
    }
    static void secure_memset(std::span<uint8_t> src) {
        (void)src;
    }
};

static_assert(bhop::platform::transport<stateful_t>);
static_assert(bhop::platform::filesystem<stateful_t>);
static_assert(bhop::platform::timer<stateful_t>);
static_assert(bhop::platform::mutex<stateful_t>);

static_assert(bhop::platform::system<stateless_t<uint32_t>>);
static_assert(bhop::platform::aes_128_ccm<stateless_t<uint32_t>>);
static_assert(bhop::platform::ed25519<stateless_t<uint32_t>>);
static_assert(bhop::platform::x25519<stateless_t<uint32_t>>);
static_assert(bhop::platform::rng<stateless_t<uint32_t>>);
static_assert(bhop::platform::sha256<stateless_t<uint32_t>>);

static_assert(bhop::platform::system<stateless_t<uint64_t>>);
static_assert(bhop::platform::aes_128_ccm<stateless_t<uint64_t>>);
static_assert(bhop::platform::ed25519<stateless_t<uint64_t>>);
static_assert(bhop::platform::x25519<stateless_t<uint64_t>>);
static_assert(bhop::platform::rng<stateless_t<uint64_t>>);
static_assert(bhop::platform::sha256<stateless_t<uint64_t>>);

template<bhop::platform::tick_type T>
using active_node_t = bhop::active::node_t<stateful_t,
                                           stateful_t,
                                           stateful_t,
                                           stateful_t,
                                           stateless_t<T>,
                                           stateless_t<T>,
                                           stateless_t<T>,
                                           stateless_t<T>,
                                           stateless_t<T>,
                                           stateless_t<T>>;

template<bhop::platform::tick_type T>
using passive_node_t =
    bhop::passive::node_t<stateful_t, stateful_t, stateful_t, stateless_t<T>, stateless_t<T>, stateless_t<T>>;


int main([[maybe_unused]] int argc, [[maybe_unused]] char** argv) {
    const bool in_terminal = isatty(STDOUT_FILENO) == 1;

    const std::string_view bright_blue = in_terminal ? "\x1b[94m" : "";
    const std::string_view yellow      = in_terminal ? "\x1b[33m" : "";
    const std::string_view reset       = in_terminal ? "\x1b[0m" : "";

    std::println("{}==============================================================================={}", yellow, reset);
    std::println("Running BridgeHop");

    // Get the raw sizes of each node with the different tick types
    // 32 bit nodes
    std::println("{}==============================================================================={}", yellow, reset);
    std::println("{}[32 bit active node]{} {} bytes (~{}KiB)",
                 bright_blue,
                 reset,
                 sizeof(active_node_t<uint32_t>),
                 bhop::utils::ceil_div(sizeof(active_node_t<uint32_t>), 1024u));
    std::println("{}[32 bit passive node]{} {} bytes (~{}KiB)",
                 bright_blue,
                 reset,
                 sizeof(passive_node_t<uint32_t>),
                 bhop::utils::ceil_div(sizeof(passive_node_t<uint32_t>), 1024u));

    // 64 bit nodes
    std::println("{}==============================================================================={}", yellow, reset);
    std::println("{}[64 bit active node]{} {} bytes (~{}KiB)",
                 bright_blue,
                 reset,
                 sizeof(active_node_t<uint64_t>),
                 bhop::utils::ceil_div(sizeof(active_node_t<uint64_t>), 1024u));
    std::println("{}[64 bit passive node]{} {} bytes (~{}KiB)",
                 bright_blue,
                 reset,
                 sizeof(passive_node_t<uint64_t>),
                 bhop::utils::ceil_div(sizeof(passive_node_t<uint64_t>), 1024u));
    std::println("{}==============================================================================={}", yellow, reset);

#ifdef BUILD_TESTS
    // Unit and Integration tests
    return test::runner(argc, argv);
#endif
}
