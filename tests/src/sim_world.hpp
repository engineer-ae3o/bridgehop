#pragma once

// Simulated world for the integration tests.
//
//   world_t        one virtual clock, one event queue (timers and packets in flight), one radio medium
//   transport_t    a node's radio. transmit() puts the packet on the medium, the medium delivers it later
//   timers_t       a node's timers, kept in the world's queue
//   filesystem_t   a node's flash, two byte arrays that survive a reboot
//   mutex_t        does nothing but count, and remembers if it was ever taken twice
//
// Nothing here is static except the clock and the random number generator (the library needs them
// as static functions). Every node gets its own transport/timers/filesystem/mutex INSTANCE that
// points at the world and carries its node index. That is why it works for any number of nodes.
//
// Time only moves inside world_t::run_for(). Packets never reach a node from inside transmit().
// They are queued and delivered later, like a real radio, so a node is never re-entered
// while it is in the middle of one of its own calls.

#include "platform.hpp"
#include "helpers.hpp"

#include "active/node.hpp"
#include "passive/node.hpp"

#include "ossl_crypto.hpp"

#include <span>
#include <array>
#include <utility>
#include <cstdint>
#include <cstring>
#include <optional>
#include <algorithm>


namespace sim {

    using err_t            = bhop::types::error_t;
    using rx_callback_t    = void (*)(void*, std::span<const uint8_t>);
    using timer_callback_t = void (*)(void*, uint32_t);

    // Return true to drop this packet on its way from `from` to `to`
    using drop_filter_t = bool (*)(void* ctx, uint32_t from, uint32_t to, std::span<const uint8_t> packet);

    constexpr uint32_t MAX_NODES         = 8;
    constexpr uint32_t MAX_TIMERS        = 256;
    constexpr uint32_t MAX_IN_FLIGHT     = 256;
    constexpr uint32_t MAX_TRACE         = 512;
    constexpr uint32_t MAX_STEPS_PER_RUN = 10'000;

    struct system_t {
        using tick_type_t = uint32_t;

        static inline uint32_t now = 1000; // 0 is reserved by the library

        static uint32_t now_ms() {
            return now;
        }

        static void secure_memset(std::span<uint8_t> bytes) {
            volatile uint8_t* ptr = bytes.data();
            for (std::size_t i = 0; i < bytes.size(); i++) {
                ptr[i] = 0;
            }
        }
    };

    // SplitMix64. Seeded by the world, so a failing run can be repeated exactly.
    // To use real randomness, replace this with ossl::rng_t in the type lists below.
    struct rng_t {
        static inline uint64_t state = 1;

        static void seed(uint64_t value) {
            state = value;
        }

        static void get(std::span<uint8_t> bytes) {
            for (auto& byte : bytes) {
                state += 0x9E3779B97F4A7C15ULL;
                uint64_t z = state;
                z          = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
                z          = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
                z ^= z >> 31;
                byte = static_cast<uint8_t>(z);
            }
        }
    };

    struct timer_entry_t {
        bool             active{};
        uint32_t         handle{};
        uint32_t         node{};
        uint32_t         time{};
        uint32_t         seq{};
        timer_callback_t callback{};
        void*            ctx{};
    };

    struct flight_entry_t {
        bool        active{};
        uint32_t    to{};
        uint32_t    time{};
        uint32_t    seq{};
        std::size_t size{};
        // Underlying buffer for packet
        std::array<uint8_t, bhop::config::TRANSPORT_MTU_BYTES> bytes{};
    };

    struct trace_entry_t {
        uint32_t              from{};
        uint32_t              time{};
        helpers::raw_packet_t packet{};
    };

    struct rx_entry_t {
        rx_callback_t callback{};
        void*         ctx{};
    };

    class world_t {
    public:
        explicit world_t(uint32_t seed) {
            system_t::now = 1000;
            rng_t::seed(seed);
        }

        ~world_t() = default;

        world_t(const world_t&)            = delete;
        world_t& operator=(const world_t&) = delete;
        world_t(world_t&&)                 = delete;
        world_t& operator=(world_t&&)      = delete;

        // Topology
        void set_link(uint32_t a, uint32_t b, bool up) {
            REQUIRE((a < MAX_NODES && b < MAX_NODES));
            m_links[a][b] = up;
            m_links[b][a] = up;
        }

        // Fault injection
        void set_drop_filter(drop_filter_t filter, void* ctx = nullptr) {
            m_drop_filter     = filter;
            m_drop_filter_ctx = ctx;
        }

        void clear_drop_filter() {
            m_drop_filter = nullptr;
        }

        // Puts a packet in front of one node as if it had come over the air, `delay_ms` from now
        void inject(uint32_t to, std::span<const uint8_t> packet, uint32_t delay_ms = 0) {
            schedule_delivery(to, packet, delay_ms);
        }

        // Radio, used by transport_t
        void attach(uint32_t node, rx_callback_t callback, void* ctx) {
            m_rx[node] = rx_entry_t{.callback = callback, .ctx = ctx};
        }

        void detach(uint32_t node) {
            m_rx[node] = rx_entry_t{};
        }

        void transmit(uint32_t from, std::span<const uint8_t> packet) {
            if (m_trace_count < MAX_TRACE) {
                auto& entry       = m_trace[m_trace_count++];
                entry.from        = from;
                entry.time        = system_t::now;
                entry.packet.size = packet.size();
                std::ranges::copy_n(packet.data(), static_cast<long>(packet.size()), entry.packet.bytes.data());
            } else {
                m_trace_overflow = true;
            }

            for (uint32_t to = 0; to < MAX_NODES; to++) {
                if (to == from || !m_links[from][to]) {
                    continue;
                }
                if (m_drop_filter != nullptr && m_drop_filter(m_drop_filter_ctx, from, to, packet)) {
                    m_dropped++;
                    continue;
                }
                schedule_delivery(to, packet, m_latency_ms);
            }
        }

        // Timers, used by timers_t
        uint32_t timer_create(uint32_t node, timer_callback_t callback, void* ctx, uint32_t timeout_ms) {
            for (auto& entry : m_timers) {
                if (!entry.active) {
                    entry = {
                        .active   = true,
                        .handle   = m_next_handle++,
                        .node     = node,
                        .time     = system_t::now + timeout_ms,
                        .seq      = m_next_seq++,
                        .callback = callback,
                        .ctx      = ctx,
                    };

                    const uint32_t in_use = timers_of(node);
                    m_peak_timers[node]   = std::max(in_use, m_peak_timers[node]);
                    return entry.handle;
                }
            }
            FAIL("the simulated timer pool is full");
            return 0;
        }

        void timer_delete(uint32_t handle) {
            for (auto& entry : m_timers) {
                if (entry.active && entry.handle == handle) {
                    entry.active = false;
                    return;
                }
            }
        }

        void timers_delete_of(uint32_t node) {
            for (auto& entry : m_timers) {
                if (entry.active && entry.node == node) {
                    entry.active = false;
                }
            }
        }

        // Time
        // Runs everything that is due up to `ms` from now, in time order, and leaves the clock at now + ms
        void run_for(uint32_t ms) {
            const uint32_t end   = system_t::now + ms;
            uint32_t       steps = 0;
            while (step(end)) {
                // A node that keeps re-arming a timer with timeout 0 would never let time move on
                steps++;
                if (steps == MAX_STEPS_PER_RUN) {
                    break;
                }
            }
            system_t::now = end;
        }

        // What happened
        [[nodiscard]] static uint32_t now() {
            return system_t::now;
        }

        [[nodiscard]] uint32_t dropped() const {
            return m_dropped;
        }

        // Most timers this node ever had running at the same moment
        [[nodiscard]] uint32_t peak_timers(uint32_t node) const {
            return m_peak_timers[node];
        }

        [[nodiscard]] uint32_t timers_of(uint32_t node) const {
            uint32_t total = 0;
            for (const auto& entry : m_timers) {
                if (entry.active && entry.node == node) {
                    total++;
                }
            }
            return total;
        }

        // Transmissions by one node, all of them or only one frame byte (0x11 = initiation, 0x01 = data, ...)
        [[nodiscard]] uint32_t count_tx(uint32_t node) const {
            check_trace();
            uint32_t total = 0;
            for (uint32_t i = 0; i < m_trace_count; i++) {
                if (m_trace[i].from == node) {
                    total++;
                }
            }
            return total;
        }

        [[nodiscard]] uint32_t count_tx(uint32_t node, uint8_t frame_byte) const {
            check_trace();
            uint32_t total = 0;
            for (uint32_t i = 0; i < m_trace_count; i++) {
                if (m_trace[i].from == node && m_trace[i].packet.bytes[helpers::offset::FRAME_BYTE] == frame_byte) {
                    total++;
                }
            }
            return total;
        }

        // The n-th packet (0 based) this node put on the air with this frame byte
        [[nodiscard]] std::optional<helpers::raw_packet_t>
        find_tx(uint32_t node, uint8_t frame_byte, uint32_t nth = 0) const {
            check_trace();
            uint32_t seen = 0;
            for (uint32_t i = 0; i < m_trace_count; i++) {
                if ((m_trace[i].from == node) && (m_trace[i].packet.bytes[helpers::offset::FRAME_BYTE] == frame_byte) &&
                    (seen++ == nth)) {
                    return m_trace[i].packet;
                }
            }
            return std::nullopt;
        }

    private:
        // How long a packet is on the air. Same for every link.
        uint32_t m_latency_ms = 20;

        void check_trace() const {
            // Once the trace is full the counts are too low. Better to stop than to report wrong numbers.
            REQUIRE_MESSAGE(!m_trace_overflow, "the packet trace is full, raise MAX_TRACE");
        }

        void schedule_delivery(uint32_t to, std::span<const uint8_t> packet, uint32_t delay_ms) {
            REQUIRE((to < MAX_NODES && packet.size() <= bhop::config::TRANSPORT_MTU_BYTES));
            for (auto& flight : m_in_flight) {
                if (!flight.active) {
                    flight.active = true;
                    flight.to     = to;
                    flight.time   = system_t::now + delay_ms;
                    flight.seq    = m_next_seq++;
                    flight.size   = packet.size();
                    std::ranges::copy_n(packet.data(), static_cast<long>(packet.size()), flight.bytes.data());
                    return;
                }
            }
            FAIL("too many packets in flight at once, raise MAX_IN_FLIGHT");
        }

        // Runs the earliest event that is due by `until`. Same time: the one that was queued first.
        bool step(uint32_t until) {
            enum class kind_t : uint8_t {
                NONE,
                TIMER,
                FLIGHT,
            };

            kind_t   kind      = kind_t::NONE;
            uint32_t index     = 0;
            uint32_t best_time = 0;
            uint32_t best_seq  = 0;

            const auto consider = [&](kind_t candidate_kind, uint32_t candidate_index, uint32_t time, uint32_t seq) {
                if (time > until) {
                    return;
                }
                if (kind == kind_t::NONE || time < best_time || (time == best_time && seq < best_seq)) {
                    kind      = candidate_kind;
                    index     = candidate_index;
                    best_time = time;
                    best_seq  = seq;
                }
            };
            for (uint32_t i = 0; i < MAX_TIMERS; i++) {
                if (m_timers[i].active) {
                    consider(kind_t::TIMER, i, m_timers[i].time, m_timers[i].seq);
                }
            }
            for (uint32_t i = 0; i < MAX_IN_FLIGHT; i++) {
                if (m_in_flight[i].active) {
                    consider(kind_t::FLIGHT, i, m_in_flight[i].time, m_in_flight[i].seq);
                }
            }
            if (kind == kind_t::NONE) {
                return false;
            }

            system_t::now = std::max(best_time, system_t::now);

            if (kind == kind_t::TIMER) {
                // One shot: gone before the callback runs, the callback may start a new one
                const timer_entry_t entry = m_timers[index];
                m_timers[index].active    = false;
                entry.callback(entry.ctx, entry.handle);
            } else {
                const flight_entry_t flight = m_in_flight[index];
                m_in_flight[index].active   = false;
                if (m_rx[flight.to].callback != nullptr) {
                    m_rx[flight.to].callback(m_rx[flight.to].ctx,
                                             std::span<const uint8_t>{flight.bytes.data(), flight.size});
                }
            }
            return true;
        }

        std::array<std::array<bool, MAX_NODES>, MAX_NODES> m_links{};
        std::array<rx_entry_t, MAX_NODES>                  m_rx{};
        std::array<timer_entry_t, MAX_TIMERS>              m_timers{};
        std::array<flight_entry_t, MAX_IN_FLIGHT>          m_in_flight{};
        std::array<trace_entry_t, MAX_TRACE>               m_trace{};
        std::array<uint32_t, MAX_NODES>                    m_peak_timers{};

        uint32_t m_trace_count    = 0;
        bool     m_trace_overflow = false;
        uint32_t m_dropped        = 0;
        uint32_t m_next_handle    = 1;
        uint32_t m_next_seq       = 0;

        drop_filter_t m_drop_filter     = nullptr;
        void*         m_drop_filter_ctx = nullptr;
    };

    // Per node platform pieces. Plain structs with a pointer to the world and the node's index
    class transport_t {
    public:
        using rx_callback_t = sim::rx_callback_t;

        transport_t(world_t* world, uint32_t node) : m_world(world), m_node(node) {
        }

        ~transport_t() = default;

        transport_t(const transport_t&)            = delete;
        transport_t& operator=(const transport_t&) = delete;

        transport_t(transport_t&&)            = default;
        transport_t& operator=(transport_t&&) = default;

        void init(rx_callback_t callback, void* ctx) const {
            m_world->attach(m_node, callback, ctx);
        }

        void deinit() const {
            m_world->detach(m_node);
        }

        void transmit(std::span<const uint8_t> packet) const {
            m_world->transmit(m_node, packet);
        }

    private:
        world_t* m_world = nullptr;
        uint32_t m_node  = 0;
    };

    class timers_t {
    public:
        using timer_handle_t = uint32_t;
        using callback_t     = timer_callback_t;

        explicit timers_t(world_t* world, uint32_t node) : m_world(world), m_node(node) {
        }

        ~timers_t() = default;

        timers_t(const timers_t&)            = delete;
        timers_t& operator=(const timers_t&) = delete;

        timers_t(timers_t&&)            = default;
        timers_t& operator=(timers_t&&) = default;

        void init() const {
        }

        void deinit() const {
            m_world->timers_delete_of(m_node);
        }

        timer_handle_t create_start_timer(callback_t callback, void* ctx, uint32_t timeout_ms) const {
            return m_world->timer_create(m_node, callback, ctx, timeout_ms);
        }

        void delete_timer(timer_handle_t handle) const {
            m_world->timer_delete(handle);
        }

    private:
        world_t* m_world = nullptr;
        uint32_t m_node  = 0;
    };

    struct fs_storage_t {
        std::array<std::array<uint8_t, 12uz * 1024>, 2> files{};
    };

    class filesystem_t {
    public:
        explicit filesystem_t(fs_storage_t* storage) : m_storage(storage) {
        }

        ~filesystem_t() = default;

        filesystem_t(const filesystem_t&)            = delete;
        filesystem_t& operator=(const filesystem_t&) = delete;

        filesystem_t(filesystem_t&&)            = default;
        filesystem_t& operator=(filesystem_t&&) = default;

        void init() const {
        }

        void deinit() const {
        }

        void read(bhop::types::file_t file, std::span<uint8_t> data, uint32_t offsetset) const {
            REQUIRE((offsetset + data.size()) <= m_storage->files[0].size());
            std::ranges::copy_n(m_storage->files[std::to_underlying(file)].data() + offsetset,
                                static_cast<long>(data.size()),
                                data.data());
        }

        void write(bhop::types::file_t file, std::span<const uint8_t> data, uint32_t offsetset) const {
            REQUIRE((offsetset + data.size()) <= m_storage->files[0].size());
            std::ranges::copy_n(data.data(),
                                static_cast<long>(data.size()),
                                m_storage->files[std::to_underlying(file)].data() + offsetset);
        }

    private:
        fs_storage_t* m_storage = nullptr;
    };

    struct mutex_state_t {
        uint32_t takes{};
        uint32_t gives{};
        uint32_t depth{};
        uint32_t max_depth{};
    };

    class mutex_t {
    public:
        explicit mutex_t(mutex_state_t* state) : m_state(state) {
        }

        ~mutex_t() = default;

        mutex_t(const mutex_t&)            = delete;
        mutex_t& operator=(const mutex_t&) = delete;

        mutex_t(mutex_t&&)            = default;
        mutex_t& operator=(mutex_t&&) = default;

        void init() const {
        }

        void deinit() const {
        }

        void take() const {
            m_state->takes++;
            m_state->depth++;
            m_state->max_depth = std::max(m_state->depth, m_state->max_depth);
            REQUIRE(m_state->depth == 1);
            REQUIRE(m_state->max_depth == 1);
        }

        void give() const {
            m_state->gives++;
            m_state->depth--;
            REQUIRE(m_state->depth == 0);
        }

    private:
        mutex_state_t* m_state = nullptr;
    };

    static_assert(bhop::platform::transport<transport_t>);
    static_assert(bhop::platform::timer<timers_t>);
    static_assert(bhop::platform::filesystem<filesystem_t>);
    static_assert(bhop::platform::mutex<mutex_t>);
    static_assert(bhop::platform::system<system_t>);
    static_assert(bhop::platform::rng<rng_t>);

    // The node types under test
    using active_node_t   = bhop::active::node_t<transport_t,
                                                 filesystem_t,
                                                 timers_t,
                                                 mutex_t,
                                                 ossl::aes_t,
                                                 ossl::ed25519_t,
                                                 ossl::x25519_t<rng_t>,
                                                 rng_t,
                                                 ossl::sha256_t,
                                                 system_t>;
    using active_config_t = bhop::active::config_t<transport_t, filesystem_t, timers_t, mutex_t>;

    using passive_node_t   = bhop::passive::node_t<transport_t, timers_t, mutex_t, rng_t, ossl::sha256_t, system_t>;
    using passive_config_t = bhop::passive::config_t<transport_t, timers_t, mutex_t>;

    // Harnesses: a node together with everything it points at
    // The node's config holds pointers into the harness, so a harness must not be moved or copied.
    struct active_harness_t {
        world_t&             world;
        uint32_t             index;
        helpers::event_log_t events{};
        fs_storage_t         storage{};
        mutex_state_t        lock{};

        std::optional<active_node_t> node;

        explicit active_harness_t(world_t& the_world, uint32_t node_index) : world(the_world), index(node_index) {
            boot(true);
        }

        ~active_harness_t() = default;

        active_harness_t(const active_harness_t&)            = delete;
        active_harness_t& operator=(const active_harness_t&) = delete;
        active_harness_t(active_harness_t&&)                 = delete;
        active_harness_t& operator=(active_harness_t&&)      = delete;

        // Starts the node. A first boot creates a new identity, a later boot loads the one in `storage`.
        void boot(bool is_first_boot) {
            active_config_t config = {
                .is_first_boot = is_first_boot,
                .event_sink    = helpers::event_log_t::sink,
                .arg           = &events,
                .transport     = transport_t{&world, index},
                .filesystem    = filesystem_t{&storage},
                .timer         = timers_t{&world, index},
                .mutex         = mutex_t{&lock},
            };
            node.emplace(std::move(config));

            REQUIRE(node->init() == err_t::ERR_OK);
        }

        void shutdown() {
            REQUIRE(node->deinit() == err_t::ERR_OK);
            node.reset();
        }

        // Power cycle. Identity, contacts and the handshake counter come back from the "flash".
        void reboot() {
            shutdown();
            boot(false);
        }

        [[nodiscard]] bhop::types::node_id_t id() {
            return node->get_our_node_id().value();
        }

        void add_contact(const bhop::types::node_id_t& contact) {
            REQUIRE(node->add_contact(contact) == err_t::ERR_OK);
        }
    };

    struct passive_harness_t {
        world_t&      world;
        uint32_t      index;
        mutex_state_t lock{};

        std::optional<passive_node_t> node;

        passive_harness_t(world_t& the_world, uint32_t node_index) : world(the_world), index(node_index) {
            passive_config_t config = {
                .transport = transport_t{&world, index},
                .timer     = timers_t{&world, index},
                .mutex     = mutex_t{&lock},
            };
            node.emplace(std::move(config));

            REQUIRE(node->init() == err_t::ERR_OK);
        }
    };

} // namespace sim
