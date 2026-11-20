// Flooding behaviour across several passive nodes joined by the fake radio network

#define DOCTEST_CONFIG_NO_EXCEPTIONS_BUT_WITH_ALL_ASSERTS
#include "doctest.hpp"
#include "test/platform.hpp"

#include <memory>
#include <ranges>
#include <vector>
#include <cstddef>
#include <cstdint>


namespace {

    constexpr std::size_t SOURCE_NODE = 15; // an outside transmitter, not a node under test

    struct mesh_t {
        fake::env_t                                        environment;
        std::vector<std::unique_ptr<fake::passive_node_t>> nodes;

        explicit mesh_t(std::size_t node_count) {
            for (const auto node_index : std::views::iota(0uz, node_count)) {
                nodes.push_back(std::make_unique<fake::passive_node_t>());
                REQUIRE(nodes.back()->init(fake::make_passive_cfg(node_index)) == fake::types::error_t::ERR_OK);
            }
        }

        // Make the outside transmitter send a packet as if it stood next to node `entry`
        static void inject_at(std::size_t entry, const fake::vec_bytes_t& packet) {
            fake::network_t::link(SOURCE_NODE, entry);
            const fake::transport_t source_transport{SOURCE_NODE};
            source_transport.transmit(packet);
            fake::network_t::deliver_queue();
        }
        static void settle(uint32_t time_ms = 3000) {
            fake::network_t::advance(time_ms);
        }
        static int tx(std::size_t node_index) {
            return fake::network_t::tx_count[node_index];
        }
        static int rx(std::size_t node_index) {
            return fake::network_t::rx_count[node_index];
        }
        [[nodiscard]] int total_tx() const {
            int total = 0;
            for (const auto node_index : std::views::iota(0uz, nodes.size())) {
                total += fake::network_t::tx_count[node_index];
            }
            return total;
        }
        // 0 - 1 - 2 - ... - (count - 1)
        static void link_line(std::size_t count) {
            for (const auto node_index : std::views::iota(0uz, count - 1)) {
                fake::network_t::link(node_index, node_index + 1);
            }
        }
    };

    fake::vec_bytes_t flood_packet(uint8_t hop = 10, uint8_t tag = 1) {
        fake::build_opts_t opts;
        opts.hop    = hop;
        opts.sender = fake::id_of(tag);
        return fake::data_packet(60, opts);
    }

} // namespace

TEST_CASE("mesh spec 6: a packet crosses a line of nodes, losing one hop per node") {
    mesh_t mesh(5);
    mesh_t::link_line(5);
    mesh_t::inject_at(0, flood_packet(10));
    mesh_t::settle();
    for (const auto node_index : std::views::iota(0uz, 5uz)) {
        CHECK(mesh_t::tx(node_index) == 1);
    }

    // node 4 hears it last, from node 3, after four relays (hop 10 entered node 0)
    bool saw_packet = false;
    for (const auto& sent : fake::world(3).sent) {
        CHECK(fake::hop_of(sent) == 10 - 4);
        saw_packet = true;
    }
    CHECK(saw_packet);
}

TEST_CASE("mesh spec 5.1: the hop limit stops a packet 10 hops away, and no further") {
    mesh_t mesh(13);
    mesh_t::link_line(13);
    mesh_t::inject_at(0, flood_packet(10));
    mesh_t::settle(5000);

    // node 0 hears hop 10, node k hears hop 10-k. Node 10 hears hop 0 (uses it, does not forward).
    for (const auto node_index : std::views::iota(0uz, 10uz)) {
        CHECK(mesh_t::tx(node_index) == 1);
    }
    CHECK(mesh_t::tx(10) == 0);
    CHECK(mesh_t::rx(10) >= 1);
    CHECK(mesh_t::rx(11) == 0);
    CHECK(mesh_t::rx(12) == 0);
}

TEST_CASE("mesh spec 6: in a ring every node relays exactly once and the flood ends") {
    mesh_t mesh(8);
    for (const auto node_index : std::views::iota(0uz, 8uz)) {
        fake::network_t::link(node_index, (node_index + 1) % 8);
    }
    mesh_t::inject_at(0, flood_packet(10));
    mesh_t::settle();
    for (const auto node_index : std::views::iota(0uz, 8uz)) {
        CHECK(mesh_t::tx(node_index) == 1);
    }
    const int total = mesh.total_tx();
    mesh_t::settle(30'000);
    CHECK(mesh.total_tx() == total); // the packet does not circle forever
}

TEST_CASE("mesh spec 6: in a fully connected group every node relays exactly once") {
    mesh_t mesh(6);
    for (const auto node_a : std::views::iota(0uz, 6uz)) {
        for (const auto node_b : std::views::iota(node_a + 1, 6uz)) {
            fake::network_t::link(node_a, node_b);
        }
    }
    mesh_t::inject_at(0, flood_packet(10));
    mesh_t::settle();
    for (const auto node_index : std::views::iota(0uz, 6uz)) {
        CHECK(mesh_t::tx(node_index) == 1);
    }
}

TEST_CASE("mesh spec 6: nodes with no path to the sender never hear the packet") {
    mesh_t mesh(4);
    fake::network_t::link(0, 1);
    fake::network_t::link(2, 3); // separate island
    mesh_t::inject_at(0, flood_packet(10));
    mesh_t::settle();
    CHECK(mesh_t::tx(0) == 1);
    CHECK(mesh_t::tx(1) == 1);
    CHECK(mesh_t::rx(2) == 0);
    CHECK(mesh_t::rx(3) == 0);
}

TEST_CASE("mesh spec 6: a packet is flooded again after the cache entries expire") {
    mesh_t mesh(3);
    fake::network_t::link(0, 1);
    fake::network_t::link(1, 2);
    const auto packet = flood_packet(10);
    mesh_t::inject_at(0, packet);
    mesh_t::settle();
    const int first_total = mesh.total_tx();
    CHECK(first_total == 3);

    mesh_t::inject_at(0, packet); // still remembered everywhere
    mesh_t::settle();
    CHECK(mesh.total_tx() == first_total);

    mesh_t::settle(121'000);
    mesh_t::inject_at(0, packet);
    mesh_t::settle();
    CHECK(mesh.total_tx() == 2 * first_total);
}

TEST_CASE("mesh spec 6: distinct packets flood independently") {
    mesh_t mesh(4);
    mesh_t::link_line(4);
    mesh_t::inject_at(0, flood_packet(10, 1));
    mesh_t::inject_at(0, flood_packet(10, 2));
    mesh_t::settle();
    for (const auto node_index : std::views::iota(0uz, 4uz)) {
        CHECK(mesh_t::tx(node_index) == 2);
    }
}

TEST_CASE("mesh: a relay's output is accepted by the next node without modification of anything but the hop count") {
    mesh_t mesh(2);
    fake::network_t::link(0, 1);
    const auto packet = flood_packet(6);
    mesh_t::inject_at(0, packet);
    mesh_t::settle();
    REQUIRE(!fake::world(0).sent.empty());
    auto relayed = fake::world(0).sent[0];
    relayed[0]   = packet[0];
    CHECK(relayed == packet);
}

TEST_CASE("mesh spec 6: relay latency over N hops is bounded by N times the maximum delay") {
    mesh_t mesh(6);
    mesh_t::link_line(6);
    const uint32_t start_ms = fake::system_t::now;
    mesh_t::inject_at(0, flood_packet(10));

    uint32_t reached_ms = 0;
    for ([[maybe_unused]] const auto step : std::views::iota(0U, 2000U)) {
        fake::network_t::advance(1);
        if (mesh_t::rx(5) > 0) {
            reached_ms = fake::system_t::now - start_ms;
            break;
        }
    }
    CHECK(reached_ms > 0U);
    CHECK(reached_ms <= (5 * fake::cfg::PROPAGATION_DELAY_MAX_MS) + 5);
}
