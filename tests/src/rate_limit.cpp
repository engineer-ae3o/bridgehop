// Tests for active/rate_limit.hpp (handshake rate limit table)

#include "platform.hpp"

#include "active/rate_limit.hpp"


namespace {

    // Two slots so "full" is easy to reach
    using small_table_t = bhop::active::rate_limit_t<fake::system_t, 2>;

    constexpr uint32_t INTERVAL_MS = bhop::config::RATE_LIMIT_INTERVAL_MS;

    consteval bhop::types::node_id_t make_id(uint8_t fill) {
        bhop::types::node_id_t node_id{};
        node_id.fill(fill);
        return node_id;
    }

} // namespace

TEST_CASE("a peer that was never added is not ignored") {
    fake::reset_all();
    small_table_t table;

    CHECK_FALSE(table.is_node_id_to_be_ignored(make_id(1)));
}

TEST_CASE("a peer is ignored right after it is added") {
    fake::reset_all();
    small_table_t table;

    table.add_node_id(make_id(1));

    CHECK(table.is_node_id_to_be_ignored(make_id(1)));
    CHECK_FALSE(table.is_node_id_to_be_ignored(make_id(2)));
}

TEST_CASE("a peer is ignored for exactly the interval") {
    fake::reset_all();
    small_table_t table;

    fake::system_t::time_now_ms = 1000;
    table.add_node_id(make_id(1));

    fake::system_t::time_now_ms = 1000 + INTERVAL_MS - 1;
    CHECK(table.is_node_id_to_be_ignored(make_id(1)));

    fake::system_t::time_now_ms = 1000 + INTERVAL_MS;
    CHECK_FALSE(table.is_node_id_to_be_ignored(make_id(1)));
}

TEST_CASE("adding a peer again restarts its interval") {
    fake::reset_all();
    small_table_t table;

    fake::system_t::time_now_ms = 1000;
    table.add_node_id(make_id(1));
    fake::system_t::time_now_ms = 4000;
    table.add_node_id(make_id(1));

    // 1000 + interval would have passed, 4000 + interval has not
    fake::system_t::time_now_ms = 4000 + INTERVAL_MS - 1;
    CHECK(table.is_node_id_to_be_ignored(make_id(1)));
    fake::system_t::time_now_ms = 4000 + INTERVAL_MS;
    CHECK_FALSE(table.is_node_id_to_be_ignored(make_id(1)));
}

TEST_CASE("peers are tracked independently") {
    fake::reset_all();
    small_table_t table;

    fake::system_t::time_now_ms = 1000;
    table.add_node_id(make_id(1));
    fake::system_t::time_now_ms = 3000;
    table.add_node_id(make_id(2));

    fake::system_t::time_now_ms = 1000 + INTERVAL_MS;
    CHECK_FALSE(table.is_node_id_to_be_ignored(make_id(1)));
    CHECK(table.is_node_id_to_be_ignored(make_id(2)));
}

TEST_CASE("when full, the oldest peer is evicted") {
    fake::reset_all();
    small_table_t table;

    fake::system_t::time_now_ms = 1000;
    table.add_node_id(make_id(1));
    fake::system_t::time_now_ms = 2000;
    table.add_node_id(make_id(2));
    fake::system_t::time_now_ms = 3000;
    table.add_node_id(make_id(3));

    CHECK_FALSE(table.is_node_id_to_be_ignored(make_id(1)));
    CHECK(table.is_node_id_to_be_ignored(make_id(2)));
    CHECK(table.is_node_id_to_be_ignored(make_id(3)));
}

TEST_CASE("an expired slot is reused before a live peer is evicted") {
    fake::reset_all();
    small_table_t table;

    fake::system_t::time_now_ms = 1000;
    table.add_node_id(make_id(1));
    fake::system_t::time_now_ms = 3000;
    table.add_node_id(make_id(2));

    // Peer 1 has expired, peer 2 has not
    fake::system_t::time_now_ms = 1000 + INTERVAL_MS;
    table.add_node_id(make_id(3));

    CHECK(table.is_node_id_to_be_ignored(make_id(2)));
    CHECK(table.is_node_id_to_be_ignored(make_id(3)));
}

TEST_CASE("erase forgets everyone") {
    fake::reset_all();
    small_table_t table;
    table.add_node_id(make_id(1));

    table.erase();

    CHECK_FALSE(table.is_node_id_to_be_ignored(make_id(1)));
}

TEST_CASE("a clock value of 0 still works (0 marks an empty slot)") {
    fake::reset_all();
    small_table_t table;

    fake::system_t::time_now_ms = 0;
    table.add_node_id(make_id(1));

    CHECK(table.is_node_id_to_be_ignored(make_id(1)));
}
