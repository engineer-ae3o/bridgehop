// Tests for active/types.hpp
// The structs here are written to flash, so their sizes and field order are part of the on-flash format.

#include "platform.hpp"
#include "helpers.hpp"

#include "active/types.hpp"

#include <cstddef>
#include <variant>


namespace active = bhop::active;

namespace {

    using config_t = active::config_t<fake::transport_t, fake::filesystem_t, fake::timers_t, fake::mutex_t>;

}

TEST_CASE("config file layout") {
    // handshake counter (8) | node id (12) | seed (32) | public key (32)
    CHECK(sizeof(active::config_file_t) == 84u);
    CHECK(offsetof(active::config_file_t, handshake_counter) == 0u);
    CHECK(offsetof(active::config_file_t, node_id) == 8u);
    CHECK(offsetof(active::config_file_t, ed25519_seed) == 20u);
    CHECK(offsetof(active::config_file_t, ed25519_pub_key) == 52u);
}

TEST_CASE("contact slot layout") {
    // used (1) | node id (12) | handshake counter (8)
    CHECK(sizeof(active::contact_slot_t) == 21u);
    CHECK(offsetof(active::contact_slot_t, used) == 0u);
    CHECK(offsetof(active::contact_slot_t, node_id) == 1u);
    CHECK(offsetof(active::contact_slot_t, handshake_counter) == 13u);
}

TEST_CASE("a default contact slot is unused") {
    constexpr active::contact_slot_t slot{};
    CHECK_FALSE(slot.used);
    constexpr uint64_t counter = slot.handshake_counter;
    CHECK(counter == 0u);
}

TEST_CASE("event data can hold each kind of payload") {
    constexpr auto peer = helpers::make_id(0x11);

    SUBCASE("a node id") {
        constexpr active::event_data_t data = peer;
        CHECK(std::holds_alternative<bhop::types::node_id_t>(data));
    }
    SUBCASE("a message send result") {
        constexpr active::event_data_t data = active::msg_send_event_t{peer, 5};
        REQUIRE(std::holds_alternative<active::msg_send_event_t>(data));
        CHECK(std::get<active::msg_send_event_t>(data).second == 5u);
    }
    SUBCASE("a received message") {
        constexpr std::array<uint8_t, 3> message = {1, 2, 3};
        const active::event_data_t       data    = active::msg_recv_data_t{peer, message};
        REQUIRE(std::holds_alternative<active::msg_recv_data_t>(data));
        CHECK(std::get<active::msg_recv_data_t>(data).second.size() == 3u);
    }
    SUBCASE("a session close") {
        constexpr active::event_data_t data = active::session_close_t{peer, bhop::types::close_reason_t::IDLE_TIMEOUT};
        REQUIRE(std::holds_alternative<active::session_close_t>(data));
        CHECK(std::get<active::session_close_t>(data).second == bhop::types::close_reason_t::IDLE_TIMEOUT);
    }
}

TEST_CASE("a default config has nothing set") {
    constexpr config_t config{};

    constexpr bool has_sink = (config.event_sink != nullptr);
    constexpr bool has_arg  = (config.arg != nullptr);

    CHECK_FALSE(config.is_first_boot);
    CHECK_FALSE(has_sink);
    CHECK_FALSE(has_arg);
}

TEST_CASE("the event sink in the config is called with its argument") {
    helpers::event_log_t log;
    config_t             config{};
    config.event_sink = helpers::event_log_t::sink;
    config.arg        = &log;

    config.event_sink(config.arg, active::event_t::SESSION_OPENED, helpers::make_id(0x22));

    REQUIRE(log.count == 1u);
    CHECK(log.records[0].type == active::event_t::SESSION_OPENED);
    CHECK(log.records[0].peer == helpers::make_id(0x22));
}
