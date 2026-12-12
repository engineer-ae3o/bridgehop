// Tests for utils/config.hpp
//
// The first test pins the defaults from the spec. If you deliberately retune a value in config.hpp,
// update the number here. The rest check relationships that must hold for ANY valid config.

#include "test_platform.hpp"

#include "utils/config.hpp"


namespace cfg = bhop::config;
namespace c   = bhop::constants;

TEST_CASE("defaults match the spec") {
    CHECK(cfg::TRANSPORT_MTU_BYTES == 255u);
    CHECK(cfg::STARTING_HOP_COUNT == 10u);
    CHECK(cfg::DEDUPE_CACHE_SIZE == 512u);
    CHECK(cfg::DEDUPE_CACHE_ENTRY_TIMEOUT_MS == 120'000u);
    CHECK(cfg::MAX_CONTACTS == 500u);
    CHECK(cfg::PROPAGATION_DELAY_MIN_MS == 0u);
    CHECK(cfg::PROPAGATION_DELAY_MAX_MS == 5'000u);
    CHECK(cfg::HANDSHAKE_TIMEOUT_MS == 60'000u);
    CHECK(cfg::MESSAGE_ACK_TIMEOUT_MS == 120'000u);
    CHECK(cfg::SESSION_IDLE_TIMEOUT_MS == 3'600'000u);
    CHECK(cfg::RATE_LIMIT_INTERVAL_MS == 5'000u);
    CHECK(cfg::NUM_OF_MESSAGE_ACK_PACKET_COPIES == 3u);
    CHECK(cfg::MESSAGE_ACK_PACKET_COPIES_DELAY_MIN_MS == 1'000u);
    CHECK(cfg::MESSAGE_ACK_PACKET_COPIES_DELAY_MAX_MS == 5'000u);
}

TEST_CASE("largest message is the MTU minus the data packet overhead") {
    CHECK(cfg::MAX_MESSAGE_SIZE_BYTES == cfg::TRANSPORT_MTU_BYTES - c::DATA_PACKET_METADATA_SIZE);
    CHECK(cfg::MAX_MESSAGE_SIZE_BYTES == 233u);
}

TEST_CASE("the MTU fits every packet type") {
    CHECK(cfg::TRANSPORT_MTU_BYTES >= c::HANDSHAKE_FULL_PACKET_SIZE);
    CHECK(cfg::TRANSPORT_MTU_BYTES >= c::MESSAGE_ACK_FULL_PACKET_SIZE);
    CHECK(cfg::TRANSPORT_MTU_BYTES >= c::CLOSE_FULL_PACKET_SIZE);
    CHECK(cfg::TRANSPORT_MTU_BYTES > c::DATA_PACKET_METADATA_SIZE);
}

TEST_CASE("starting hop count fits in the hop count bits") {
    CHECK(cfg::STARTING_HOP_COUNT <= c::HOP_COUNT_BIT_MASK);
}

TEST_CASE("intervals are not empty") {
    CHECK(cfg::PROPAGATION_DELAY_MAX_MS > cfg::PROPAGATION_DELAY_MIN_MS);
    CHECK(cfg::MESSAGE_ACK_PACKET_COPIES_DELAY_MAX_MS > cfg::MESSAGE_ACK_PACKET_COPIES_DELAY_MIN_MS);
}

TEST_CASE("timer budget is sessions plus pending relays") {
    CHECK(cfg::MAX_TIMERS_PER_ACTIVE_NODES == cfg::MAX_ACTIVE_SESSIONS + cfg::MAX_PENDING_PACKETS_TO_RELAY);
    CHECK(cfg::MAX_TIMERS_PER_PASSIVE_NODES == cfg::MAX_PENDING_PACKETS_TO_RELAY);
}

TEST_CASE("table sizes are not zero") {
    CHECK(cfg::MAX_ACTIVE_SESSIONS > 0u);
    CHECK(cfg::MAX_MESSAGES_SEND_ALLOWED > 0u);
    CHECK(cfg::MAX_PENDING_PACKETS_TO_RELAY > 0u);
    CHECK(cfg::MAX_PEERS_TO_RATE_LIMIT > 0u);
    CHECK(cfg::MAX_CONTACTS > 0u);
    CHECK(cfg::DEDUPE_CACHE_SIZE > 0u);
}
