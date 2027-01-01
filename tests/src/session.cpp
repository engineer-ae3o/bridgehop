// Tests for active/session.hpp
//
// The session is tested on its own: the test builds the objects it needs (identity, contacts, dedupe cache,
// node timer, config) and talks to it through its public API:
//   open / close / send / close_all / is_packet_for_us
// and looks at what comes out: transmitted packets, events, and what the session accepts.
//
// The "other node" is peer_t from tests/src/helpers.hpp. It builds and opens packets by hand from the spec.
//
// These tests follow the spec for what the finished code has to do.

#include "platform.hpp"
#include "helpers.hpp"

#include "active/session.hpp"

#include <array>
#include <cstring>
#include <algorithm>


namespace {

    using session_t    = bhop::active::session_t<fake::transport_t,
                                                 fake::filesystem_t,
                                                 fake::timers_t,
                                                 fake::mutex_t,
                                                 fake::aes_t,
                                                 fake::ed25519_t,
                                                 fake::x25519_t,
                                                 fake::rng_t,
                                                 fake::sha256_t,
                                                 fake::system_t>;
    using config_t     = bhop::active::config_t<fake::transport_t, fake::filesystem_t, fake::timers_t, fake::mutex_t>;
    using storage_t    = bhop::active::file_storage_t<fake::filesystem_t>;
    using node_timer_t = bhop::node_timer_t<fake::mutex_t, fake::timers_t, fake::transport_t, true>;
    using err_t        = bhop::types::error_t;
    using reason_t     = bhop::types::close_reason_t;
    using bhop::active::event_t;

    using helpers::event_log_t;
    using helpers::peer_t;
    using helpers::raw_packet_t;
    namespace offset = helpers::offset;

    constexpr std::array<uint8_t, 5> HELLO = {1, 2, 3, 4, 5};
    constexpr std::array<uint8_t, 3> OTHER = {9, 8, 7};

    [[nodiscard]] constexpr raw_packet_t get_packet_from_span(std::span<const uint8_t> data) {
        raw_packet_t raw_packet;
        raw_packet.size = data.size();
        std::copy_n(data.data(), data.size(), raw_packet.bytes.data());
        return raw_packet;
    }

    // Everything a session needs, wired up the way the node does it
    struct fixture_t {
        event_log_t  events{};
        uint32_t     debug_counter{};
        config_t     config{};
        storage_t    storage;
        node_timer_t node_timer;

        bhop::active::config_file_t identity;
        bhop::types::sha256_salt_t  salt{};

        bhop::dedupe::cache_t<fake::system_t, bhop::config::DEDUPE_CACHE_SIZE> cache{};

        session_t sessions;

        explicit fixture_t(const bhop::active::config_file_t& our_identity)
            : storage(config.filesystem), node_timer(config.mutex, config.timer, config.transport),
              identity(our_identity), sessions(identity, storage, salt, cache, node_timer, config, debug_counter) {
            config.event_sink = event_log_t::sink;
            config.arg        = &events;
            storage.init(true);
            salt.fill(0x5A);
        }

        [[nodiscard]] const bhop::types::node_id_t& our_id() const {
            return identity.node_id;
        }

        void add_contact(const peer_t& peer) {
            if (!storage.is_contact_stored(peer.node_id())) {
                REQUIRE(storage.add_contact(peer.node_id()) == err_t::ERR_OK);
            }
        }

        [[nodiscard]] static uint32_t sent() {
            return fake::transport_t::sent_count;
        }

        [[nodiscard]] static raw_packet_t last_sent() {
            return get_packet_from_span(fake::transport_t::sent_packet(fake::transport_t::sent_count - 1));
        }

        // Moves time forward and lets every timer run, like the real timer would over that time
        static void advance_time(uint32_t time_ms) {
            fake::system_t::time_now_ms += time_ms;
            fake::timers_t::fire_all();
        }
    };

    // Opens a session and answers the handshake the way a peer would. Leaves the session ESTABLISHED.
    // Returns the response packet.
    raw_packet_t establish_as_initiator(fixture_t& fixture, peer_t& peer) {
        fixture.add_contact(peer);
        REQUIRE(fixture.sessions.open(peer.node_id()) == err_t::ERR_OK);
        const raw_packet_t initiation = fixture_t::last_sent();
        const raw_packet_t response   = peer.respond_to(initiation.span(), fixture.our_id(), 1);
        REQUIRE(fixture.sessions.is_packet_for_us(response.span()));
        return response;
    }

    bool has_msg_event(const event_log_t& log, event_t type, bhop::types::msg_id_t msg_id) {
        for (uint32_t i = 0; i < log.count; i++) {
            if (log.records[i].type == type && log.records[i].msg_id == msg_id) {
                return true;
            }
        }
        return false;
    }

    bhop::types::aes_auth_tag_t tag_of(const raw_packet_t& packet) {
        bhop::types::aes_auth_tag_t auth_tag;
        std::copy_n(&packet.bytes[offset::TAG], auth_tag.size(), auth_tag.data());
        return auth_tag;
    }

    // Peer closes the session with the given reason code on the wire. Checks what the application is told.
    void check_close_reason(uint8_t reason_on_wire, reason_t expected) {
        fake::reset_all();
        peer_t    peer(0x22);
        fixture_t fixture(helpers::make_identity(0x11));
        (void)establish_as_initiator(fixture, peer);

        REQUIRE(fixture.sessions.is_packet_for_us(peer.build_close(fixture.our_id(), 1, reason_on_wire).span()));

        REQUIRE(fixture.events.count_of(event_t::SESSION_CLOSED) == 1u);
        CHECK(fixture.events.last_of(event_t::SESSION_CLOSED)->reason == expected);
    }

} // namespace

// open

TEST_CASE("open sends a signed handshake initiation and leaves the session pending") {
    fake::reset_all();
    peer_t    peer(0x22);
    fixture_t fixture(helpers::make_identity(0x11));
    fixture.add_contact(peer);

    REQUIRE(fixture.sessions.open(peer.node_id()) == err_t::ERR_OK);
    REQUIRE(fixture.sent() == 1u);
    const raw_packet_t packet = fixture_t::last_sent();
    REQUIRE(packet.size == 146u);

    SUBCASE("header") {
        CHECK(packet.bytes[offset::HOP_COUNT] == bhop::config::STARTING_HOP_COUNT
                                                     << bhop::constants::HOP_COUNT_BIT_POS);
        CHECK(packet.bytes[offset::FRAME_BYTE] == 0x11);
        CHECK(std::memcmp(&packet.bytes[offset::SENDER_PREFIX], fixture.identity.node_id.data(), 4) == 0);
        CHECK(std::memcmp(&packet.bytes[offset::TARGET_PREFIX], peer.node_id().data(), 4) == 0);
    }
    SUBCASE("body carries our counter and our long term public key") {
        CHECK(helpers::read_u64(packet.span(), offset::HS_COUNTER) == 1u);
        CHECK(std::memcmp(&packet.bytes[offset::HS_ED25519], fixture.identity.ed25519_pub_key.data(), 32) == 0);
    }
    SUBCASE("signature covers type, both IDs, our counter and our ephemeral key (spec 5.2)") {
        const bhop::types::signed_initiator_data_t signed_data = {
            .frame_byte                  = 0x11,
            .initiator_id                = fixture.identity.node_id,
            .responder_id                = peer.node_id(),
            .initiator_handshake_counter = 1,
            .initiator_x25519_pub_key    = helpers::read_x25519_key(packet.span(), offset::HS_X25519),
        };
        CHECK(fake::ed25519_t::verify_signature(fixture.identity.ed25519_pub_key,
                                                bhop::utils::get_byte_span(signed_data),
                                                helpers::read_signature(packet.span())));
    }
    SUBCASE("the counter is incremented and saved before the packet goes out (spec 7.2)") {
        const uint64_t counter_in_ram = fixture.identity.handshake_counter;
        CHECK(counter_in_ram == 2u);

        uint64_t counter_in_file = 0;
        std::ranges::copy_n(fake::filesystem_t::contents(bhop::types::file_t::CONFIG).data(),
                            sizeof(counter_in_file),
                            reinterpret_cast<uint8_t*>(&counter_in_file));
        CHECK(counter_in_file == 2u);
    }
    SUBCASE("the packet is in the dedupe cache, so hearing it back does not relay it again (spec 6)") {
        const auto packet_id = bhop::utils::get_packet_id<fake::sha256_t>(packet.span(), fixture.salt);
        CHECK(fixture.cache.is_packet_present(packet_id));
    }
    SUBCASE("a timer is running for the session") {
        CHECK(fake::timers_t::count == 1u);
    }
    SUBCASE("a second open reports pending and sends nothing") {
        CHECK(fixture.sessions.open(peer.node_id()) == err_t::ERR_SESSION_PENDING);
        CHECK(fixture.sent() == 1u);
    }
}

TEST_CASE("every handshake uses the next counter value") {
    fake::reset_all();
    peer_t    peer_a(0x22);
    peer_t    peer_b(0x33);
    fixture_t fixture(helpers::make_identity(0x11));

    REQUIRE(fixture.sessions.open(peer_a.node_id()) == err_t::ERR_OK);
    REQUIRE(fixture.sessions.open(peer_b.node_id()) == err_t::ERR_OK);

    REQUIRE(fixture.sent() == 2u);
    CHECK(helpers::read_u64(fake::transport_t::sent_packet(0), offset::HS_COUNTER) == 1u);
    CHECK(helpers::read_u64(fake::transport_t::sent_packet(1), offset::HS_COUNTER) == 2u);
}

TEST_CASE("opening a session when the table is full evicts the oldest session") {
    fake::reset_all();
    fixture_t fixture(helpers::make_identity(0x11));

    for (uint32_t i = 0; i < bhop::config::MAX_ACTIVE_SESSIONS; i++) {
        fake::system_t::time_now_ms += 10;
        REQUIRE(fixture.sessions.open(helpers::make_id(static_cast<uint8_t>(0x80 + i))) == err_t::ERR_OK);
    }
    REQUIRE(fixture.events.count == 0u);

    fake::system_t::time_now_ms += 10;
    REQUIRE(fixture.sessions.open(helpers::make_id(0xF0)) == err_t::ERR_OK);

    // The first one was the oldest. It was pending, so the application hears that it failed to open
    REQUIRE(fixture.events.count_of(event_t::SESSION_FAILED_TO_OPEN) == 1u);
    CHECK(fixture.events.last_of(event_t::SESSION_FAILED_TO_OPEN)->peer == helpers::make_id(0x80));
    // The others are untouched
    CHECK(fixture.sessions.open(helpers::make_id(0x81)) == err_t::ERR_SESSION_PENDING);
}

// send

TEST_CASE("send refuses messages with a bad size") {
    fake::reset_all();
    peer_t    peer(0x22);
    fixture_t fixture(helpers::make_identity(0x11));

    SUBCASE("empty") {
        const auto result = fixture.sessions.send(peer.node_id(), std::span<const uint8_t>{});
        REQUIRE_FALSE(result.has_value());
        CHECK(result.error() == err_t::ERR_INVALID_SIZE);
    }
    SUBCASE("one byte over the maximum") {
        const std::array<uint8_t, bhop::config::MAX_MESSAGE_SIZE_BYTES + 1> too_big{};
        const auto result = fixture.sessions.send(peer.node_id(), too_big);
        REQUIRE_FALSE(result.has_value());
        CHECK(result.error() == err_t::ERR_INVALID_SIZE);
    }
    CHECK(fixture.sent() == 0u);
}

TEST_CASE("send without a session starts a handshake and reports pending") {
    fake::reset_all();
    peer_t    peer(0x22);
    fixture_t fixture(helpers::make_identity(0x11));

    const auto result = fixture.sessions.send(peer.node_id(), HELLO);

    REQUIRE_FALSE(result.has_value());
    CHECK(result.error() == err_t::ERR_SESSION_PENDING);
    REQUIRE(fixture.sent() == 1u);
    CHECK(fixture_t::last_sent().bytes[offset::FRAME_BYTE] == 0x11);

    SUBCASE("while the handshake is pending a second send does not start another") {
        const auto second = fixture.sessions.send(peer.node_id(), HELLO);
        REQUIRE_FALSE(second.has_value());
        CHECK(second.error() == err_t::ERR_SESSION_PENDING);
        CHECK(fixture.sent() == 1u);
    }
}

TEST_CASE("send on an established session") {
    fake::reset_all();
    peer_t    peer(0x22);
    fixture_t fixture(helpers::make_identity(0x11));
    (void)establish_as_initiator(fixture, peer);
    const auto     ours        = fixture.our_id();
    const uint32_t sent_before = fixture_t::sent();

    const auto result = fixture.sessions.send(peer.node_id(), HELLO);
    REQUIRE(result.has_value());
    CHECK(result.value() == 0u);
    REQUIRE(fixture.sent() == sent_before + 1);
    const raw_packet_t packet = fixture_t::last_sent();

    SUBCASE("packet layout (spec 5.3)") {
        CHECK(packet.size == 22u + HELLO.size());
        CHECK(packet.bytes[offset::HOP_COUNT] == bhop::config::STARTING_HOP_COUNT
                                                     << bhop::constants::HOP_COUNT_BIT_POS);
        CHECK(packet.bytes[offset::FRAME_BYTE] == 0x01);
        CHECK(std::memcmp(&packet.bytes[offset::SENDER_PREFIX], ours.data(), 4) == 0);
        CHECK(std::memcmp(&packet.bytes[offset::TARGET_PREFIX], peer.node_id().data(), 4) == 0);
        CHECK(helpers::read_u32(packet.span(), offset::COUNTER) == 1u);
    }
    SUBCASE("the peer can decrypt it with the keys from the handshake") {
        const auto plain = peer.open(packet.span(), ours);
        REQUIRE(plain.has_value());
        REQUIRE(plain->size == HELLO.size());
        CHECK(std::memcmp(plain->bytes.data(), HELLO.data(), HELLO.size()) == 0);
    }
    SUBCASE("each message gets the next id and the next counter") {
        const auto second = fixture.sessions.send(peer.node_id(), OTHER);
        REQUIRE(second.has_value());
        CHECK(second.value() == 1u);
        CHECK(helpers::read_u32(fixture_t::last_sent().span(), offset::COUNTER) == 2u);
    }
    SUBCASE("the largest message fills the MTU exactly") {
        std::array<uint8_t, bhop::config::MAX_MESSAGE_SIZE_BYTES> biggest{};
        biggest.fill(0x5A);
        const auto big_result = fixture.sessions.send(peer.node_id(), biggest);
        REQUIRE(big_result.has_value());

        const raw_packet_t big_packet = fixture_t::last_sent();
        CHECK(big_packet.size == bhop::config::TRANSPORT_MTU_BYTES);
        const auto plain = peer.open(big_packet.span(), ours);
        REQUIRE(plain.has_value());
        CHECK(plain->size == biggest.size());
    }
    SUBCASE("only a limited number of messages can wait for a confirmation") {
        for (uint32_t i = 1; i < bhop::config::MAX_MESSAGES_SEND_ALLOWED; i++) {
            REQUIRE(fixture.sessions.send(peer.node_id(), HELLO).has_value());
        }
        const uint32_t sent_when_full = fixture_t::sent();

        const auto refused = fixture.sessions.send(peer.node_id(), HELLO);

        REQUIRE_FALSE(refused.has_value());
        CHECK(refused.error() == err_t::ERR_NO_FREE_MESSAGE_SLOTS);
        CHECK(fixture.sent() == sent_when_full);
    }
}

// handshake response (we are the initiator)

TEST_CASE("a valid handshake response establishes the session") {
    fake::reset_all();
    peer_t    peer(0x22);
    fixture_t fixture(helpers::make_identity(0x11));

    (void)establish_as_initiator(fixture, peer);

    REQUIRE(fixture.events.count_of(event_t::SESSION_OPENED) == 1u);
    CHECK(fixture.events.last_of(event_t::SESSION_OPENED)->peer == peer.node_id());
    CHECK(fixture.sessions.open(peer.node_id()) == err_t::ERR_SESSION_ALREADY_EXIST_WITH_PEER);

    SUBCASE("the peer's handshake counter is saved") {
        const auto slot = fixture.storage.get_full_id_from_prefix(helpers::prefix_of(peer.node_id()), 0);
        REQUIRE(slot.has_value());
        const uint64_t counter = slot->handshake_counter;
        CHECK(counter == 1u);
    }
}

TEST_CASE("a handshake response that is not valid is ignored") {
    fake::reset_all();
    peer_t    peer(0x22);
    fixture_t fixture(helpers::make_identity(0x11));
    fixture.add_contact(peer);
    REQUIRE(fixture.sessions.open(peer.node_id()) == err_t::ERR_OK);
    const raw_packet_t initiation = fixture_t::last_sent();
    raw_packet_t       response   = peer.respond_to(initiation.span(), fixture.our_id(), 1);

    SUBCASE("bad signature") {
        response.bytes[offset::HS_SIG_S] ^= 0xFF;
    }
    SUBCASE("long term public key that does not belong to the contact") {
        response.bytes[offset::HS_ED25519] ^= 0xFF;
    }
    SUBCASE("handshake counter not above the one saved for the contact") {
        response = peer.respond_to(initiation.span(), fixture.our_id(), 0);
    }
    SUBCASE("response to a different initiation") {
        // The signature covers our ephemeral key, so an answer to another key does not verify
        raw_packet_t other = initiation;
        other.bytes[offset::HS_X25519] ^= 0xFF;
        response = peer.respond_to(other.span(), fixture.our_id(), 1);
    }

    CHECK_FALSE(fixture.sessions.is_packet_for_us(response.span()));
    CHECK(fixture.events.count_of(event_t::SESSION_OPENED) == 0u);
    CHECK(fixture.sessions.open(peer.node_id()) == err_t::ERR_SESSION_PENDING);
    CHECK(fixture.sent() == 1u);
}

TEST_CASE("a handshake response with an all zero shared secret is rejected and the session stays pending") {
    fake::reset_all();
    peer_t    peer(0x22);
    fixture_t fixture(helpers::make_identity(0x11));
    fixture.add_contact(peer);
    REQUIRE(fixture.sessions.open(peer.node_id()) == err_t::ERR_OK);
    const raw_packet_t response = peer.respond_to(fixture_t::last_sent().span(), fixture.our_id(), 1);

    fake::x25519_t::force_all_zero_secret = true;

    CHECK_FALSE(fixture.sessions.is_packet_for_us(response.span()));
    CHECK(fixture.events.count_of(event_t::SESSION_OPENED) == 0u);
    CHECK(fixture.sessions.open(peer.node_id()) == err_t::ERR_SESSION_PENDING);
}

TEST_CASE("a handshake response is only accepted while our handshake is pending") {
    fake::reset_all();
    peer_t    peer(0x22);
    fixture_t fixture(helpers::make_identity(0x11));

    SUBCASE("not after the session was dropped") {
        fixture.add_contact(peer);
        REQUIRE(fixture.sessions.open(peer.node_id()) == err_t::ERR_OK);
        const raw_packet_t response = peer.respond_to(fixture_t::last_sent().span(), fixture.our_id(), 1);
        REQUIRE(fixture.sessions.close(peer.node_id(), reason_t::CLOSED_BY_USER, true) == err_t::ERR_OK);

        CHECK_FALSE(fixture.sessions.is_packet_for_us(response.span()));
        CHECK(fixture.events.count_of(event_t::SESSION_OPENED) == 0u);
    }
    SUBCASE("not a second time") {
        const raw_packet_t response = establish_as_initiator(fixture, peer);

        CHECK_FALSE(fixture.sessions.is_packet_for_us(response.span()));
        CHECK(fixture.events.count_of(event_t::SESSION_OPENED) == 1u);
    }
}

// handshake initiation (we are the responder)

TEST_CASE("a handshake initiation from a contact is answered") {
    fake::reset_all();
    peer_t    peer(0x22);
    fixture_t fixture(helpers::make_identity(0x11));
    fixture.add_contact(peer);
    const raw_packet_t initiation = peer.build_initiation(fixture.our_id(), 1);

    REQUIRE(fixture.sessions.is_packet_for_us(initiation.span()));
    REQUIRE(fixture.sent() == 1u);
    const raw_packet_t response = fixture_t::last_sent();

    SUBCASE("response layout") {
        CHECK(response.size == 146u);
        CHECK(response.bytes[offset::HOP_COUNT] == bhop::config::STARTING_HOP_COUNT
                                                       << bhop::constants::HOP_COUNT_BIT_POS);
        CHECK(response.bytes[offset::FRAME_BYTE] == 0x21);
        CHECK(std::memcmp(&response.bytes[offset::SENDER_PREFIX], fixture.identity.node_id.data(), 4) == 0);
        CHECK(std::memcmp(&response.bytes[offset::TARGET_PREFIX], peer.node_id().data(), 4) == 0);
        CHECK(helpers::read_u64(response.span(), offset::HS_COUNTER) == 1u);
        CHECK(std::memcmp(&response.bytes[offset::HS_ED25519], fixture.identity.ed25519_pub_key.data(), 32) == 0);
    }
    SUBCASE("signature covers the initiation it answers (spec 5.2)") {
        const bhop::types::signed_responder_data_t signed_data = {
            .frame_byte                  = 0x21,
            .initiator_id                = peer.node_id(),
            .responder_id                = fixture.identity.node_id,
            .initiator_handshake_counter = 1,
            .responder_handshake_counter = helpers::read_u64(response.span(), offset::HS_COUNTER),
            .initiator_x25519_pub_key    = helpers::read_x25519_key(initiation.span(), offset::HS_X25519),
            .responder_x25519_pub_key    = helpers::read_x25519_key(response.span(), offset::HS_X25519),
        };
        CHECK(fake::ed25519_t::verify_signature(fixture.identity.ed25519_pub_key,
                                                bhop::utils::get_byte_span(signed_data),
                                                helpers::read_signature(response.span())));
    }
    SUBCASE("both handshake counters are saved (spec 7.2)") {
        const uint64_t our_counter = fixture.identity.handshake_counter;
        CHECK(our_counter == 2u);

        const auto slot = fixture.storage.get_full_id_from_prefix(helpers::prefix_of(peer.node_id()), 0);
        REQUIRE(slot.has_value());
        const uint64_t peer_counter = slot->handshake_counter;
        CHECK(peer_counter == 1u);
    }
    SUBCASE("the session is tentative: nothing can be sent on it yet") {
        const auto result = fixture.sessions.send(peer.node_id(), HELLO);
        REQUIRE_FALSE(result.has_value());
        CHECK(result.error() == err_t::ERR_SESSION_PENDING);
        CHECK(fixture.sent() == 1u);
    }
    SUBCASE("the first packet under the new keys establishes the session") {
        peer.finish_as_initiator(response.span(), fixture.our_id());

        REQUIRE(fixture.sessions.is_packet_for_us(peer.build_msg_data(fixture.our_id(), 1, HELLO).span()));
        CHECK(fixture.events.has_message_received(HELLO));

        const auto result = fixture.sessions.send(peer.node_id(), OTHER);
        REQUIRE(result.has_value());
        const auto plain = peer.open(fixture_t::last_sent().span(), fixture.our_id());
        REQUIRE(plain.has_value());
        CHECK(plain->size == OTHER.size());
    }
    SUBCASE("a tentative session that never gets its first packet is dropped after the handshake timeout") {
        fixture_t::advance_time(bhop::config::HANDSHAKE_TIMEOUT_MS);

        // Sending now has to start a new handshake instead of finding a session
        const auto result = fixture.sessions.send(peer.node_id(), HELLO);
        REQUIRE_FALSE(result.has_value());
        CHECK(result.error() == err_t::ERR_SESSION_PENDING);
        CHECK(fixture_t::last_sent().bytes[offset::FRAME_BYTE] == 0x11);
    }
}

TEST_CASE("a handshake initiation that is not valid is not answered") {
    fake::reset_all();
    peer_t    peer(0x22);
    fixture_t fixture(helpers::make_identity(0x11));
    fixture.add_contact(peer);
    raw_packet_t initiation = peer.build_initiation(fixture.our_id(), 1);

    SUBCASE("bad signature") {
        initiation.bytes[offset::HS_SIG_R] ^= 0xFF;
    }
    SUBCASE("long term public key that does not belong to the contact") {
        initiation.bytes[offset::HS_ED25519] ^= 0xFF;
    }
    SUBCASE("changed after signing") {
        helpers::write_u64(&initiation.bytes[offset::HS_COUNTER], 5);
    }
    SUBCASE("handshake counter not above the one saved for the contact") {
        initiation = peer.build_initiation(fixture.our_id(), 0);
    }
    SUBCASE("meant for another node that shares our prefix (spec 4.1)") {
        auto other_id = fixture.our_id();
        other_id[11] ^= 0xFF;
        initiation = peer.build_initiation(other_id, 1);
    }

    CHECK_FALSE(fixture.sessions.is_packet_for_us(initiation.span()));
    CHECK(fixture.sent() == 0u);
    CHECK(fixture.debug_counter == 1u);

    // No state changed: our counter is untouched and there is no session
    const uint64_t our_counter = fixture.identity.handshake_counter;
    CHECK(our_counter == 1u);
    CHECK(fixture.sessions.open(peer.node_id()) == err_t::ERR_OK);
}

TEST_CASE("an initiation with an all zero shared secret is rejected without any state change") {
    fake::reset_all();
    peer_t    peer(0x22);
    fixture_t fixture(helpers::make_identity(0x11));
    fixture.add_contact(peer);
    const raw_packet_t initiation = peer.build_initiation(fixture.our_id(), 1);

    fake::x25519_t::force_all_zero_secret = true;

    CHECK_FALSE(fixture.sessions.is_packet_for_us(initiation.span()));
    CHECK(fixture.sent() == 0u);
    const uint64_t our_counter = fixture.identity.handshake_counter;
    CHECK(our_counter == 1u);
    CHECK(fixture.sessions.open(peer.node_id()) == err_t::ERR_OK);
}

TEST_CASE("initiations from one peer are rate limited and counters never go back") {
    fake::reset_all();
    peer_t    peer(0x22);
    fixture_t fixture(helpers::make_identity(0x11));
    fixture.add_contact(peer);
    REQUIRE(fixture.sessions.is_packet_for_us(peer.build_initiation(fixture.our_id(), 1).span()));
    REQUIRE(fixture.sent() == 1u);

    SUBCASE("another initiation right away is ignored") {
        CHECK_FALSE(fixture.sessions.is_packet_for_us(peer.build_initiation(fixture.our_id(), 2).span()));
        CHECK(fixture.sent() == 1u);
    }
    SUBCASE("a higher counter is accepted once the interval has passed") {
        fake::system_t::time_now_ms += bhop::config::RATE_LIMIT_INTERVAL_MS;
        CHECK(fixture.sessions.is_packet_for_us(peer.build_initiation(fixture.our_id(), 2).span()));
        CHECK(fixture.sent() == 2u);
    }
    SUBCASE("an old counter is refused even after the interval") {
        fake::system_t::time_now_ms += bhop::config::RATE_LIMIT_INTERVAL_MS;
        CHECK_FALSE(fixture.sessions.is_packet_for_us(peer.build_initiation(fixture.our_id(), 1).span()));
        CHECK(fixture.sent() == 1u);
    }
}

TEST_CASE("an initiation does not replace a working session until the first packet under the new keys (spec 7.4)") {
    fake::reset_all();
    peer_t    peer(0x22);
    fixture_t fixture(helpers::make_identity(0x11));
    (void)establish_as_initiator(fixture, peer);
    const auto   ours     = fixture.our_id();
    const peer_t old_keys = peer; // a copy that keeps the keys of the working session

    // The peer starts a new handshake. Its counter has to be above the 1 we saved
    REQUIRE(fixture.sessions.is_packet_for_us(peer.build_initiation(ours, 2).span()));
    peer.finish_as_initiator(fixture_t::last_sent().span(), ours);

    SUBCASE("we keep sending on the old session") {
        REQUIRE(fixture.sessions.send(peer.node_id(), HELLO).has_value());
        const raw_packet_t packet = fixture_t::last_sent();

        CHECK(old_keys.open(packet.span(), ours).has_value());
        CHECK_FALSE(peer.open(packet.span(), ours).has_value());
    }
    SUBCASE("we still accept packets under the old keys") {
        CHECK(fixture.sessions.is_packet_for_us(old_keys.build_msg_data(ours, 1, HELLO).span()));
        CHECK(fixture.events.has_message_received(HELLO));
    }
    SUBCASE("the first packet under the new keys swaps the sessions") {
        const auto waiting =
            fixture.sessions.send(peer.node_id(), HELLO); // waits for a confirmation on the old session
        REQUIRE(waiting.has_value());

        REQUIRE(fixture.sessions.is_packet_for_us(peer.build_msg_data(ours, 1, OTHER).span()));
        CHECK(fixture.events.has_message_received(OTHER));

        // The message waiting on the old session is reported as failed
        CHECK(has_msg_event(fixture.events, event_t::MESSAGE_SEND_FAILED, waiting.value()));

        // Sending now uses the new keys and starts at counter 1 again
        REQUIRE(fixture.sessions.send(peer.node_id(), HELLO).has_value());
        const raw_packet_t packet = fixture_t::last_sent();
        CHECK(peer.open(packet.span(), ours).has_value());
        CHECK_FALSE(old_keys.open(packet.span(), ours).has_value());
        // Counter 1 went to the confirmation of the packet that swapped the sessions
        CHECK(helpers::read_u32(packet.span(), offset::COUNTER) == 2u);
    }
    SUBCASE("if the first packet never comes the old session is left as it was") {
        fixture_t::advance_time(bhop::config::HANDSHAKE_TIMEOUT_MS);

        CHECK(fixture.events.count_of(event_t::SESSION_CLOSED) == 0u);
        REQUIRE(fixture.sessions.send(peer.node_id(), HELLO).has_value());
        CHECK(old_keys.open(fixture_t::last_sent().span(), ours).has_value());
    }
}

TEST_CASE("simultaneous handshakes: the node with the lower ID stays the initiator (spec 7.6)") {
    fake::reset_all();

    // Which of two identities has the lower ID depends on the fake hash, so find out first
    const auto identity_1 = helpers::make_identity(0x11);
    const auto identity_2 = helpers::make_identity(0x22);
    const bool one_is_lower =
        std::memcmp(identity_1.node_id.data(), identity_2.node_id.data(), bhop::constants::NODE_ID_LEN_BYTES) < 0;
    const uint8_t lower_seed  = one_is_lower ? 0x11 : 0x22;
    const uint8_t higher_seed = one_is_lower ? 0x22 : 0x11;

    SUBCASE("we have the lower ID: their initiation is ignored and their response is awaited") {
        peer_t    peer(higher_seed);
        fixture_t fixture(helpers::make_identity(lower_seed));
        fixture.add_contact(peer);
        REQUIRE(fixture.sessions.open(peer.node_id()) == err_t::ERR_OK);
        const raw_packet_t ours = fixture_t::last_sent();

        (void)fixture.sessions.is_packet_for_us(peer.build_initiation(fixture.our_id(), 1).span());

        CHECK(fixture.sent() == 1u);
        CHECK(fixture.sessions.open(peer.node_id()) == err_t::ERR_SESSION_PENDING);

        // The peer then answers our initiation and the session opens as usual
        const raw_packet_t response = peer.respond_to(ours.span(), fixture.our_id(), 1);
        CHECK(fixture.sessions.is_packet_for_us(response.span()));
        CHECK(fixture.events.count_of(event_t::SESSION_OPENED) == 1u);
    }
    SUBCASE("we have the higher ID: our initiation is dropped and theirs is answered") {
        peer_t    peer(lower_seed);
        fixture_t fixture(helpers::make_identity(higher_seed));
        fixture.add_contact(peer);
        REQUIRE(fixture.sessions.open(peer.node_id()) == err_t::ERR_OK);

        REQUIRE(fixture.sessions.is_packet_for_us(peer.build_initiation(fixture.our_id(), 1).span()));

        REQUIRE(fixture.sent() == 2u);
        CHECK(fixture_t::last_sent().bytes[offset::FRAME_BYTE] == 0x21);

        // We are the responder now: the peer's first packet under the new keys opens the session
        peer.finish_as_initiator(fixture_t::last_sent().span(), fixture.our_id());
        CHECK(fixture.sessions.is_packet_for_us(peer.build_msg_data(fixture.our_id(), 1, HELLO).span()));
        CHECK(fixture.events.has_message_received(HELLO));
        CHECK(fixture.sessions.send(peer.node_id(), OTHER).has_value());
    }
}

// which packets the session takes

TEST_CASE("packets that are not for us are left to be relayed") {
    fake::reset_all();
    peer_t    peer(0x22);
    fixture_t fixture(helpers::make_identity(0x11));
    fixture.add_contact(peer);
    raw_packet_t packet = peer.build_initiation(fixture.our_id(), 1);

    SUBCASE("shorter than a header") {
        packet.size = 9;
    }
    SUBCASE("a version we do not support") {
        packet.bytes[offset::FRAME_BYTE] = 0x12;
    }
    SUBCASE("a packet type that is not assigned") {
        packet.bytes[offset::FRAME_BYTE] = 0x51;
    }
    SUBCASE("another target") {
        packet.bytes[offset::TARGET_PREFIX] ^= 0xFF;
    }
    SUBCASE("a sender that is not a contact") {
        packet.bytes[offset::SENDER_PREFIX] ^= 0xFF;
    }
    SUBCASE("a handshake that is one byte too short") {
        packet.size = 145;
    }
    SUBCASE("a handshake that is one byte too long") {
        packet.size = 147;
    }
    SUBCASE("a confirmation with the wrong length") {
        packet.bytes[offset::FRAME_BYTE] = 0x31;
        packet.size                      = 29;
    }
    SUBCASE("a close with the wrong length") {
        packet.bytes[offset::FRAME_BYTE] = 0x41;
        packet.size                      = 24;
    }
    SUBCASE("a data packet without any ciphertext") {
        packet.bytes[offset::FRAME_BYTE] = 0x01;
        packet.size                      = 22;
    }

    CHECK_FALSE(fixture.sessions.is_packet_for_us(packet.span()));
    CHECK(fixture.sent() == 0u);
    CHECK(fixture.events.count == 0u);
}

TEST_CASE("a data packet from a contact we have no session with is not taken") {
    fake::reset_all();
    peer_t    peer(0x22);
    fixture_t fixture(helpers::make_identity(0x11));
    fixture.add_contact(peer);

    CHECK_FALSE(fixture.sessions.is_packet_for_us(peer.build_msg_data(fixture.our_id(), 1, HELLO).span()));
    CHECK(fixture.events.count == 0u);
}

// receiving data

TEST_CASE("receiving data on an established session") {
    fake::reset_all();
    peer_t    peer(0x22);
    fixture_t fixture(helpers::make_identity(0x11));
    (void)establish_as_initiator(fixture, peer);
    const auto ours = fixture.our_id();

    SUBCASE("a valid message is given to the application") {
        CHECK(fixture.sessions.is_packet_for_us(peer.build_msg_data(ours, 1, HELLO).span()));

        REQUIRE(fixture.events.count_of(event_t::MESSAGE_RECEIVED) == 1u);
        CHECK(fixture.events.has_message_received(HELLO));
        CHECK(fixture.events.last_of(event_t::MESSAGE_RECEIVED)->peer == peer.node_id());
    }
    SUBCASE("the hop count is not authenticated") {
        raw_packet_t packet             = peer.build_msg_data(ours, 1, HELLO);
        packet.bytes[offset::HOP_COUNT] = 0x00;
        CHECK(fixture.sessions.is_packet_for_us(packet.span()));
    }
    SUBCASE("a damaged ciphertext is rejected") {
        raw_packet_t packet = peer.build_msg_data(ours, 1, HELLO);
        packet.bytes[offset::CIPHERTEXT] ^= 0x01;
        CHECK_FALSE(fixture.sessions.is_packet_for_us(packet.span()));
        CHECK(fixture.events.count_of(event_t::MESSAGE_RECEIVED) == 0u);
    }
    SUBCASE("a damaged tag is rejected") {
        raw_packet_t packet = peer.build_msg_data(ours, 1, HELLO);
        packet.bytes[offset::TAG] ^= 0x01;
        CHECK_FALSE(fixture.sessions.is_packet_for_us(packet.span()));
        CHECK(fixture.events.count_of(event_t::MESSAGE_RECEIVED) == 0u);
    }
    SUBCASE("a failed check changes no state: the genuine packet is still accepted") {
        raw_packet_t damaged = peer.build_msg_data(ours, 1, HELLO);
        damaged.bytes[offset::CIPHERTEXT] ^= 0x01;
        REQUIRE_FALSE(fixture.sessions.is_packet_for_us(damaged.span()));

        CHECK(fixture.sessions.is_packet_for_us(peer.build_msg_data(ours, 1, HELLO).span()));
    }
    SUBCASE("a replay is rejected") {
        const raw_packet_t packet = peer.build_msg_data(ours, 1, HELLO);
        REQUIRE(fixture.sessions.is_packet_for_us(packet.span()));

        CHECK_FALSE(fixture.sessions.is_packet_for_us(packet.span()));
        CHECK(fixture.events.count_of(event_t::MESSAGE_RECEIVED) == 1u);
    }
    SUBCASE("counter 0 is never accepted (spec 7.3)") {
        CHECK_FALSE(fixture.sessions.is_packet_for_us(peer.build_msg_data(ours, 0, HELLO).span()));
    }
    SUBCASE("packets can arrive out of order") {
        CHECK(fixture.sessions.is_packet_for_us(peer.build_msg_data(ours, 2, HELLO).span()));
        CHECK(fixture.sessions.is_packet_for_us(peer.build_msg_data(ours, 1, OTHER).span()));
        CHECK(fixture.events.count_of(event_t::MESSAGE_RECEIVED) == 2u);
    }
    SUBCASE("a lost packet leaves a gap that does not affect the others") {
        CHECK(fixture.sessions.is_packet_for_us(peer.build_msg_data(ours, 5, HELLO).span()));
        for (uint32_t counter = 1; counter <= 4; counter++) {
            CHECK(fixture.sessions.is_packet_for_us(peer.build_msg_data(ours, counter, HELLO).span()));
        }
    }
    SUBCASE("the window is 64 counters wide") {
        REQUIRE(fixture.sessions.is_packet_for_us(peer.build_msg_data(ours, 100, HELLO).span()));

        CHECK_FALSE(fixture.sessions.is_packet_for_us(peer.build_msg_data(ours, 36, HELLO).span())); // 64 behind
        CHECK(fixture.sessions.is_packet_for_us(peer.build_msg_data(ours, 37, HELLO).span()));       // 63 behind
    }
}

TEST_CASE("a received message is confirmed with identical copies of one packet (spec 9)") {
    fake::reset_all();
    peer_t    peer(0x22);
    fixture_t fixture(helpers::make_identity(0x11));
    (void)establish_as_initiator(fixture, peer);
    const auto         ours = fixture.our_id();
    const raw_packet_t data = peer.build_msg_data(ours, 1, HELLO);

    REQUIRE(fixture.sessions.is_packet_for_us(data.span()));
    // Let every copy go out, whatever the gaps are
    for (uint32_t i = 0; i < 6; i++) {
        fixture_t::advance_time(5000);
    }

    const uint32_t acks = helpers::count_sent_with_frame_byte(0x31);
    REQUIRE(acks >= 1u);
    CHECK(acks <= bhop::config::NUM_OF_MESSAGE_ACK_PACKET_COPIES);

    // Find them: they are all the same bytes, and they decrypt to the tag of the data packet
    std::optional<raw_packet_t> first_ack;
    for (uint32_t i = 0; i < fixture_t::sent(); i++) {
        const auto packet = get_packet_from_span(fake::transport_t::sent_packet(i));
        if (packet.bytes[offset::FRAME_BYTE] != 0x31) {
            continue;
        }
        if (!first_ack.has_value()) {
            first_ack = packet;
        } else {
            CHECK(packet.size == first_ack->size);
            CHECK(std::memcmp(packet.bytes.data(), first_ack->bytes.data(), packet.size) == 0);
        }
    }
    REQUIRE(first_ack.has_value());
    CHECK(first_ack->size == 30u);

    const auto plain = peer.open(first_ack->span(), ours);
    REQUIRE(plain.has_value());
    REQUIRE(plain->size == 8u);
    CHECK(std::memcmp(plain->bytes.data(), tag_of(data).data(), 8) == 0);
}

TEST_CASE("a replayed message is not confirmed again") {
    fake::reset_all();
    peer_t    peer(0x22);
    fixture_t fixture(helpers::make_identity(0x11));
    (void)establish_as_initiator(fixture, peer);
    const raw_packet_t data = peer.build_msg_data(fixture.our_id(), 1, HELLO);
    REQUIRE(fixture.sessions.is_packet_for_us(data.span()));
    for (uint32_t i = 0; i < 6; i++) {
        fixture_t::advance_time(5000);
    }
    const uint32_t acks_before = helpers::count_sent_with_frame_byte(0x31);

    REQUIRE_FALSE(fixture.sessions.is_packet_for_us(data.span()));
    for (uint32_t i = 0; i < 6; i++) {
        fixture_t::advance_time(5000);
    }

    CHECK(helpers::count_sent_with_frame_byte(0x31) == acks_before);
}

// receiving confirmations

TEST_CASE("receiving a confirmation") {
    fake::reset_all();
    peer_t    peer(0x22);
    fixture_t fixture(helpers::make_identity(0x11));
    (void)establish_as_initiator(fixture, peer);
    const auto ours = fixture.our_id();

    REQUIRE(fixture.sessions.send(peer.node_id(), HELLO).has_value()); // message id 0
    const raw_packet_t first_packet = fixture_t::last_sent();

    SUBCASE("confirms the message and frees its slot") {
        const raw_packet_t ack = peer.build_ack(ours, 1, tag_of(first_packet));

        CHECK(fixture.sessions.is_packet_for_us(ack.span()));

        REQUIRE(fixture.events.count_of(event_t::MESSAGE_SENT) == 1u);
        CHECK(fixture.events.last_of(event_t::MESSAGE_SENT)->msg_id == 0u);
        CHECK(fixture.events.last_of(event_t::MESSAGE_SENT)->peer == peer.node_id());

        const auto next = fixture.sessions.send(peer.node_id(), HELLO);
        REQUIRE(next.has_value());
        CHECK(next.value() == 0u);
    }
    SUBCASE("it is matched to the message by tag") {
        REQUIRE(fixture.sessions.send(peer.node_id(), OTHER).has_value()); // message id 1
        const raw_packet_t second_packet = fixture_t::last_sent();

        CHECK(fixture.sessions.is_packet_for_us(peer.build_ack(ours, 1, tag_of(second_packet)).span()));

        REQUIRE(fixture.events.count_of(event_t::MESSAGE_SENT) == 1u);
        CHECK(fixture.events.last_of(event_t::MESSAGE_SENT)->msg_id == 1u);
    }
    SUBCASE("a copy of the same confirmation is ignored") {
        const raw_packet_t ack = peer.build_ack(ours, 1, tag_of(first_packet));
        REQUIRE(fixture.sessions.is_packet_for_us(ack.span()));

        CHECK_FALSE(fixture.sessions.is_packet_for_us(ack.span()));
        CHECK(fixture.events.count_of(event_t::MESSAGE_SENT) == 1u);
    }
    SUBCASE("a confirmation for a message we did not send does nothing") {
        const std::array<uint8_t, 8> unknown_tag = {0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE};

        (void)fixture.sessions.is_packet_for_us(peer.build_ack(ours, 1, unknown_tag).span());

        CHECK(fixture.events.count_of(event_t::MESSAGE_SENT) == 0u);
    }
    SUBCASE("a damaged confirmation does nothing") {
        raw_packet_t ack = peer.build_ack(ours, 1, tag_of(first_packet));
        ack.bytes[offset::CIPHERTEXT] ^= 0x01;

        CHECK_FALSE(fixture.sessions.is_packet_for_us(ack.span()));
        CHECK(fixture.events.count_of(event_t::MESSAGE_SENT) == 0u);
    }
    SUBCASE("a confirmed message never times out") {
        REQUIRE(fixture.sessions.is_packet_for_us(peer.build_ack(ours, 1, tag_of(first_packet)).span()));

        fixture_t::advance_time(bhop::config::MESSAGE_ACK_TIMEOUT_MS);

        CHECK(fixture.events.count_of(event_t::MESSAGE_SEND_FAILED) == 0u);
    }
}

// closing

TEST_CASE("close without a session") {
    fake::reset_all();
    peer_t    peer(0x22);
    fixture_t fixture(helpers::make_identity(0x11));

    CHECK(fixture.sessions.close(peer.node_id()) == err_t::ERR_SESSION_NOT_EXIST_WITH_PEER);
    CHECK(fixture.sent() == 0u);
}

TEST_CASE("close with a pending session") {
    fake::reset_all();
    peer_t    peer(0x22);
    fixture_t fixture(helpers::make_identity(0x11));
    REQUIRE(fixture.sessions.open(peer.node_id()) == err_t::ERR_OK);

    SUBCASE("a pending session cannot send a close packet, so it is refused") {
        CHECK(fixture.sessions.close(peer.node_id(), reason_t::CLOSED_BY_USER, false) == err_t::ERR_SESSION_PENDING);
        CHECK(fixture.events.count == 0u);
        CHECK(fixture.sessions.open(peer.node_id()) == err_t::ERR_SESSION_PENDING);
    }
    SUBCASE("forcing it drops the session without sending anything") {
        CHECK(fixture.sessions.close(peer.node_id(), reason_t::CLOSED_BY_USER, true) == err_t::ERR_OK);

        CHECK(fixture.sent() == 1u); // only our initiation
        REQUIRE(fixture.events.count_of(event_t::SESSION_FAILED_TO_OPEN) == 1u);
        CHECK(fixture.events.last_of(event_t::SESSION_FAILED_TO_OPEN)->peer == peer.node_id());
        CHECK(fixture.sessions.open(peer.node_id()) == err_t::ERR_OK);
    }
}

TEST_CASE("close of an established session") {
    fake::reset_all();
    peer_t    peer(0x22);
    fixture_t fixture(helpers::make_identity(0x11));
    (void)establish_as_initiator(fixture, peer);
    const auto     ours        = fixture.our_id();
    const uint32_t sent_before = fixture_t::sent();

    SUBCASE("sends a close packet with the reason encrypted (spec 5.5)") {
        REQUIRE(fixture.sessions.close(peer.node_id()) == err_t::ERR_OK);

        REQUIRE(fixture.sent() == sent_before + 1);
        const raw_packet_t packet = fixture_t::last_sent();
        CHECK(packet.size == 23u);
        CHECK(packet.bytes[offset::FRAME_BYTE] == 0x41);
        CHECK(helpers::read_u32(packet.span(), offset::COUNTER) == 1u);

        const auto plain = peer.open(packet.span(), ours);
        REQUIRE(plain.has_value());
        REQUIRE(plain->size == 1u);
        CHECK(plain->bytes[0] == 0);
    }
    SUBCASE("tells the application and erases the session") {
        REQUIRE(fixture.sessions.close(peer.node_id()) == err_t::ERR_OK);

        REQUIRE(fixture.events.count_of(event_t::SESSION_CLOSED) == 1u);
        CHECK(fixture.events.last_of(event_t::SESSION_CLOSED)->peer == peer.node_id());
        CHECK(fixture.events.last_of(event_t::SESSION_CLOSED)->reason == reason_t::CLOSED_BY_USER);

        // A new open starts a new handshake
        CHECK(fixture.sessions.open(peer.node_id()) == err_t::ERR_OK);
        CHECK(fixture_t::last_sent().bytes[offset::FRAME_BYTE] == 0x11);
    }
    SUBCASE("reports every message that was still waiting for a confirmation as failed") {
        REQUIRE(fixture.sessions.send(peer.node_id(), HELLO).has_value());
        REQUIRE(fixture.sessions.send(peer.node_id(), OTHER).has_value());

        REQUIRE(fixture.sessions.close(peer.node_id()) == err_t::ERR_OK);

        CHECK(fixture.events.count_of(event_t::MESSAGE_SEND_FAILED) == 2u);
        CHECK(has_msg_event(fixture.events, event_t::MESSAGE_SEND_FAILED, 0));
        CHECK(has_msg_event(fixture.events, event_t::MESSAGE_SEND_FAILED, 1));
    }
    SUBCASE("the close reason is passed on") {
        REQUIRE(fixture.sessions.close(peer.node_id(), reason_t::EVICTED_FOR_SPACE) == err_t::ERR_OK);

        const auto plain = peer.open(fixture_t::last_sent().span(), ours);
        REQUIRE(plain.has_value());
        CHECK(plain->bytes[0] == 2);
        CHECK(fixture.events.last_of(event_t::SESSION_CLOSED)->reason == reason_t::EVICTED_FOR_SPACE);
    }
}

TEST_CASE("close_all closes every session") {
    fake::reset_all();
    peer_t    peer_a(0x22);
    peer_t    peer_b(0x33);
    fixture_t fixture(helpers::make_identity(0x11));
    (void)establish_as_initiator(fixture, peer_a);
    REQUIRE(fixture.sessions.open(peer_b.node_id()) == err_t::ERR_OK); // stays pending

    fixture.sessions.close_all();

    CHECK(fixture.events.count_of(event_t::SESSION_CLOSED) == 1u);
    CHECK(fixture.events.count_of(event_t::SESSION_FAILED_TO_OPEN) == 1u);
    CHECK(fixture.sessions.close(peer_a.node_id()) == err_t::ERR_SESSION_NOT_EXIST_WITH_PEER);
    CHECK(fixture.sessions.close(peer_b.node_id()) == err_t::ERR_SESSION_NOT_EXIST_WITH_PEER);
}

// receiving a close packet

TEST_CASE("a close packet from the peer ends the session") {
    fake::reset_all();
    peer_t    peer(0x22);
    fixture_t fixture(helpers::make_identity(0x11));
    (void)establish_as_initiator(fixture, peer);
    const auto     ours        = fixture.our_id();
    const uint32_t sent_before = fixture_t::sent();

    SUBCASE("the application is told and the session is gone") {
        CHECK(fixture.sessions.is_packet_for_us(peer.build_close(ours, 1, 0).span()));

        REQUIRE(fixture.events.count_of(event_t::SESSION_CLOSED) == 1u);
        CHECK(fixture.events.last_of(event_t::SESSION_CLOSED)->peer == peer.node_id());
        CHECK(fixture.events.last_of(event_t::SESSION_CLOSED)->reason == reason_t::CLOSED_BY_USER);

        // A close is not confirmed
        CHECK(fixture.sent() == sent_before);

        // No session any more, so sending starts a handshake
        const auto result = fixture.sessions.send(peer.node_id(), HELLO);
        REQUIRE_FALSE(result.has_value());
        CHECK(result.error() == err_t::ERR_SESSION_PENDING);
        CHECK(fixture_t::last_sent().bytes[offset::FRAME_BYTE] == 0x11);
    }
    SUBCASE("messages that were waiting for a confirmation are reported failed") {
        REQUIRE(fixture.sessions.send(peer.node_id(), HELLO).has_value());

        REQUIRE(fixture.sessions.is_packet_for_us(peer.build_close(ours, 1, 0).span()));

        CHECK(has_msg_event(fixture.events, event_t::MESSAGE_SEND_FAILED, 0));
    }
    SUBCASE("a damaged close packet is ignored and the session stays") {
        raw_packet_t packet = peer.build_close(ours, 1, 0);
        packet.bytes[offset::CIPHERTEXT] ^= 0x01;

        CHECK_FALSE(fixture.sessions.is_packet_for_us(packet.span()));
        CHECK(fixture.events.count_of(event_t::SESSION_CLOSED) == 0u);
        CHECK(fixture.sessions.send(peer.node_id(), HELLO).has_value());
    }
}

TEST_CASE("reason codes in a close packet (spec 5.5)") {
    check_close_reason(0, reason_t::CLOSED_BY_USER);
    check_close_reason(1, reason_t::IDLE_TIMEOUT);
    check_close_reason(2, reason_t::EVICTED_FOR_SPACE);
    // Anything above 2 is treated as 3
    check_close_reason(3, reason_t::OTHER);
    check_close_reason(77, reason_t::OTHER);
}

// timeouts (spec 7.7)

TEST_CASE("a handshake that gets no answer fails after the handshake timeout") {
    fake::reset_all();
    peer_t    peer(0x22);
    fixture_t fixture(helpers::make_identity(0x11));
    REQUIRE(fixture.sessions.open(peer.node_id()) == err_t::ERR_OK);

    SUBCASE("nothing happens before the timeout") {
        fixture_t::advance_time(bhop::config::HANDSHAKE_TIMEOUT_MS - 1);

        CHECK(fixture.events.count_of(event_t::SESSION_FAILED_TO_OPEN) == 0u);
        CHECK(fixture.sessions.open(peer.node_id()) == err_t::ERR_SESSION_PENDING);
    }
    SUBCASE("at the timeout the application is told and the slot is free") {
        fixture_t::advance_time(bhop::config::HANDSHAKE_TIMEOUT_MS);

        REQUIRE(fixture.events.count_of(event_t::SESSION_FAILED_TO_OPEN) == 1u);
        CHECK(fixture.events.last_of(event_t::SESSION_FAILED_TO_OPEN)->peer == peer.node_id());
        CHECK(fixture.sessions.open(peer.node_id()) == err_t::ERR_OK);
    }
}

TEST_CASE("a message without a confirmation is reported failed and the session stays open") {
    fake::reset_all();
    peer_t    peer(0x22);
    fixture_t fixture(helpers::make_identity(0x11));
    (void)establish_as_initiator(fixture, peer);
    REQUIRE(fixture.sessions.send(peer.node_id(), HELLO).has_value()); // message id 0
    const raw_packet_t first_packet = fixture_t::last_sent();

    SUBCASE("not before the wait time is over") {
        fixture_t::advance_time(bhop::config::MESSAGE_ACK_TIMEOUT_MS - 1);

        CHECK(fixture.events.count_of(event_t::MESSAGE_SEND_FAILED) == 0u);
    }
    SUBCASE("after the wait time") {
        fixture_t::advance_time(bhop::config::MESSAGE_ACK_TIMEOUT_MS);

        REQUIRE(fixture.events.count_of(event_t::MESSAGE_SEND_FAILED) == 1u);
        CHECK(fixture.events.last_of(event_t::MESSAGE_SEND_FAILED)->msg_id == 0u);
        CHECK(fixture.events.last_of(event_t::MESSAGE_SEND_FAILED)->peer == peer.node_id());
        CHECK(fixture.events.count_of(event_t::SESSION_CLOSED) == 0u);

        // The slot is free and the session still works
        const auto again = fixture.sessions.send(peer.node_id(), HELLO);
        REQUIRE(again.has_value());
        CHECK(again.value() == 0u);

        // A confirmation that arrives late is dropped
        (void)fixture.sessions.is_packet_for_us(peer.build_ack(fixture.our_id(), 1, tag_of(first_packet)).span());
        CHECK(fixture.events.count_of(event_t::MESSAGE_SENT) == 0u);
    }
}

TEST_CASE("an idle session is closed after the idle timeout") {
    fake::reset_all();
    peer_t    peer(0x22);
    fixture_t fixture(helpers::make_identity(0x11));
    (void)establish_as_initiator(fixture, peer);
    const uint32_t sent_before = fixture_t::sent();

    fixture_t::advance_time(bhop::config::SESSION_IDLE_TIMEOUT_MS);

    REQUIRE(fixture.events.count_of(event_t::SESSION_CLOSED) == 1u);
    CHECK(fixture.events.last_of(event_t::SESSION_CLOSED)->peer == peer.node_id());
    CHECK(fixture.events.last_of(event_t::SESSION_CLOSED)->reason == reason_t::IDLE_TIMEOUT);

    // The peer is told too
    REQUIRE(fixture.sent() == sent_before + 1);
    CHECK(fixture_t::last_sent().bytes[offset::FRAME_BYTE] == 0x41);
    const auto plain = peer.open(fixture_t::last_sent().span(), fixture.our_id());
    REQUIRE(plain.has_value());
    CHECK(plain->bytes[0] == 1);
}

TEST_CASE("traffic keeps a session from going idle") {
    fake::reset_all();
    peer_t    peer(0x22);
    fixture_t fixture(helpers::make_identity(0x11));
    (void)establish_as_initiator(fixture, peer);

    fake::system_t::time_now_ms += bhop::config::SESSION_IDLE_TIMEOUT_MS - 1000;
    REQUIRE(fixture.sessions.is_packet_for_us(peer.build_msg_data(fixture.our_id(), 1, HELLO).span()));

    // More than an idle timeout since the handshake, less than one since the last packet
    fixture_t::advance_time(bhop::config::SESSION_IDLE_TIMEOUT_MS - 1000);

    CHECK(fixture.events.count_of(event_t::SESSION_CLOSED) == 0u);
}
