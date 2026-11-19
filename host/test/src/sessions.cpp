// Spec sections 5.2-5.6, 7, 8, 9: handshakes, key derivation, data, acks, close.
//
// These tests drive the node ONLY through its public API and the fake radio, and play the remote side with
// `peer_t` below, a small reference model written straight from the spec. They need active/session.hpp
// (open, send, process_packet) and contact lookup to be implemented, so they are compiled only with
//     -DBHOP_TEST_PENDING
// Until then every test here would just fail at its first REQUIRE.
#ifdef BHOP_TEST_PENDING

#include "doctest.h"
#include "test/fakes.hpp"

#include <set>
#include <span>
#include <array>
#include <vector>
#include <ranges>
#include <utility>
#include <cstring>
#include <cstddef>
#include <cstdint>
#include <variant>
#include <optional>
#include <algorithm>

namespace {

    using bhop::active::config_file_t;
    using bhop::active::contact_slot_t;
    using bhop::active::contacts_file_header_t;
    using bhop::active::event_t;
    using result_t = fake::types::error_t;

    namespace pk = bhop::packet;

    constexpr int      CONFIG_FILE   = static_cast<int>(fake::types::file_t::CONFIG);
    constexpr int      CONTACTS_FILE = static_cast<int>(fake::types::file_t::CONTACTS);
    constexpr uint32_t MAX_HOPS      = fake::cfg::MAX_HOPS_PER_PACKET;

    // Wire offsets (spec 5.1 - 5.3)
    constexpr std::size_t TYPE_OFFSET         = 9;
    constexpr std::size_t HEADER_SIZE         = fake::consts::HEADER_PACKET_SIZE;
    constexpr std::size_t TAG_SIZE            = 16;
    constexpr std::size_t TOTAL_CHUNKS_OFFSET = HEADER_SIZE + 16;
    constexpr std::size_t CHUNK_INDEX_OFFSET  = HEADER_SIZE + 17;
    constexpr std::size_t DATA_OVERHEAD       = HEADER_SIZE + fake::consts::DATA_PACKET_SIZE;      // 61
    constexpr std::size_t HANDSHAKE_SIZE      = HEADER_SIZE + fake::consts::HANDSHAKE_PACKET_SIZE; // 179
    constexpr std::size_t CLOSE_SIZE          = HEADER_SIZE + fake::consts::CLOSE_PACKET_SIZE;     // 60

    constexpr uint8_t TAG_DATA  = 0xAB;
    constexpr uint8_t TAG_ACK   = 0xCD;
    constexpr uint8_t TAG_CLOSE = 0xEF;

    fake::vec_bytes_t little_endian(uint64_t value, std::size_t byte_count) {
        fake::vec_bytes_t out;
        for (const auto idx : std::views::iota(0uz, byte_count)) {
            out.push_back(static_cast<uint8_t>(value >> (8 * idx)));
        }
        return out;
    }

    // Bytes [offset, offset + length) of a packet
    fake::vec_bytes_t slice(const fake::vec_bytes_t& packet, std::size_t offset, std::size_t length) {
        const auto first = packet.begin() + static_cast<std::ptrdiff_t>(offset);
        return {first, first + static_cast<std::ptrdiff_t>(length)};
    }

    struct keys_t {
        fake::types::aes_key_t   key{};
        fake::types::aes_nonce_t iv{};
    };

    // Spec 7.3 nonce: IV xor (7 zero bytes, type tag, 4 byte little endian counter)
    fake::types::aes_nonce_t nonce_of(const fake::types::aes_nonce_t& iv, uint8_t type_tag, uint32_t counter) {
        auto nonce = iv;
        nonce[7] ^= type_tag;
        for (const auto idx : std::views::iota(0uz, 4uz)) {
            nonce[8 + idx] ^= static_cast<uint8_t>(counter >> (8 * idx));
        }
        return nonce;
    }

    // Spec 5.6 associated data
    fake::vec_bytes_t aad_data(const fake::vec_bytes_t& packet, uint8_t total_chunks) {
        auto aad = slice(packet, TYPE_OFFSET, HEADER_SIZE - TYPE_OFFSET); // type/version, reserved, sender, target
        aad.push_back(total_chunks);
        return aad;
    }
    fake::vec_bytes_t aad_close(const fake::vec_bytes_t& packet) {
        return slice(packet, TYPE_OFFSET, HEADER_SIZE - TYPE_OFFSET);
    }
    fake::vec_bytes_t aad_ack(const fake::vec_bytes_t& packet, const fake::types::aes_auth_tag_t& data_tag) {
        auto aad = slice(packet, TYPE_OFFSET, HEADER_SIZE - TYPE_OFFSET);
        fake::append(aad, data_tag);
        return aad;
    }

    struct peer_t {
        fake::types::ed25519_seed_t seed{};
        fake::types::ed25519_key_t  pub_key{};
        fake::types::node_id_t      node_id{};
        fake::types::x25519_key_t   ephemeral_pub{};
        fake::types::x25519_key_t   ephemeral_priv{};
        keys_t                      send_keys{};
        keys_t                      recv_keys{};
        uint32_t                    data_counter = 0;
        uint32_t                    ack_counter  = 0;

        explicit peer_t(uint8_t fill) {
            seed.fill(fill);
            fake::ed25519_t::get_pub_key_from_seed(seed, pub_key);
            node_id = fake::node_id_from_pub(pub_key);
        }

        void new_ephemeral() {
            fake::x25519_t::generate_keys(ephemeral_pub, ephemeral_priv);
        }

        // Spec 5.2: signature covers type/version, reserved, sender, target, counter, ephemeral key
        fake::vec_bytes_t handshake(bool                          initiator,
                                    const fake::types::node_id_t& target,
                                    uint64_t                      handshake_counter,
                                    fake::build_opts_t            opts = {}) {
            new_ephemeral();
            return handshake_with(initiator, target, handshake_counter, opts, ephemeral_pub);
        }

        fake::vec_bytes_t handshake_with(bool                             initiator,
                                         const fake::types::node_id_t&    target,
                                         uint64_t                         handshake_counter,
                                         fake::build_opts_t               opts,
                                         const fake::types::x25519_key_t& announced_pub) {
            opts.sender = node_id;
            opts.target = target;
            const uint8_t packet_type =
                fake::type_byte(initiator ? fake::type_t::HANDSHAKE_INITIATE : fake::type_t::HANDSHAKE_RESPOND);

            fake::vec_bytes_t signed_data;
            signed_data.push_back(static_cast<uint8_t>((packet_type << 4) | opts.version));
            signed_data.push_back(opts.reserved_byte);
            fake::append(signed_data, node_id);
            fake::append(signed_data, target);
            fake::append(signed_data, little_endian(handshake_counter, 8));
            fake::append(signed_data, announced_pub);

            fake::types::ed25519_signature_t signature{};
            fake::ed25519_t::generate_signature(seed, signed_data, signature);

            fake::vec_bytes_t payload;
            fake::append(payload, little_endian(handshake_counter, 8));
            fake::append(payload, announced_pub);
            fake::append(payload, signature.R);
            fake::append(payload, signature.S);
            fake::append(payload, pub_key);
            return fake::build_packet(packet_type, payload, opts);
        }

        // Spec 7.3: derive both directions, from the point of view of `i_am_initiator`
        void derive(bool                             i_am_initiator,
                    const fake::types::node_id_t&    initiator_id,
                    const fake::types::node_id_t&    responder_id,
                    uint64_t                         initiator_counter,
                    uint64_t                         responder_counter,
                    const fake::types::x25519_key_t& initiator_pub,
                    const fake::types::x25519_key_t& responder_pub,
                    const fake::types::x25519_key_t& peer_pub) {
            fake::types::x25519_key_t shared{};
            REQUIRE(fake::x25519_t::get_shared_secret(peer_pub, ephemeral_priv, shared));

            auto salt = little_endian(initiator_counter, 8);
            fake::append(salt, little_endian(responder_counter, 8));
            fake::vec_bytes_t info;
            fake::append(info, initiator_id);
            fake::append(info, responder_id);
            fake::append(info, initiator_pub);
            fake::append(info, responder_pub);
            const auto okm = fake::hkdf_sha256(
                salt, info, fake::vec_bytes_t(shared.begin(), shared.end()), fake::consts::HKDF_OUTPUT_LEN_BYTES);

            keys_t initiator_to_responder;
            keys_t responder_to_initiator;
            auto   cursor = okm.begin();
            std::ranges::copy_n(cursor, initiator_to_responder.key.size(), initiator_to_responder.key.begin());
            cursor += static_cast<std::ptrdiff_t>(initiator_to_responder.key.size());
            std::ranges::copy_n(cursor, initiator_to_responder.iv.size(), initiator_to_responder.iv.begin());
            cursor += static_cast<std::ptrdiff_t>(initiator_to_responder.iv.size());
            std::ranges::copy_n(cursor, responder_to_initiator.key.size(), responder_to_initiator.key.begin());
            cursor += static_cast<std::ptrdiff_t>(responder_to_initiator.key.size());
            std::ranges::copy_n(cursor, responder_to_initiator.iv.size(), responder_to_initiator.iv.begin());

            send_keys    = i_am_initiator ? initiator_to_responder : responder_to_initiator;
            recv_keys    = i_am_initiator ? responder_to_initiator : initiator_to_responder;
            data_counter = 0;
            ack_counter  = 0;
        }

        // Spec 5.3 / 8: one message, encrypted once, split into chunks of (MTU - 61)
        std::vector<fake::vec_bytes_t> data_message(const fake::types::node_id_t& target,
                                                    const fake::vec_bytes_t&      plain,
                                                    fake::build_opts_t            opts = {}) {
            opts.sender                    = node_id;
            opts.target                    = target;
            const std::size_t chunk_size   = fake::cfg::MAX_PACKET_SIZE - DATA_OVERHEAD;
            const std::size_t total_chunks = (plain.size() + chunk_size - 1) / chunk_size;

            // the AAD only needs the header fields, which do not depend on the payload
            const auto        prototype = fake::build_packet(fake::type_byte(fake::type_t::MESSAGE_DATA),
                                                             fake::payload_of_size(fake::consts::DATA_PACKET_SIZE + 1),
                                                             opts);
            fake::vec_bytes_t cipher(plain.size());
            fake::types::aes_auth_tag_t tag{};
            fake::aes_t::encrypt(send_keys.key,
                                 nonce_of(send_keys.iv, TAG_DATA, data_counter++),
                                 aad_data(prototype, static_cast<uint8_t>(total_chunks)),
                                 tag,
                                 plain,
                                 cipher);

            std::vector<fake::vec_bytes_t> chunks;
            for (const auto idx : std::views::iota(0uz, total_chunks)) {
                fake::vec_bytes_t payload;
                fake::append(payload, tag);
                payload.push_back(static_cast<uint8_t>(total_chunks));
                payload.push_back(static_cast<uint8_t>(idx));
                const std::size_t offset = idx * chunk_size;
                const std::size_t length = std::min(chunk_size, plain.size() - offset);
                fake::append(payload, slice(cipher, offset, length));
                chunks.push_back(fake::build_packet(fake::type_byte(fake::type_t::MESSAGE_DATA), payload, opts));
            }
            return chunks;
        }

        // Spec 5.4: ack carries 0xA5, sealed with the ack counter and the confirmed message's tag in the AAD
        fake::vec_bytes_t ack(const fake::types::node_id_t&      target,
                              const fake::types::aes_auth_tag_t& data_tag,
                              fake::build_opts_t                 opts = {}) {
            opts.sender          = node_id;
            opts.target          = target;
            const auto prototype = fake::build_packet(fake::type_byte(fake::type_t::MESSAGE_ACK),
                                                      fake::payload_of_size(fake::consts::MESSAGE_ACK_PACKET_SIZE),
                                                      opts);
            const fake::vec_bytes_t     plain = {fake::consts::BRIDGEHOP_CONSTANT};
            fake::vec_bytes_t           cipher(1);
            fake::types::aes_auth_tag_t tag{};
            fake::aes_t::encrypt(send_keys.key,
                                 nonce_of(send_keys.iv, TAG_ACK, ack_counter++),
                                 aad_ack(prototype, data_tag),
                                 tag,
                                 plain,
                                 cipher);
            fake::vec_bytes_t payload;
            fake::append(payload, tag);
            payload.push_back(cipher[0]);
            return fake::build_packet(fake::type_byte(fake::type_t::MESSAGE_ACK), payload, opts);
        }

        // Spec 5.5 / 7.5: close always uses tag 0xEF and counter 0
        fake::vec_bytes_t close(const fake::types::node_id_t& target, uint8_t reason, fake::build_opts_t opts = {}) {
            opts.sender          = node_id;
            opts.target          = target;
            const auto prototype = fake::build_packet(
                fake::type_byte(fake::type_t::CLOSE), fake::payload_of_size(fake::consts::CLOSE_PACKET_SIZE), opts);
            const fake::vec_bytes_t     plain = {reason};
            fake::vec_bytes_t           cipher(1);
            fake::types::aes_auth_tag_t tag{};
            fake::aes_t::encrypt(
                send_keys.key, nonce_of(send_keys.iv, TAG_CLOSE, 0), aad_close(prototype), tag, plain, cipher);
            fake::vec_bytes_t payload;
            fake::append(payload, tag);
            payload.push_back(cipher[0]);
            return fake::build_packet(fake::type_byte(fake::type_t::CLOSE), payload, opts);
        }
    };

    pk::handshake_t parse_handshake(const fake::vec_bytes_t& packet) {
        pk::handshake_t handshake{};
        // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-pointer-arithmetic)
        std::memcpy(&handshake, packet.data() + HEADER_SIZE, sizeof(handshake));
        return handshake;
    }

    // The bytes the sender's signature must cover (spec 5.2)
    fake::vec_bytes_t signed_bytes_of(const fake::vec_bytes_t& packet) {
        const auto handshake   = parse_handshake(packet);
        auto       signed_data = slice(packet, TYPE_OFFSET, HEADER_SIZE - TYPE_OFFSET);
        fake::append(signed_data, little_endian(handshake.counter, 8));
        fake::append(signed_data, handshake.x25519_pub_key);
        return signed_data;
    }

    fake::types::aes_auth_tag_t tag_of(const fake::vec_bytes_t& packet) {
        fake::types::aes_auth_tag_t tag{};
        std::ranges::copy_n(packet.begin() + static_cast<std::ptrdiff_t>(HEADER_SIZE), tag.size(), tag.begin());
        return tag;
    }

    struct rig_t {
        fake::env_t            environment;
        fake::event_reset_t    event_reset;
        fake::active_node_t    node;
        peer_t                 peer;
        fake::types::node_id_t our_id{};

        explicit rig_t(uint8_t peer_seed = 0x77) : peer(peer_seed) {
            fake::rng_t::push_bytes(fake::vec_bytes_t(32, 0x42));
            REQUIRE(node.init(fake::make_active_cfg(0, true)) == result_t::ERR_OK);
            our_id = node.get_our_node_id().value();
            REQUIRE(node.add_contact(peer.node_id) == result_t::ERR_OK);
        }
        static fake::world_t& node_world() {
            return fake::world(0);
        }
        static const std::vector<fake::event_rec_t>& events() {
            return fake::default_event_log().records;
        }
        static void rx(fake::vec_bytes_t packet) {
            node_world().inject(std::move(packet));
        }
        // Fires timers; transmissions just accumulate in node_world().sent
        static void run(uint32_t time_ms) {
            fake::network_t::advance(time_ms);
        }

        static std::optional<uint64_t> contact_counter(const fake::types::node_id_t& contact) {
            const auto& contents = node_world().files[CONTACTS_FILE];
            for (const auto slot_index : std::views::iota(0U, fake::cfg::MAX_CONTACTS)) {
                if (((contents[slot_index / 8] >> (slot_index % 8)) & 1) == 0) {
                    continue;
                }
                contact_slot_t slot{};
                // NOLINTNEXTLINE(cppcoreguidelines-pro-bounds-pointer-arithmetic)
                std::memcpy(&slot,
                            contents.data() + sizeof(contacts_file_header_t) + (slot_index * sizeof(slot)),
                            sizeof(slot));
                if (slot.node_id == contact) {
                    return slot.handshake_counter;
                }
            }
            return std::nullopt;
        }
        static uint64_t my_counter() {
            config_file_t config{};
            std::memcpy(&config, node_world().files[CONFIG_FILE].data(), sizeof(config));
            return config.handshake_counter;
        }
        static std::vector<fake::vec_bytes_t> sent_of_type(fake::type_t packet_type) {
            std::vector<fake::vec_bytes_t> matching;
            for (const auto& sent : node_world().sent) {
                if ((sent[TYPE_OFFSET] >> 4) == fake::type_byte(packet_type)) {
                    matching.push_back(sent);
                }
            }
            return matching;
        }
        static std::size_t count_events(event_t event) {
            return static_cast<std::size_t>(std::ranges::count(events(), event, &fake::event_rec_t::event));
        }

        // Run the full initiator handshake with the peer playing the responder. Returns the node's initiator packet.
        fake::vec_bytes_t establish_as_initiator() {
            REQUIRE(node.open(peer.node_id) == result_t::ERR_OK);
            const auto         initiate_packet   = sent_of_type(fake::type_t::HANDSHAKE_INITIATE).at(0);
            const auto         initiate          = parse_handshake(initiate_packet);
            constexpr uint64_t RESPONDER_COUNTER = 5;
            const auto         reply             = peer.handshake(false, our_id, RESPONDER_COUNTER);
            peer.derive(false,
                        our_id,
                        peer.node_id,
                        initiate.counter,
                        RESPONDER_COUNTER,
                        initiate.x25519_pub_key,
                        peer.ephemeral_pub,
                        initiate.x25519_pub_key);
            rx(reply);
            return initiate_packet;
        }
    };

    // Find a peer seed whose node ID is lower (or higher) than ours
    uint8_t seed_with_id_relation(const fake::types::node_id_t& our_id, bool peer_is_lower) {
        for (const auto seed_fill : std::views::iota(1, 250)) {
            const peer_t candidate(static_cast<uint8_t>(seed_fill));
            if ((candidate.node_id < our_id) == peer_is_lower && candidate.node_id != our_id) {
                return static_cast<uint8_t>(seed_fill);
            }
        }
        return 0;
    }

} // namespace

// model self check (runs against the fakes only)
TEST_CASE("session model: two peers following the spec derive matching, crossed keys") {
    [[maybe_unused]] const fake::env_t environment;
    peer_t                             first(1);
    peer_t                             second(2);
    first.new_ephemeral();
    second.new_ephemeral();
    first.derive(
        true, first.node_id, second.node_id, 3, 4, first.ephemeral_pub, second.ephemeral_pub, second.ephemeral_pub);
    second.derive(
        false, first.node_id, second.node_id, 3, 4, first.ephemeral_pub, second.ephemeral_pub, first.ephemeral_pub);
    CHECK(first.send_keys.key == second.recv_keys.key);
    CHECK(first.send_keys.iv == second.recv_keys.iv);
    CHECK(second.send_keys.key == first.recv_keys.key);
    CHECK(first.send_keys.key != first.recv_keys.key);
}

// initiator: spec 7.2 steps 1-2
TEST_CASE("session spec 7.2: open sends exactly one signed initiator handshake addressed to the peer") {
    rig_t rig;
    REQUIRE(rig.node.open(rig.peer.node_id) == result_t::ERR_OK);
    REQUIRE(rig_t::node_world().sent.size() == 1U);
    const auto& packet = rig_t::node_world().sent[0];
    CHECK(packet.size() == HANDSHAKE_SIZE);
    CHECK(packet[TYPE_OFFSET] == 0x11); // type 1, version 1
    CHECK(packet[10] == 0);
    CHECK(fake::hop_of(packet) == MAX_HOPS);
    CHECK((packet[0] >> 4) == 0);
    CHECK(slice(packet, 11, 16) == fake::vec_bytes_t(rig.our_id.begin(), rig.our_id.end()));
    CHECK(slice(packet, 27, 16) == fake::vec_bytes_t(rig.peer.node_id.begin(), rig.peer.node_id.end()));
    CHECK(fake::id_matches(packet));

    const auto handshake = parse_handshake(packet);
    CHECK(handshake.counter == 1U); // saved counter increased from 0
    CHECK(fake::node_id_from_pub(handshake.ed25519_pub_key) == rig.our_id);
    CHECK(fake::ed25519_t::verify_signature(
        handshake.ed25519_pub_key, signed_bytes_of(packet), handshake.ed25519_signature));
}

TEST_CASE("session spec 7.2: the handshake counter is saved and strictly increases with every handshake") {
    rig_t rig;
    REQUIRE(rig.node.open(rig.peer.node_id) == result_t::ERR_OK);
    CHECK(rig_t::my_counter() == 1U);
    rig_t::run(fake::cfg::HANDSHAKE_TIMEOUT_MS + 1000); // fails, session gone
    REQUIRE(rig.node.open(rig.peer.node_id) == result_t::ERR_OK);
    CHECK(rig_t::my_counter() == 2U);
    CHECK(parse_handshake(rig_t::sent_of_type(fake::type_t::HANDSHAKE_INITIATE).at(1)).counter == 2U);
}

TEST_CASE("session spec 7.2: a new ephemeral key is made for every handshake") {
    rig_t rig;
    REQUIRE(rig.node.open(rig.peer.node_id) == result_t::ERR_OK);
    rig_t::run(fake::cfg::HANDSHAKE_TIMEOUT_MS + 1000);
    REQUIRE(rig.node.open(rig.peer.node_id) == result_t::ERR_OK);
    const auto first  = parse_handshake(rig_t::sent_of_type(fake::type_t::HANDSHAKE_INITIATE).at(0));
    const auto second = parse_handshake(rig_t::sent_of_type(fake::type_t::HANDSHAKE_INITIATE).at(1));
    CHECK(first.x25519_pub_key != second.x25519_pub_key);
}

TEST_CASE("session spec 7.1: a second open towards the same peer is refused and sends nothing") {
    rig_t rig;
    REQUIRE(rig.node.open(rig.peer.node_id) == result_t::ERR_OK);
    CHECK(rig.node.open(rig.peer.node_id) == result_t::ERR_SESSION_ALREADY_EXIST_WITH_PEER);
    CHECK(rig_t::node_world().sent.size() == 1U);
}

TEST_CASE("session spec 6: a packet this node transmitted is cached, so hearing it back is not a new packet") {
    rig_t rig;
    REQUIRE(rig.node.open(rig.peer.node_id) == result_t::ERR_OK);
    const auto pending_before = rig_t::node_world().pending();
    rig_t::rx(rig_t::node_world().sent[0]);
    CHECK(rig_t::node_world().pending() == pending_before);
    CHECK(rig.node.get_debug_counter().value() >= 1U);
}

TEST_CASE("session spec 7.7: a handshake that is not answered within 60 s fails and the session is dropped") {
    rig_t rig;
    REQUIRE(rig.node.open(rig.peer.node_id) == result_t::ERR_OK);
    rig_t::run(fake::cfg::HANDSHAKE_TIMEOUT_MS - 1000);
    CHECK(rig_t::count_events(event_t::SESSION_FAILED_TO_OPEN) == 0U);
    rig_t::run(2000);
    CHECK(rig_t::count_events(event_t::SESSION_FAILED_TO_OPEN) == 1U);
    CHECK(rig.node.open(rig.peer.node_id) == result_t::ERR_OK); // slot is free again
}

// initiator: step 4
TEST_CASE("session spec 7.2: a valid responder handshake establishes the session") {
    rig_t rig;
    rig.establish_as_initiator();
    CHECK(rig_t::count_events(event_t::SESSION_OPENED) == 1U);
    CHECK(rig.node.open(rig.peer.node_id) == result_t::ERR_SESSION_ALREADY_EXIST_WITH_PEER);
}

TEST_CASE("session spec 7.2: a responder handshake from a peer with no pending handshake is dropped") {
    rig_t rig;
    rig_t::rx(rig.peer.handshake(false, rig.our_id, 1));
    CHECK(rig_t::count_events(event_t::SESSION_OPENED) == 0U);
    CHECK(rig_t::node_world().sent.empty());
}

TEST_CASE("session spec 7.2: a responder handshake with a bad signature does not establish the session") {
    rig_t rig;
    REQUIRE(rig.node.open(rig.peer.node_id) == result_t::ERR_OK);
    auto bad = rig.peer.handshake(false, rig.our_id, 5);
    bad[HEADER_SIZE + offsetof(pk::handshake_t, ed25519_signature)] ^= 0x01; // signature R
    fake::fix_packet_id(bad);
    rig_t::rx(bad);
    CHECK(rig_t::count_events(event_t::SESSION_OPENED) == 0U);
}

TEST_CASE("session spec 5.2: a responder handshake cannot be replayed as an initiator handshake, and vice versa") {
    rig_t rig;
    auto  responder_handshake = rig.peer.handshake(false, rig.our_id, 9);
    // relabel the role
    responder_handshake[TYPE_OFFSET] =
        static_cast<uint8_t>((fake::type_byte(fake::type_t::HANDSHAKE_INITIATE) << 4) | 1);
    fake::fix_packet_id(responder_handshake);
    rig_t::rx(responder_handshake);
    CHECK(rig_t::sent_of_type(fake::type_t::HANDSHAKE_RESPOND).empty()); // signature covered the type byte, so it fails
    CHECK(rig_t::my_counter() == 0U);
}

// responder: spec 7.2 steps 3, checks 1-4
TEST_CASE(
    "session spec 7.2: a valid initiator handshake from a contact is answered with a signed responder handshake") {
    rig_t rig;
    rig_t::rx(rig.peer.handshake(true, rig.our_id, 4));
    const auto replies = rig_t::sent_of_type(fake::type_t::HANDSHAKE_RESPOND);
    REQUIRE(replies.size() == 1U);
    const auto& packet = replies[0];
    CHECK(packet.size() == HANDSHAKE_SIZE);
    CHECK(packet[TYPE_OFFSET] == 0x21);
    CHECK(slice(packet, 11, 16) == fake::vec_bytes_t(rig.our_id.begin(), rig.our_id.end()));
    CHECK(slice(packet, 27, 16) == fake::vec_bytes_t(rig.peer.node_id.begin(), rig.peer.node_id.end()));
    CHECK(fake::id_matches(packet));

    const auto handshake = parse_handshake(packet);
    CHECK(handshake.counter > 0U);
    CHECK(fake::node_id_from_pub(handshake.ed25519_pub_key) == rig.our_id);
    CHECK(fake::ed25519_t::verify_signature(
        handshake.ed25519_pub_key, signed_bytes_of(packet), handshake.ed25519_signature));
    CHECK(rig_t::my_counter() == handshake.counter); // responder also increases and saves its own counter
}

TEST_CASE("session spec 7.2: the peer's handshake counter is saved only after every check passes") {
    rig_t rig;
    CHECK(rig_t::contact_counter(rig.peer.node_id) == 0U);
    rig_t::rx(rig.peer.handshake(true, rig.our_id, 4));
    CHECK(rig_t::contact_counter(rig.peer.node_id) == 4U);
}

TEST_CASE("session spec 7.2: a handshake counter that is not higher than the saved one is dropped") {
    rig_t rig;
    rig_t::rx(rig.peer.handshake(true, rig.our_id, 10));
    const auto sent_before = rig_t::node_world().sent.size();
    for (const uint64_t stale_counter : {uint64_t{10}, uint64_t{9}, uint64_t{1}, uint64_t{0}}) {
        fake::build_opts_t opts;
        opts.reserved_byte = static_cast<uint8_t>(stale_counter + 1); // vary the packet so it is not a cache duplicate
        rig_t::rx(rig.peer.handshake(true, rig.our_id, stale_counter, opts));
    }
    CHECK(rig_t::node_world().sent.size() == sent_before);
    CHECK(rig_t::contact_counter(rig.peer.node_id) == 10U);
}

TEST_CASE("session spec 7.2: a handshake whose public key does not hash to the sender ID is dropped") {
    rig_t  rig;
    peer_t liar(0x31);
    auto   packet = liar.handshake(true, rig.our_id, 3);
    std::ranges::copy(rig.peer.node_id, packet.begin() + 11); // claim to be the contact
    fake::fix_packet_id(packet);
    rig_t::rx(packet);
    CHECK(rig_t::sent_of_type(fake::type_t::HANDSHAKE_RESPOND).empty());
    CHECK(rig_t::contact_counter(rig.peer.node_id) == 0U);
}

TEST_CASE("session spec 7.2: a handshake with an invalid signature is dropped and the counter is left alone") {
    rig_t rig;
    auto  packet = rig.peer.handshake(true, rig.our_id, 3);
    packet[HEADER_SIZE + offsetof(pk::handshake_t, ed25519_signature) + 32] ^= 0x01; // signature S
    fake::fix_packet_id(packet);
    rig_t::rx(packet);
    CHECK(rig_t::sent_of_type(fake::type_t::HANDSHAKE_RESPOND).empty());
    CHECK(rig_t::contact_counter(rig.peer.node_id) == 0U);
}

TEST_CASE("session spec 4: a handshake from an ID that is not a contact is ignored") {
    rig_t  rig;
    peer_t stranger(0x55);
    rig_t::rx(stranger.handshake(true, rig.our_id, 3));
    CHECK(rig_t::node_world().sent.empty());
}

TEST_CASE("session spec 6: a handshake addressed to somebody else is relayed, not answered") {
    rig_t rig;
    rig_t::rx(rig.peer.handshake(true, fake::id_of(0x99), 3));
    rig_t::node_world().fire_all();
    CHECK(rig_t::sent_of_type(fake::type_t::HANDSHAKE_RESPOND).empty());
    CHECK(rig_t::sent_of_type(fake::type_t::HANDSHAKE_INITIATE).size() == 1U); // the relayed copy
}

TEST_CASE("session spec 6.1: replaying an old initiator handshake byte for byte does nothing") {
    rig_t      rig;
    const auto handshake = rig.peer.handshake(true, rig.our_id, 3);
    rig_t::rx(handshake);
    const auto sent_before = rig_t::node_world().sent.size();
    rig_t::rx(handshake);
    CHECK(rig_t::node_world().sent.size() == sent_before);
}

TEST_CASE("session spec 7.1: the responder session is pending until the first data packet, the handshake times out "
          "after 60 s") {
    rig_t rig;
    rig_t::rx(rig.peer.handshake(true, rig.our_id, 4));
    rig_t::run(fake::cfg::HANDSHAKE_TIMEOUT_MS + 1000);
    CHECK(rig.node.open(rig.peer.node_id) == result_t::ERR_OK); // the tentative session was dropped
}

// simultaneous handshakes: spec 7.6
TEST_CASE("session spec 7.6: with a lower ID I stay the initiator and ignore the competing initiation") {
    [[maybe_unused]] const fake::env_t outer_environment;
    fake::types::node_id_t             our_id{};
    {
        const rig_t probe;
        our_id = probe.our_id;
    }
    const uint8_t seed_fill = seed_with_id_relation(our_id, /*peer is higher*/ false);
    REQUIRE(seed_fill != 0);
    rig_t rig(seed_fill); // peer ID is higher than mine, so I am lower
    REQUIRE(rig.node.open(rig.peer.node_id) == result_t::ERR_OK);
    rig_t::rx(rig.peer.handshake(true, rig.our_id, 8));
    CHECK(rig_t::sent_of_type(fake::type_t::HANDSHAKE_RESPOND).empty());
}

TEST_CASE("session spec 7.6: with a higher ID I drop my pending handshake and answer theirs") {
    [[maybe_unused]] const fake::env_t outer_environment;
    fake::types::node_id_t             our_id{};
    {
        const rig_t probe;
        our_id = probe.our_id;
    }
    const uint8_t seed_fill = seed_with_id_relation(our_id, /*peer is lower*/ true);
    REQUIRE(seed_fill != 0);
    rig_t rig(seed_fill);
    REQUIRE(rig.node.open(rig.peer.node_id) == result_t::ERR_OK);
    rig_t::rx(rig.peer.handshake(true, rig.our_id, 8));
    CHECK(rig_t::sent_of_type(fake::type_t::HANDSHAKE_RESPOND).size() == 1U);
}

// sending: spec 7.3, 8
TEST_CASE("session spec 7.3: send encrypts once with the initiator to responder key, the data type tag and counter 0") {
    rig_t rig;
    rig.establish_as_initiator();
    const fake::vec_bytes_t message = fake::payload_of_size(100);
    fake::aes_t::calls.clear();
    REQUIRE(rig.node.send(rig.peer.node_id, message) == result_t::ERR_OK);
    REQUIRE(!fake::aes_t::calls.empty());
    const auto& call = fake::aes_t::calls.front();
    CHECK(call.encrypt);
    CHECK(call.key == rig.peer.recv_keys.key); // my send key is the peer's receive key
    CHECK(call.nonce == nonce_of(rig.peer.recv_keys.iv, TAG_DATA, 0));
    CHECK(call.plain == message);
    CHECK(fake::aes_t::calls.size() == 1U); // one encryption per message, however many chunks
}

TEST_CASE("session spec 8: a message is split into chunks of MTU-61 bytes, only the last may be shorter") {
    rig_t rig;
    rig.establish_as_initiator();
    rig_t::node_world().sent.clear();
    REQUIRE(rig.node.send(rig.peer.node_id, fake::payload_of_size(500)) == result_t::ERR_OK);
    rig_t::run(2000);
    const auto data = rig_t::sent_of_type(fake::type_t::MESSAGE_DATA);
    REQUIRE(data.size() == 3U); // 194 + 194 + 112

    const std::size_t chunk_size = fake::cfg::MAX_DATA_SIZE_PER_PACKET;
    CHECK(data[0].size() == DATA_OVERHEAD + chunk_size);
    CHECK(data[1].size() == DATA_OVERHEAD + chunk_size);
    CHECK(data[2].size() == DATA_OVERHEAD + (500 - (2 * chunk_size)));
    for (const auto idx : std::views::iota(0uz, data.size())) {
        CHECK(data[idx][TOTAL_CHUNKS_OFFSET] == 3); // total chunks
        // chunk index (order of arrival may differ, index is what matters)
        CHECK(data[idx][CHUNK_INDEX_OFFSET] == static_cast<uint8_t>(idx));
        CHECK(tag_of(data[idx]) == tag_of(data[0])); // same tag everywhere
        CHECK(fake::id_matches(data[idx]));
        CHECK(fake::hop_of(data[idx]) == MAX_HOPS);
    }
}

TEST_CASE("session spec 8: the peer can open what was sent, with the AAD ordered per spec 5.6") {
    rig_t rig;
    rig.establish_as_initiator();
    rig_t::node_world().sent.clear();
    const fake::vec_bytes_t message = fake::payload_of_size(300);
    REQUIRE(rig.node.send(rig.peer.node_id, message) == result_t::ERR_OK);
    rig_t::run(2000);
    auto data = rig_t::sent_of_type(fake::type_t::MESSAGE_DATA);
    REQUIRE(data.size() == 2U);
    std::ranges::sort(data, {}, [](const fake::vec_bytes_t& packet) {
        return packet[CHUNK_INDEX_OFFSET];
    });

    fake::vec_bytes_t cipher;
    for (const auto& chunk : data) {
        cipher.insert(cipher.end(), chunk.begin() + static_cast<std::ptrdiff_t>(DATA_OVERHEAD), chunk.end());
    }
    fake::vec_bytes_t decrypted(cipher.size());
    CHECK(fake::aes_t::decrypt(rig.peer.recv_keys.key,
                               nonce_of(rig.peer.recv_keys.iv, TAG_DATA, 0),
                               aad_data(data[0], 2),
                               tag_of(data[0]),
                               decrypted,
                               cipher));
    CHECK(decrypted == message);
}

TEST_CASE("session spec 8: empty and oversized messages are refused") {
    rig_t rig;
    rig.establish_as_initiator();
    CHECK(rig.node.send(rig.peer.node_id, std::span<const uint8_t>{}) == result_t::ERR_INVALID_SIZE);
    const fake::vec_bytes_t oversized(fake::cfg::MAX_MESSAGE_SIZE_BYTES + 1, 1);
    CHECK(rig.node.send(rig.peer.node_id, oversized) == result_t::ERR_INVALID_SIZE);
    const fake::vec_bytes_t largest(fake::cfg::MAX_MESSAGE_SIZE_BYTES, 1);
    CHECK(rig.node.send(rig.peer.node_id, largest) == result_t::ERR_OK);
}

TEST_CASE("session spec 8: only one message per direction may wait for confirmation") {
    rig_t rig;
    rig.establish_as_initiator();
    REQUIRE(rig.node.send(rig.peer.node_id, fake::payload_of_size(10)) == result_t::ERR_OK);
    CHECK(rig.node.send(rig.peer.node_id, fake::payload_of_size(10)) == result_t::ERR_BUSY);
}

TEST_CASE("session spec 8: send before the session is up reports pending, and nothing is encrypted") {
    rig_t rig;
    CHECK(rig.node.send(rig.peer.node_id, fake::payload_of_size(10)) == result_t::ERR_SESSION_PENDING);
    CHECK(fake::aes_t::calls.empty());
}

// confirmation: spec 9
TEST_CASE("session spec 9: a valid confirmation reports the message as sent") {
    rig_t rig;
    rig.establish_as_initiator();
    rig_t::node_world().sent.clear();
    REQUIRE(rig.node.send(rig.peer.node_id, fake::payload_of_size(50)) == result_t::ERR_OK);
    rig_t::run(500);
    const auto data = rig_t::sent_of_type(fake::type_t::MESSAGE_DATA).at(0);
    rig_t::rx(rig.peer.ack(rig.our_id, tag_of(data)));
    CHECK(rig_t::count_events(event_t::MESSAGE_SENT) == 1U);
    // and a new message is now allowed
    CHECK(rig.node.send(rig.peer.node_id, fake::payload_of_size(10)) == result_t::ERR_OK);
}

TEST_CASE("session spec 9: a confirmation bound to a different message's tag is rejected") {
    rig_t rig;
    rig.establish_as_initiator();
    REQUIRE(rig.node.send(rig.peer.node_id, fake::payload_of_size(50)) == result_t::ERR_OK);
    fake::types::aes_auth_tag_t wrong_tag{};
    wrong_tag.fill(0x13);
    rig_t::rx(rig.peer.ack(rig.our_id, wrong_tag));
    CHECK(rig_t::count_events(event_t::MESSAGE_SENT) == 0U);
}

TEST_CASE("session spec 9: a confirmation with nothing waiting is dropped") {
    rig_t rig;
    rig.establish_as_initiator();
    const fake::types::aes_auth_tag_t tag{};
    rig_t::rx(rig.peer.ack(rig.our_id, tag));
    CHECK(rig_t::count_events(event_t::MESSAGE_SENT) == 0U);
}

TEST_CASE("session spec 9: with no confirmation within 120 s the sender closes with reason 3 and reports the failure") {
    rig_t rig;
    rig.establish_as_initiator();
    rig_t::node_world().sent.clear();
    REQUIRE(rig.node.send(rig.peer.node_id, fake::payload_of_size(50)) == result_t::ERR_OK);
    rig_t::run(fake::cfg::MESSAGE_ACK_TIMEOUT_MS - 2000);
    CHECK(rig_t::count_events(event_t::MESSAGE_SEND_FAILED) == 0U);
    rig_t::run(4000);
    CHECK(rig_t::count_events(event_t::MESSAGE_SEND_FAILED) == 1U);

    const auto closes = rig_t::sent_of_type(fake::type_t::CLOSE);
    REQUIRE(closes.size() == 1U);
    // close: tag 0xEF, counter 0, reason encrypted in the one payload byte after the tag
    const fake::vec_bytes_t cipher = {closes[0][HEADER_SIZE + TAG_SIZE]};
    fake::vec_bytes_t       plain(1);
    CHECK(fake::aes_t::decrypt(rig.peer.recv_keys.key,
                               nonce_of(rig.peer.recv_keys.iv, TAG_CLOSE, 0),
                               aad_close(closes[0]),
                               tag_of(closes[0]),
                               plain,
                               cipher));
    CHECK(plain[0] == static_cast<uint8_t>(fake::types::close_reason_t::CONFIRMATION_TIMEOUT));
    CHECK(rig.node.open(rig.peer.node_id) == result_t::ERR_OK); // session was erased
}

// receiving: spec 8, 9
TEST_CASE("session spec 8: chunks arriving out of order are reassembled and the message is delivered") {
    rig_t rig;
    // peer is initiator this time
    rig_t::rx(rig.peer.handshake(true, rig.our_id, 2));
    const auto response  = rig_t::sent_of_type(fake::type_t::HANDSHAKE_RESPOND).at(0);
    const auto handshake = parse_handshake(response);
    rig.peer.derive(true,
                    rig.peer.node_id,
                    rig.our_id,
                    2,
                    handshake.counter,
                    rig.peer.ephemeral_pub,
                    handshake.x25519_pub_key,
                    handshake.x25519_pub_key);
    const fake::vec_bytes_t message = fake::payload_of_size(450);
    const auto              chunks  = rig.peer.data_message(rig.our_id, message);
    REQUIRE(chunks.size() == 3U);
    rig_t::rx(chunks[2]);
    rig_t::rx(chunks[0]);
    CHECK(rig_t::count_events(event_t::MESSAGE_RECEIVED) == 0U);
    rig_t::rx(chunks[1]);
    REQUIRE(rig_t::count_events(event_t::MESSAGE_RECEIVED) == 1U);
    CHECK(rig_t::events().back().message == message);
}

TEST_CASE("session spec 9: after a message is verified the receiver sends three identical confirmations 1-5 s apart") {
    rig_t rig;
    rig_t::rx(rig.peer.handshake(true, rig.our_id, 2));
    const auto handshake = parse_handshake(rig_t::sent_of_type(fake::type_t::HANDSHAKE_RESPOND).at(0));
    rig.peer.derive(true,
                    rig.peer.node_id,
                    rig.our_id,
                    2,
                    handshake.counter,
                    rig.peer.ephemeral_pub,
                    handshake.x25519_pub_key,
                    handshake.x25519_pub_key);
    rig_t::node_world().sent.clear();
    for (const auto& chunk : rig.peer.data_message(rig.our_id, fake::payload_of_size(40))) {
        rig_t::rx(chunk);
    }
    rig_t::run(20'000);
    const auto acks = rig_t::sent_of_type(fake::type_t::MESSAGE_ACK);
    REQUIRE(acks.size() == fake::cfg::NUM_OF_MESSAGE_ACK_PACKET_COPIES);
    for (const auto& ack : acks) {
        CHECK(ack == acks[0]); // byte for byte identical, same packet ID
    }
}

TEST_CASE("session spec 9: a replayed or duplicated message is not delivered or confirmed twice") {
    rig_t rig;
    rig_t::rx(rig.peer.handshake(true, rig.our_id, 2));
    const auto handshake = parse_handshake(rig_t::sent_of_type(fake::type_t::HANDSHAKE_RESPOND).at(0));
    rig.peer.derive(true,
                    rig.peer.node_id,
                    rig.our_id,
                    2,
                    handshake.counter,
                    rig.peer.ephemeral_pub,
                    handshake.x25519_pub_key,
                    handshake.x25519_pub_key);
    const auto chunks = rig.peer.data_message(rig.our_id, fake::payload_of_size(40));
    for (const auto& chunk : chunks) {
        rig_t::rx(chunk);
    }
    fake::system_t::now += fake::cfg::DEDUPE_CACHE_ENTRY_TIMEOUT_MS + 1000; // cache forgot them
    for (const auto& chunk : chunks) {
        rig_t::rx(chunk);
    }
    CHECK(rig_t::count_events(event_t::MESSAGE_RECEIVED) == 1U); // counter moved on, tag check fails
}

TEST_CASE("session spec 8: chunks that disagree on their total discard the message") {
    rig_t rig;
    rig_t::rx(rig.peer.handshake(true, rig.our_id, 2));
    const auto handshake = parse_handshake(rig_t::sent_of_type(fake::type_t::HANDSHAKE_RESPOND).at(0));
    rig.peer.derive(true,
                    rig.peer.node_id,
                    rig.our_id,
                    2,
                    handshake.counter,
                    rig.peer.ephemeral_pub,
                    handshake.x25519_pub_key,
                    handshake.x25519_pub_key);
    auto chunks = rig.peer.data_message(rig.our_id, fake::payload_of_size(300));
    REQUIRE(chunks.size() == 2U);
    chunks[1][TOTAL_CHUNKS_OFFSET] = 3; // lies about the total
    fake::fix_packet_id(chunks[1]);
    rig_t::rx(chunks[0]);
    rig_t::rx(chunks[1]);
    CHECK(rig_t::count_events(event_t::MESSAGE_RECEIVED) == 0U);
}

TEST_CASE("session spec 7.7: an incomplete message is discarded after the 45 s reassembly timeout and the application "
          "is told") {
    rig_t rig;
    rig_t::rx(rig.peer.handshake(true, rig.our_id, 2));
    const auto handshake = parse_handshake(rig_t::sent_of_type(fake::type_t::HANDSHAKE_RESPOND).at(0));
    rig.peer.derive(true,
                    rig.peer.node_id,
                    rig.our_id,
                    2,
                    handshake.counter,
                    rig.peer.ephemeral_pub,
                    handshake.x25519_pub_key,
                    handshake.x25519_pub_key);
    const auto chunks = rig.peer.data_message(rig.our_id, fake::payload_of_size(300));
    rig_t::rx(chunks[0]);
    rig_t::run(fake::cfg::REASSEMBLY_TIMEOUT_MS - 1000);
    CHECK(rig_t::count_events(event_t::MESSAGE_INCOMPLETE) == 0U);
    rig_t::run(2000);
    CHECK(rig_t::count_events(event_t::MESSAGE_INCOMPLETE) == 1U);
}

// close: spec 7.5
TEST_CASE("session spec 7.5: closing sends a close packet with reason 0 and erases the session") {
    rig_t rig;
    rig.establish_as_initiator();
    rig_t::node_world().sent.clear();
    REQUIRE(rig.node.close(rig.peer.node_id) == result_t::ERR_OK);
    const auto closes = rig_t::sent_of_type(fake::type_t::CLOSE);
    REQUIRE(closes.size() == 1U);
    CHECK(closes[0].size() == CLOSE_SIZE);

    const fake::vec_bytes_t cipher = {closes[0][HEADER_SIZE + TAG_SIZE]};
    fake::vec_bytes_t       plain(1);
    CHECK(fake::aes_t::decrypt(rig.peer.recv_keys.key,
                               nonce_of(rig.peer.recv_keys.iv, TAG_CLOSE, 0),
                               aad_close(closes[0]),
                               tag_of(closes[0]),
                               plain,
                               cipher));
    CHECK(plain[0] == 0);
    CHECK(rig.node.close(rig.peer.node_id) == result_t::ERR_SESSION_NOT_EXIST_WITH_PEER);
}

TEST_CASE(
    "session spec 7.5: a valid close from the peer ends the session and the application is told with the reason") {
    rig_t rig;
    rig.establish_as_initiator();
    rig_t::rx(rig.peer.close(rig.our_id, static_cast<uint8_t>(fake::types::close_reason_t::IDLE_TIMEOUT)));
    REQUIRE(rig_t::count_events(event_t::SESSION_CLOSED) == 1U);
    const auto* close_data = std::get_if<bhop::active::session_close_t>(&rig_t::events().back().data);
    REQUIRE(close_data != nullptr);
    CHECK(close_data->first == rig.peer.node_id);
    CHECK(close_data->second == fake::types::close_reason_t::IDLE_TIMEOUT);
    CHECK(rig.node.close(rig.peer.node_id) == result_t::ERR_SESSION_NOT_EXIST_WITH_PEER);
}

TEST_CASE("session spec 7.5: a forged close (bad tag) is dropped silently and the session survives") {
    rig_t rig;
    rig.establish_as_initiator();
    auto forged = rig.peer.close(rig.our_id, 0);
    forged[HEADER_SIZE] ^= 0x01;
    fake::fix_packet_id(forged);
    rig_t::rx(forged);
    CHECK(rig_t::count_events(event_t::SESSION_CLOSED) == 0U);
    CHECK(rig.node.open(rig.peer.node_id) == result_t::ERR_SESSION_ALREADY_EXIST_WITH_PEER);
}

TEST_CASE("session spec 7.7: an idle session is closed after an hour with reason 1") {
    rig_t rig;
    rig.establish_as_initiator();
    rig_t::node_world().sent.clear();
    rig_t::run(fake::cfg::SESSION_IDLE_TIMEOUT_MS - 1000);
    CHECK(rig_t::sent_of_type(fake::type_t::CLOSE).empty());
    rig_t::run(2000);
    REQUIRE(rig_t::sent_of_type(fake::type_t::CLOSE).size() == 1U);
}

// replacement: spec 7.4
TEST_CASE("session spec 7.4: a valid handshake replaces an existing session and counters restart at 0") {
    rig_t rig;
    rig.establish_as_initiator();
    rig_t::rx(rig.peer.handshake(true, rig.our_id, 50));
    const auto handshake = parse_handshake(rig_t::sent_of_type(fake::type_t::HANDSHAKE_RESPOND).back());
    rig.peer.derive(true,
                    rig.peer.node_id,
                    rig.our_id,
                    50,
                    handshake.counter,
                    rig.peer.ephemeral_pub,
                    handshake.x25519_pub_key,
                    handshake.x25519_pub_key);
    for (const auto& chunk : rig.peer.data_message(rig.our_id, fake::payload_of_size(30))) {
        rig_t::rx(chunk);
    }
    CHECK(rig_t::count_events(event_t::MESSAGE_RECEIVED) == 1U); // new keys, counter 0 accepted
}

TEST_CASE("session spec 7.4: messages waiting for confirmation on the replaced session are reported as failed") {
    rig_t rig;
    rig.establish_as_initiator();
    REQUIRE(rig.node.send(rig.peer.node_id, fake::payload_of_size(30)) == result_t::ERR_OK);
    rig_t::rx(rig.peer.handshake(true, rig.our_id, 50));
    CHECK(rig_t::count_events(event_t::MESSAGE_SEND_FAILED) == 1U);
}

#endif // BHOP_TEST_PENDING