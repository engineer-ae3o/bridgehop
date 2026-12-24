# BridgeHop tests

This document describes the BridgeHop test suite: what is tested, how the tests are built, what fake and simulated parts they use, and how to add a test. For how to build and run the whole project, see the README in the project root.

There are 219 test cases in 18 files. 166 are enabled and pass. The other 53 are written but switched off, because they test the part of the library that is not finished yet (section 7).

## 1. Layout

| Path | What it is |
|---|---|
| `CMakeLists.txt` | Lists the test files and builds them into a static library called `tests`. |
| `runner.hpp` | Declares `test::runner(argc, argv)`, the function `main.cpp` calls to run everything. |
| `doctest/` | The doctest framework (version 2.5.3), copied into the repository with its license. |
| `src/` | All test code (section 2). |

The tests use doctest. A test is a `TEST_CASE`. Inside it, `CHECK` records a failure and carries on, `REQUIRE` stops the test case at the first failure, and `SUBCASE` runs the same set-up again for each branch.

## 2. Files in `src/`

### 2.1 Support code

| File | What it is |
|---|---|
| `platform.hpp` | The fake platform (section 3). Used by the unit tests. |
| `helpers.hpp` | `peer_t`, the event log, and small packet helpers (section 5). |
| `ossl_crypto.hpp` | Real cryptography for the platform concepts, written with OpenSSL. |
| `sim_world.hpp` | The simulated radio network (section 6). Used by the integration tests. |
| `runner.cpp` | Holds the doctest main code and the `test::runner(argc, argv)` impl, which runs every enabled test case. |

### 2.2 Test files

The columns show how many test cases each file has and what they test.

| File | Cases | What it tests |
|---|---|---|
| `constants.cpp` | 8 | The fixed numbers in `utils/constants.hpp` against the spec: version, header bits, frame bytes, packet sizes, ID and crypto sizes, the HKDF info string, counter start values. |
| `config.cpp` | 7 | The default settings against the spec, and rules that must hold for any valid settings (the MTU fits every packet type, the hop count fits in its bits, the timer budget adds up). |
| `types.cpp` | 13 | Error code names, close reason codes, and the byte layout of every structure that is signed, hashed or fed into AES. |
| `packet.cpp` | 10 | Header and payload layouts. Each test packet is filled so that byte `i` has the value `i`, so a field at offset 0x12 must read back as 0x12. |
| `common.cpp` | 4 | The small helpers (`ceil_div`, `get_byte_span`). |
| `cache.cpp` | 9 | The duplicate cache: insert, find, remove, expiry to the exact millisecond, eviction of the oldest entry, reuse of expired slots, and a clock value of 0. |
| `mutex.cpp` | 3 | The scoped lock takes and gives the mutex, also on early return, and cannot be copied or moved. |
| `timer.cpp` | 13 | Relay timers (copy sent with the hop count lowered, slot freed, bad sizes rejected, no free slot, cancel on destroy) and the per-session timers. |
| `relay.cpp` | 12 | The duplicate hash (first 8 bytes of SHA256 over the salt and the packet from byte 1, ignoring the hop count), caching and dropping, the hop count rules, the delay interval, and the rule that a packet with no free timer is removed from the cache and dropped. |
| `platform.cpp` | 7 | The platform concepts themselves: a good platform is accepted, and one with a missing or wrong piece is rejected. |
| `rate_limit.cpp` | 9 | The handshake rate limit table: exact interval, restart on re-add, independent peers, eviction, expiry, clock value 0. |
| `filesystem.cpp` | 8 | The contact list on top of the filesystem: add, delete, saved handshake counters, prefix lookup, survival across a reboot, wiping on first boot. |
| `active_types.cpp` | 6 | The layout of the two saved files (its on-flash format), the default contact slot, event data, and the event sink call. |
| `active_node.cpp` | 25 | The active node as a whole: identity creation, reload and damage detection, contacts, errors before `init`, `open`, `send` and `close` with and without a contact, relaying and dropping packets, handshakes from contacts and strangers, and that every public call takes and releases the mutex exactly once. |
| `passive_node.cpp` | 15 | The passive node: relay after a delay with a lower hop count, repeats, hop count 0, expiry of cache entries, bad sizes, busy relay slots, `deinit`, and the mutex. |
| `ossl_crypto.cpp` | 17 | Known-answer tests for the OpenSSL crypto port (section 4). |
| `session.cpp` | 32 | The session layer on its own. |
| `integration.cpp` | 21 | Whole networks. |

## 3. The fake platform (`platform.hpp`)

The unit tests run the library on fake platform pieces. Each one satisfies the matching concept from `utils/platform.hpp`, and static assertions at the end of the file break the build if one does not.

The "cryptography" in this file is not cryptography. It is made to be fast, predictable and sensitive to every input byte, which is all the library logic needs:

- the same inputs always give the same output
- changing any input byte changes the output
- both sides of a handshake end up with the same keys

So a signature, a tag or a shared secret here only proves that the library fed the right bytes in the right order. It proves nothing about security. Real cryptography is tested separately (section 4).

What each fake does:

| Piece | What it does |
|---|---|
| `system_t` | A clock the test moves by hand (`time_now_ms`, starting at 1000, because the library keeps 0 for itself). |
| `rng_t` | A fixed-seed generator. It can also return one fixed byte, so a test can force the relay delay to its minimum (0x00) or maximum (0xFF) or some other value in-between. |
| `sha256_t`, `ed25519_t`, `x25519_t`, `aes_t` | The fake crypto above. `x25519_t` can be told to return an all zero secret. |
| `transport_t` | Records every packet sent (up to 64). `inject` acts like the radio receiving one. |
| `timers_t` | A pool of 64 timers. Nothing fires on its own: the test calls `fire`, `fire_first` or `fire_all`. |
| `filesystem_t` | Two 16 KiB files in RAM. They survive `deinit`, so a reboot can be tested. |
| `mutex_t` | Counts takes and gives, and fails the test if the library ever takes it twice in a row. A real mutex would deadlock there. |

All of them keep their state in static variables, because the library copies the config (and the platform objects with it) into the node. Because of that, **every test case must call `fake::reset_all()` as its first line.** Otherwise one test leaks state into the next.

## 4. The OpenSSL crypto (`ossl_crypto.hpp`, `ossl_crypto.cpp`)

`ossl_crypto.hpp` implements the crypto concepts with OpenSSL: SHA256 and HKDF, X25519, Ed25519, AES-128-CCM and the random number source. It is real cryptography. The integration tests use it, so the simulated nodes do actual handshakes and actual encryption.

`ossl_crypto.cpp` tests this port against known answers, so a wrong wrapper cannot hide. The vectors come from an independent implementation (the Python `cryptography` package) and are checked against the RFC values where the RFCs have them:

- X25519: RFC 7748 section 6.1
- Ed25519: RFC 8032 section 7.1, tests 1 to 3
- SHA-256 of "abc", and the empty hash
- HKDF in the library's own layout
- AES-CCM with the library's associated data layout, a 12 byte nonce, an 8 byte tag, and messages of 1, 5 and 233 bytes

It also checks that anything that was changed is rejected (ciphertext, tag, associated data, sender, counter, nonce, key; a changed message, R or S, or another public key for Ed25519), that all-zero X25519 secrets are refused, and that the random source does not repeat.

## 5. Helpers (`helpers.hpp`)

**`peer_t` plays the node on the other end of a conversation.** It builds packets by hand, using the byte offsets from the spec (the `offset::` constants), and the fake crypto. It builds handshake initiations and responses, derives the session keys, and seals and opens data, confirmation and close packets. It does not use the library's session code.

That is deliberate. If the test used the library to build the packet it is checking, a bug in packet building would be in both places and the test would pass.

**`event_log_t`** collects every event the library reports. Its log address and event sink function are passed to the node. `count_of(...)`, `last_of(...)` or `has_message_received(...)` can then be queried to get information on the events.

**Other helpers:**

- `make_identity(seed)` makes a full identity the way a node does on first boot using a 1 byte seed.
- `make_foreign_packet(...)` makes a packet addressed to nobody we know, for relay tests.
- `sent_packet(i)` copies out the i-th packet the library gave to the transport.
- `count_sent_with_frame_byte(...)` counts sent packets of one type.
- `make_nonce(...)`, `read_u32`, `read_u64`, `write_u32`, `write_u64`, `make_id`, `prefix_of` are small byte helpers.

## 6. The simulated network (`sim_world.hpp`)

The integration tests need several nodes talking to each other. `sim::world_t` is a small simulated world for that.

- **One virtual clock and one event queue.** Time only moves inside `run_for(ms)`. It runs every timer and every packet delivery that falls in that time, in order. If two things happen at the same time, the one queued first runs first.
- **A radio medium.** `transmit` queues a delivery to every node linked to the sender. A packet takes 20 ms to arrive and is never delivered from inside the call that sent it, as on a real radio. This means a node is never called back while it is in the middle of one of its own calls.
- **Topology.** `set_link(a, b, up)` connects or cuts two nodes.
- **Fault injection.** `set_drop_filter` lets a test drop chosen packets (for example every confirmation going to one node). `inject` puts a packet in front of a node, optionally delayed, for replay tests.
- **Seeded randomness.** The world seeds a SplitMix64 generator, so a failing run can be repeated exactly. The seed sweep test prints the seed.
- **Observation.** The world records every transmission: `count_tx` and `find_tx` by node and frame byte. It also reports how many timers a node had running at the same time (`peak_timers`) and how many packets were dropped.
- **Each node has its own platform objects.** They hold a pointer to the world and the node's index, and nothing is static except the clock and the random generator. Any number of nodes works, up to 8 (configurable).

`active_harness_t` and `passive_harness_t` bundle a node with everything it points at: its flash, its mutex and its event log. A harness must not be moved or copied. It has `boot`, `shutdown` and `reboot` (a power cycle that brings the identity, contacts and handshake counter back from flash) and `add_contact`.

The limits are 8 nodes, 256 timers, 256 packets in flight and 512 traced packets (configurable). Hitting one fails the test with a message to raise it. `run_for` also stops after 10,000 steps (configurable), so a node that keeps re-arming a timer with a delay of 0 cannot freeze the test.

Two checks run at the end of the integration tests: every lock was released and no node ever took its mutex twice, and no node needed more timers at once than `MAX_TIMERS_PER_ACTIVE_NODES` or `MAX_TIMERS_PER_PASSIVE_NODES` promises the platform will provide.

## 7. Tests that are switched off

`session.cpp` and `integration.cpp` are commented out in `CMakeLists.txt`, because the session layer they test is not finished (see the library README, section 14). They are written first and describe what the finished code has to do, with spec section numbers in the test names.

**`session.cpp`** tests the session layer alone, with one node and `peer_t` as the other side. It covers:

- `open`: a signed initiation is sent, the session is pending, counters go up, a full table evicts the oldest session
- `send`: bad sizes, no session, an established session
- Handshake responses: valid, invalid, all zero secret, not pending
- Handshake initiations: answered, invalid, rate limited, counters never go back, a working session is not replaced until the first packet under the new keys (spec 7.4), simultaneous handshakes (spec 7.6)
- Receiving: packets not for us are left to be relayed, data from a stranger, data on an established session, confirmation with three identical copies, replay not confirmed again, receiving a confirmation
- Closing: with no session, pending, established, `close_all`, a close from the peer, all reason codes (spec 5.5)
- Timers: handshake timeout, unconfirmed message, idle timeout, traffic keeping a session alive

**`integration.cpp`** builds three nodes in a line, with two active nodes (A and B) that cannot hear each other and one passive node (P) between them:

```
A <------> P <------> B
```

And for other tests, for a second path,

```
A <------> B
```

- start up and a session opening across the relay
- a cut path, and a node that has not added the other as a contact
- both sides opening at once, which must give one session
- messages in both directions, a burst, delivery over two paths happening once
- an unconfirmed message, which fails but leaves the session open, and a lost confirmation (unconfirmed does not mean undelivered)
- closing, reopening, and idle close on both sides
- flooding: every node relays once, nobody echoes, hop counts of 1 and 0
- replayed data and replayed handshakes
- a power cycled node that keeps its identity
- 25 different seeds, each running a handshake and messages both ways

When a part of the session layer is finished, enable the matching file in `CMakeLists.txt` and fix what fails.

## 8. Running the tests

From the project root, `scripts/tests-debug.sh` builds and runs them. The executable accepts the normal doctest options. For example:

```bash
./build/tests-debug/bridgehop.elf --list-test-cases
./build/tests-debug/bridgehop.elf --test-case="*relay*"
./build/tests-debug/bridgehop.elf --test-case="*rate limit*" --success
```

The runner returns non zero if any test fails. The CI runs the debug build, the release build and the three sanitizer builds. All of them must pass.

## 9. Adding a test

1. Put it in the file for the part you are testing, or start a new file and add it to `SRCS` in `CMakeLists.txt`.
2. For unit tests that use or rely on the fake platform impl, start the test case with `fake::reset_all();`.
3. Build expected packets with `peer_t` or by hand from the spec. Do not call the library to make the answer it is being checked against.
4. Put the spec section in the test name when the test is about a rule in the spec, for example `(spec 7.4)`.
5. Use the integration network when the behaviour depends on time, several nodes or the radio. Give it a fixed seed.
6. If you change a default in `utils/config.hpp` on purpose, update the number in the `defaults match the spec` test in `config.cpp`.
7. If you add a platform concept or change one, update the fake and the OpenSSL port. The static assertions will tell you.
8. Run the debug, release and sanitizer builds.
