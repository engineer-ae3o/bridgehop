# BridgeHop

Platform agnostic mesh messaging protocol for long range radios like LoRa. With multi-hop flooding and packet suppression, end-to-end encryption with forward secrecy, and delivery confirmation.

This document describes the repository: what BridgeHop is, what is in here, what works today, how to build it and how it is tested. The library itself is described in `bridgehop/README.md`. The protocol is defined in `bridgehop/PROTOCOL_SPEC.md`. If anything here disagrees with the spec, the spec is right.

## 1. What BridgeHop is

BridgeHop lets small battery powered devices send short private messages to each other over a radio that only reaches a few kilometres, by passing the messages along through other devices in between.

It is built for LoRa, where a packet is at most 255 bytes, the air is slow and shared, and packets get lost. Everything in the protocol is designed around that:

- **Messages are single packets.** A message is up to 233 bytes. A longer text has to be split by the application into separate messages.
- **Every packet is flooded.** Any device that hears a packet sends it on, after a short random wait, until its hop count runs out. No device needs to know the map of the network, and no routes have to be built or repaired.
- **Repeats are suppressed.** Every device remembers the packets it has recently seen and does not send the same one twice.
- **Messages are private.** Only the two people in a conversation can read their messages. Every conversation uses fresh keys, so recording the traffic and stealing a key later does not reveal old messages (forward secrecy).
- **Senders are authenticated.** A message can only come from the person who holds the matching key. Nobody can pretend to be a contact.
- **Delivery is confirmed.** When a message arrives and checks out, the receiver sends back a confirmation. If none arrives in time, the sender is told. The protocol never sends a message again by itself. The application decides.

BridgeHop does not do routing, ordering, retransmission, group chats or message storage. A message is best effort, and a lost message does not affect any other message.

## 2. Two kinds of device

- A **passive node** only relays. It has no identity and no keys. It can be a cheap, always on device placed on a hill or a roof to extend the range of the network. It stores nothing, so it has nothing to steal and nothing to configure.
- An **active node** has an identity. It can open conversations with its contacts and send and receive messages. It also relays everything that is not for it, so it extends the network like a passive node does.

The rules for relaying are identical in both and never change between protocol versions. Passive nodes cannot be updated once deployed, so a passive node deployed today must keep working with every future version.

## 3. What is in this repository

This repository holds the protocol library, its specification, its tests and the tools used to build and check them.

It does not hold a radio driver, a user interface or a finished product. The library is written so that none of those are needed. A device or application brings its own radio, timers, storage and cryptography through a small set of interfaces (`bridgehop/README.md`, section 5), and the library does the protocol on top. The tests bring their own versions of these, built on OpenSSL and a simulated radio network.

## 4. Status

Library version 0.6.0. Protocol version 1.

| Part | State |
|---|---|
| Packet formats | Done |
| Passive node (relay, duplicate suppression) | Done |
| Active node identity, contact list, saved handshake counters | Done |
| Handshakes, both directions, including the rate limit, simultaneous handshake rule and key derivation | Done |
| Sending messages | Done |
| Closing sessions and sending close packets | Done |
| Receiving messages | Not done |
| Delivery confirmation (sending and receiving) | Not done |
| Receive window (protection against replay and reordering) | Not done |
| Handling a received close packet | Not done |
| Promoting a tentative session to an established one | Not done |
| Session timers (handshake timeout, confirmation wait, idle timeout) | Not done |
| Test vectors (spec section 13) | Not decided yet |

The passive node is complete. The active node cannot yet be used from end to end, because the receiving half of the session layer is still to be written. The tests for that half are already written (section 7) and describe the behaviour it has to have.

All 166 test cases that are currently enabled pass, in both the debug and the release build.

## 5. Memory use

Both nodes use fixed size memory only. Nothing is allocated while running. The sizes below are what the library itself needs with the default settings. They were measured with the minimal stand-in platform in `main.cpp`, so they cover the library's own state only. Your own transport, timer and filesystem types can add to them if the node holds them by value. Treat the numbers as approximate.

| | 32-bit clock ticks | 64-bit clock ticks |
|---|---|---|
| Active node | 26,288 bytes (about 26 KB) | 29,584 bytes (about 29 KB) |
| Passive node | 11,632 bytes (about 12 KB) | 13,680 bytes (about 14 KB) |

The tick size is the size of the time value your platform's `now_ms` returns. A 64-bit tick makes each saved timestamp 4 bytes larger. The difference in the passive node, 2,048 bytes, is exactly 512 duplicate cache entries times 4 bytes.

Most of a passive node is two things: the duplicate cache (512 entries) and the relay buffers (20 packets of up to 255 bytes). An active node adds its session table, the messages waiting for confirmation and the rate limit table. Each can be made smaller through `bridgehop/utils/config.hpp`, at the cost of remembering less (`bridgehop/README.md`, section 8).

The active node also needs flash space: 84 bytes for its identity and 21 bytes for each contact slot (10,500 bytes for the default 500 contacts).

Running the test executable prints the two node sizes for the current build.

## 6. Layout

| Path | What it is |
|---|---|
| `bridgehop/` | The protocol library and the spec. Header only. Has its own README. |
| `tests/` | Unit tests, integration tests and the simulated network. Has its own README. |
| `tests/doctest/` | The doctest test framework, copied into the repository. |
| `main.cpp` | Test entry point. Contains a minimal stand-in platform and prints the node sizes. |
| `CMakeLists.txt`, `CMakePresets.json` | Build setup, warnings, sanitizers, format and analysis targets. |
| `host_gcc.cmake` | Toolchain file for building with the host GCC. |
| `scripts/` | Short scripts that run the presets (section 8). |
| `.forgejo/workflows/ci.yml` | The CI pipeline (section 9). |
| `.devcontainer/Dockerfile` | The development image. |
| `.vscode/` | Editor build task, launch settings and settings. |
| `.clang-format`, `cppcheck_suppressions.txt` | Formatting and static analysis settings. |
| `LICENSE` | MIT license. |

## 7. Tests

The details are in `tests/README.md`.

The tests are in `tests/src/`, one file per part of the library. They use doctest.

**Unit tests** check one part at a time: constants and configuration, packet layouts, the duplicate cache, the relay logic, timers, the rate limit, the filesystem and contact storage, and the active and passive nodes themselves.

**Fake platform.** `tests/src/platform.hpp` implements every interface the library asks for with fakes. The "cryptography" in it is not real. It is fast, repeatable and sensitive to every input byte, which is all the library logic needs. The fake clock, timers and radio do nothing on their own: the test moves time and fires timers by hand.

**Real cryptography.** `tests/src/ossl_crypto.hpp` implements the crypto interfaces with OpenSSL. `ossl_crypto.cpp` checks it against known answers from the RFCs and an independent implementation. The integration tests use it, so the simulated nodes do real handshakes and real encryption.

**Simulated network.** `tests/src/sim_world.hpp` builds a small world in software: a virtual clock, a queue of events (timers and packets in flight) and a radio medium that connects nodes. Time only moves when the test says so. Packets are delivered later, never from inside the call that sent them, as on a real radio. Nothing is shared between nodes except the clock and the random number generator, so a test can use any number of nodes. The integration tests use it to run whole networks.

**Not enabled yet.** Two files are written but switched off in `tests/CMakeLists.txt`, because they need the unfinished session layer:

- `session.cpp` tests the session layer on one node: handshakes, sending, receiving, confirmation, closing and timeouts, including the replacement and simultaneous handshake rules.
- `integration.cpp` tests whole networks: a session opening across a relay, both sides opening at once, two paths between two nodes, lost confirmations, a reboot, and 25 different random seeds.

Switch each one on as the matching part of the library is finished.

## 8. Building and testing

### 8.1 What you need

- CMake 4.0 or newer and Ninja
- A C++23 compiler that has `<print>` and `<expected>`. GCC 14 or newer is what the project is built with.
- OpenSSL development files. Only the tests use them.
- clang-format and cppcheck, only for the format and analysis targets
- A git checkout, only for the format target

### 8.2 Presets

The test suite is built into the executable only when `BUILD_TESTS` is on. Every preset turns it on. Without it, the executable only prints the node sizes.

| Preset | What it builds |
|---|---|
| `tests-debug` | Debug build |
| `tests-release` | Release build (-O3 and link time optimization) |
| `asan` | Debug build with AddressSanitizer |
| `ubsan` | Debug build with UndefinedBehaviorSanitizer |
| `tsan` | Debug build with ThreadSanitizer |

Each preset builds `build/<preset>/bridgehop.elf`. Running it runs the tests. It accepts the normal doctest options, for example `--test-case="*relay*"` to run only some tests.

### 8.3 Scripts

| Script | What it does |
|---|---|
| `scripts/tests-debug.sh` | Build and run the debug tests |
| `scripts/tests-release.sh` | Build and run the release tests |
| `scripts/sanitizer.sh` | Build and run the three sanitizer builds |
| `scripts/build.sh` | Build every preset, run nothing |
| `scripts/run.sh` | Build and run every preset |
| `scripts/format.sh` | Format the source files with clang-format |
| `scripts/cppcheck.sh` | Run cppcheck |

### 8.4 Strict warnings

Warnings are treated as errors. `CMakeLists.txt` turns on a long list of GCC and Clang warnings, so code that warns does not build. Static analysis is kept honest by the suppression list in `cppcheck_suppressions.txt`. Keep that list short.

## 9. Continuous integration

The pipeline in `.forgejo/workflows/ci.yml` runs on every push, every pull request and on demand. It runs in a prebuilt container image and does these steps:

1. build every preset
2. run the debug tests
3. run the release tests
4. run the sanitizer builds
5. check formatting with clang-format
6. run cppcheck

Every step runs even if an earlier one failed, so one run shows every problem at once.

## 10. License

MIT. See `LICENSE`.
