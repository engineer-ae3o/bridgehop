# BridgeHop

Platform agnostic mesh messaging protocol for long range radios like LoRa. With multi-hop flooding and packet suppression, end-to-end encryption with forward secrecy, and delivery confirmation.

This document describes the repository: what is in it, how to build it and how it is tested. The protocol library itself is described in `bridgehop/README.md`, and the protocol in `bridgehop/PROTOCOL_SPEC.md`.

## 1. Scope

This repository contains:

- the BridgeHop protocol library (`bridgehop/`)
- the protocol specification (`bridgehop/PROTOCOL_SPEC.md`)
- the test suite and the simulated network it runs on (`tests/`)
- the build, analysis and CI setup

It does not contain a radio driver, or a user interface. A device supplies those and uses the library on top (see `bridgehop/README.md`, section 4).

## 2. Status

The library is version 0.6.0. The protocol it implements is version 1.

Done:

- passive node (relaying and duplicate suppression)
- active node identity, contact list and saved handshake counters
- handshakes in both directions, including the handshake rate limit, the simultaneous handshake rule and key derivation
- sending messages
- closing sessions and sending close packets

Not done yet:

- receiving messages
- delivery confirmation (sending and receiving)
- the receive window
- handling a received close packet
- promoting a tentative session to an established one
- the session timers (handshake timeout, confirmation wait, idle timeout)
- test vectors (section 13 of the spec is still undecided)

Until the session layer is finished, an active node is not usable end to end. A passive node is complete.

## 3. Layout

| Path | What it is |
|---|---|
| `bridgehop/` | The protocol library. Header only. Has its own README. |
| `tests/` | Unit tests, integration tests and the simulated network. |
| `tests/doctest/` | The doctest test framework, copied into the repository. |
| `main.cpp` | Test entry point. Also prints the size of an active and a passive node. |
| `CMakeLists.txt`, `CMakePresets.json` | Build setup, warnings, sanitizers, analysis targets. |
| `host_gcc.cmake` | Toolchain file for building with the host GCC. |
| `scripts/` | Short scripts that run the presets (section 5). |
| `.forgejo/workflows/ci.yml` | The CI pipeline (section 7). |
| `.devcontainer/Dockerfile` | The development image. |
| `.clang-format`, `cppcheck_suppressions.txt` | Formatting and static analysis settings. |

## 4. Requirements

- CMake 4.0 or newer and Ninja
- a C++23 compiler with `<print>` and `<expected>`. GCC 14 or newer is what the project is built with.
- OpenSSL development files. Only the tests need them, because the test platform uses OpenSSL for the cryptography.
- clang-format and cppcheck, only for the format and analysis targets
- a git checkout, only for the format target (it formats the files git tracks)

## 5. Building and testing

The test suite is compiled into the executable only when `BUILD_TESTS` is on. Every preset below turns it on. Without it, the executable only prints the node sizes.

| Preset | What it builds |
|---|---|
| `tests-debug` | Debug build |
| `tests-release` | Release build (-O3, link time optimization) |
| `asan` | Debug build with AddressSanitizer |
| `ubsan` | Debug build with UndefinedBehaviorSanitizer |
| `tsan` | Debug build with ThreadSanitizer |

Each preset builds into `build/<preset>/bridgehop.elf`. Running the executable runs the tests. It accepts the usual doctest options, for example `--test-case="*relay*"`.

Scripts:

| Script | What it does |
|---|---|
| `scripts/tests-debug.sh` | Build and run the debug tests |
| `scripts/tests-release.sh` | Build and run the release tests |
| `scripts/sanitizer.sh` | Build and run the three sanitizer builds |
| `scripts/build.sh` | Build every preset without running anything |
| `scripts/run.sh` | Build and run every preset |
| `scripts/format.sh` | Format all tracked source files with clang-format |
| `scripts/cppcheck.sh` | Run cppcheck |

Warnings are errors. The build uses a long list of GCC and Clang warnings (see `CMakeLists.txt`), so code that warns does not build.

## 6. Tests

The tests are in `tests/src/`. Each file covers one part of the library, for example `cache.cpp` for the duplicate cache.

- **Unit tests** cover the constants, configuration, packet layouts, duplicate cache, relaying, timers, rate limit, filesystem, contacts, and the active and passive nodes.
- **Test platform.** `platform.hpp` and `ossl_crypto.cpp` implement the platform pieces the library asks for. The cryptography comes from OpenSSL.
- **Simulated network.** `sim_world.hpp` builds a virtual clock, an event queue and a radio medium. Nodes are placed in it and packets are delivered later, as on a real radio, never from inside `transmit()`. The integration tests use it.

Two test files are written but not built yet, because they need the session layer: `session.cpp` and `integration.cpp`. They are commented out in `tests/CMakeLists.txt`. They already describe the behaviour the session layer has to have, so turn them on as the matching part is finished.

## 7. Continuous integration

The pipeline in `.forgejo/workflows/ci.yml` runs on every push and pull request. It builds every preset, runs the debug and release tests, runs the sanitizer builds, checks formatting and runs cppcheck. A step failing does not stop the next steps, so one run shows every problem.

## 8. License

MIT. See `LICENSE`.
