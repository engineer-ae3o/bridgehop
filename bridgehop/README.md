# BridgeHop protocol library

This document describes the BridgeHop protocol library. It does not depend on any particular hardware or radio. The protocol itself is in `PROTOCOL_SPEC.md`. Where this document and the spec disagree, the spec is right.

## 1. Scope

The library is header only, written in C++23. It implements:

- packet formats
- cryptography (through the platform, section 4)
- sessions and handshakes
- relaying and duplicate suppression
- delivery confirmation

It does not contain a radio driver, a timer, a filesystem, a random number source or any cryptographic code. The device provides these (section 4). The library does not allocate memory. All storage is fixed in size and set by `utils/config.hpp`.

## 2. Node roles

There are two kinds of node. Both are classes templated on the platform pieces.

**Passive node** (`passive/node.hpp`). Relays only. It has no identity, no keys and no storage. It needs a transport, a timer, a mutex, a random number source, SHA256 and a clock.

**Active node** (`active/node.hpp`). Has an identity. It keeps a contact list, opens sessions, sends and receives messages and relays all other packets like a passive node. It needs everything a passive node needs, plus a filesystem and the rest of the cryptography.

Relay rules are the same in both and never change between versions (spec section 6).

## 3. Layout

| Path | What it is |
|---|---|
| `passive/node.hpp` | The passive node |
| `active/node.hpp` | The active node. The public interface of an active device. |
| `active/session.hpp` | Handshakes, sessions, sending, receiving and the session timers |
| `active/filesystem.hpp` | The contact list and its saved handshake counters |
| `active/rate_limit.hpp` | The handshake rate limit table |
| `active/types.hpp` | Events, the config struct and the two saved file layouts |
| `utils/platform.hpp` | The platform requirements, written as C++ concepts |
| `utils/config.hpp` | Settings you may change (section 7) |
| `utils/constants.hpp` | Values from the spec. Do not change them. |
| `utils/types.hpp` | Error codes, IDs, keys and the signed and authenticated data layouts |
| `utils/packet.hpp` | Packet header and payload layouts |
| `utils/cache.hpp` | The duplicate cache |
| `utils/relay.hpp` | The duplicate hash and the relay step |
| `utils/timer.hpp` | Relay timers and session timer slots |
| `utils/mutex.hpp` | A scoped lock around the platform mutex |
| `utils/common.hpp` | Small helpers |
| `PROTOCOL_SPEC.md` | The protocol specification |

Add `bridgehop/` to your include path. Headers are included as `active/node.hpp`, `utils/config.hpp` and so on. The CMake target `bridgehop` (an interface library) does this.

## 4. What the platform provides

Each piece is a concept in `utils/platform.hpp`. A type that does not satisfy its concept does not compile. The comments there say exactly what each function must do.

| Piece | Concept | What it does |
|---|---|---|
| Transport | `transport` | `init` registers the receive callback, `deinit` removes it, `transmit` sends one packet. |
| Timer | `timer` | One-shot timers. `create_start_timer` returns a handle, `delete_timer` cancels. |
| Filesystem | `filesystem` | `read` and `write` into the two files in section 8. Active nodes only. |
| Mutex | `mutex` | `take` and `give`. Blocks until free. |
| AES-128-CCM | `aes_128_ccm` | `encrypt` and `decrypt` with an 8 byte tag. |
| Ed25519 | `ed25519` | Public key from seed, sign, verify. |
| X25519 | `x25519` | Make a key pair, get the shared secret. Returns false for an all zero secret. |
| Random numbers | `rng` | Fill a buffer with secure random bytes. |
| SHA256 | `sha256` | `hash` (with a salt) and `hkdf`. |
| System | `system` | `now_ms` (32 or 64 bit tick) and `secure_memset`. |

Notes:

- The library only supports little endian systems. This is checked at compile time.
- Received packets MUST be passed to the library from a thread context, not from an interrupt handler (spec section 10).
- A node reserves timers for itself: `MAX_ACTIVE_SESSIONS + MAX_PENDING_PACKETS_TO_RELAY` for an active node (28 by default) and `MAX_PENDING_PACKETS_TO_RELAY` for a passive node (20 by default). The platform must be able to provide that many.
- All devices in a network MUST use the same `TRANSPORT_MTU_BYTES`.

## 5. Using the library

### 5.1 Passive node

```cpp
bhop::passive::config_t<transport, timers, mutex> cfg{};
bhop::passive::node_t<transport, timers, mutex, rng, sha256, system> node(cfg);
node.init();
```

After `init`, the node relays by itself whenever the transport hands it a packet.

### 5.2 Active node

```cpp
using node_t = bhop::active::node_t<transport, filesystem, timers, mutex,
                                    aes, ed25519, x25519, rng, sha256, system>;

bhop::active::config_t<transport, filesystem, timers, mutex> cfg{};
cfg.is_first_boot = first_boot;   // true only the very first time this device starts
cfg.event_sink    = on_event;     // required
cfg.arg           = &my_app;

node_t node(cfg);
node.init();
node.add_contact(peer_id);
auto id = node.send(peer_id, message);
```

On first boot the node makes its identity (spec section 4) and saves it. On every other boot it loads the identity and checks it. If the check fails, `init` returns `ERR_INVALID_CREDENTIALS`.

| Function | What it does |
|---|---|
| `init`, `deinit` | Start and stop the node. `deinit` closes all sessions. |
| `add_contact`, `delete_contact` | Manage the contact list. Deleting a contact closes its session. |
| `is_contact_stored`, `get_num_contacts` | Query the contact list. |
| `open(peer)` | Start a session. Returns at once. The result arrives as an event. |
| `close(peer, force)` | Close a session. A pending session cannot send a close packet, so it needs `force = true` to be dropped. |
| `send(peer, message)` | Send one message. Returns a message ID, or an error. |
| `get_our_node_id` | The 12 byte node ID to give to other users. |
| `get_debug_counter` | Count of dropped or failed packets. |

`send` rules:

- If there is no session with the peer, `send` starts a handshake and returns `ERR_SESSION_PENDING`. The library never holds a message. Send again after the `SESSION_OPENED` event.
- A message must not be empty and must not be longer than `MAX_MESSAGE_SIZE_BYTES` (MTU minus 22). Otherwise `ERR_INVALID_SIZE`.
- If the table of messages waiting for confirmation is full, `ERR_NO_FREE_MESSAGE_SLOTS`.
- The returned message ID is local only. It is never sent. It is reused after the message is confirmed or failed.

Every function except `init` returns an error if the node is not initialized. Contacts are required: `open`, `close` and `send` return `ERR_CONTACT_NOT_EXIST` for an unknown peer, and a handshake from an unknown peer is not processed (spec section 4).

## 6. Events

The application gets events through the event sink. The sink MUST NOT call back into the library, because it is called with the library's mutex held.

| Event | Data | Meaning |
|---|---|---|
| `SESSION_OPENED` | peer ID | A session is ready for sending. |
| `SESSION_FAILED_TO_OPEN` | peer ID | The handshake did not complete. |
| `SESSION_CLOSED` | peer ID, reason | The session ended. Reasons: closed by user, idle timeout, evicted for space, other. |
| `MESSAGE_RECEIVED` | sender ID, message | A message arrived. The data is only valid during the call. |
| `MESSAGE_SENT` | peer ID, message ID | The peer confirmed the message. |
| `MESSAGE_SEND_FAILED` | peer ID, message ID | No confirmation in time, or the session ended first. The session is still open unless it ended. Unconfirmed does not mean not delivered (spec section 9). |

## 7. Settings

Settings are constants in `utils/config.hpp`. Read the spec before changing any of them.

| Setting | Default |
|---|---|
| `TRANSPORT_MTU_BYTES` | 255 |
| `STARTING_HOP_COUNT` | 10 |
| `DEDUPE_CACHE_SIZE` | 512 entries |
| `DEDUPE_CACHE_ENTRY_TIMEOUT_MS` | 120 seconds |
| `PROPAGATION_DELAY_MIN_MS`, `_MAX_MS` | 0 to 5 seconds |
| `MAX_PENDING_PACKETS_TO_RELAY` | 20 |
| `MAX_ACTIVE_SESSIONS` | 8 |
| `MAX_MESSAGES_SEND_ALLOWED` (per session) | 16 |
| `MAX_CONTACTS` | 500 |
| `HANDSHAKE_TIMEOUT_MS` | 60 seconds |
| `MESSAGE_ACK_TIMEOUT_MS` | 120 seconds |
| `SESSION_IDLE_TIMEOUT_MS` | 1 hour |
| `RATE_LIMIT_INTERVAL_MS` | 5 seconds |
| `MAX_PEERS_TO_RATE_LIMIT` | 20 |
| `NUM_OF_MESSAGE_ACK_PACKET_COPIES` | 3 |
| `MESSAGE_ACK_PACKET_COPIES_DELAY_MIN_MS`, `_MAX_MS` | 1 to 5 seconds |

Static assertions in the same file reject values that break the protocol, for example a starting hop count above 15 or an MTU too small for a handshake.

## 8. Saved files

An active node uses two files. The platform creates them and the library reads and writes them by offset.

| File | Size | Holds |
|---|---|---|
| `CONFIG` | 84 bytes | Handshake counter (8), node ID (12), Ed25519 seed (32), Ed25519 public key (32) |
| `CONTACTS` | 21 bytes per contact, 10,500 at the default | For each slot: in use (1), node ID (12), highest handshake counter seen from that contact (8) |

The seed is the only secret. Protect this storage accordingly. The handshake counter is written to the file before the handshake packet is sent, so a value is never used twice, even after a power loss.

## 9. Threading

Every public function and every callback (packet reception, timers) takes the platform mutex. Packets, timers and application calls may arrive at any time and from different threads.

## 10. Status

The passive node is complete. The active node can create its identity, manage contacts, send and answer handshakes, derive session keys, send messages and close sessions.

Still to do in `active/session.hpp`:

- handling received messages, confirmations and close packets (the handlers are placeholders)
- sending confirmations
- the receive window
- promoting a tentative session on the first valid data packet
- the session timers. `reschedule` and `on_timer_expiry` are placeholders.

The tests for these are in `tests/src/session.cpp` and `tests/src/integration.cpp`.
