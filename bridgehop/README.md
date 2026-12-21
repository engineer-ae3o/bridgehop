# BridgeHop protocol library

This document describes the BridgeHop protocol library: what it does, how a message travels through it, how to put it on a device and what each part of the code is for. It does not depend on any particular hardware or radio.

The protocol itself is defined in `PROTOCOL_SPEC.md`. This document explains the library in plain terms and does not repeat every detail of the spec. Where the two disagree, the spec is right. Section numbers in brackets, like (spec 7.4), point into the spec.

## 1. Scope

The library is header only, written in C++23. It implements:

- packet formats
- sessions and handshakes
- sending and receiving messages
- relaying and duplicate suppression
- delivery confirmation

It does not contain a radio driver, a timer, a filesystem, a random number source or any cryptographic code. The device supplies those (section 5). The library does not allocate memory while running. All storage is fixed in size and set by `utils/config.hpp`.

The library only runs on little endian systems. This is checked when it is compiled.

## 2. How it works

This section follows one message from one device to another. Details and exact rules are in the spec.

### 2.1 Identity and contacts

An active node makes a random 32 byte secret (the seed) the first time it starts. Its public key is worked out from the seed, and its node ID is the first 12 bytes of the hash of that public key. People give each other node IDs. That is how they become contacts.

Contacts are mutual. A node ignores handshakes from anyone who is not in its contact list. The list holds up to 500 contacts by default.

Packets carry only the first 4 bytes of the sender's and the receiver's ID (the prefix), to save space. A prefix is only a hint. Every check uses the full 12 byte ID. If two nodes share a prefix, the wrong one simply fails its check and relays the packet like any other (spec 4.1).

### 2.2 Flooding

Every packet is flooded. When a node hears a packet it has not heard before, it does the following:

1. It remembers a short hash of the packet in its duplicate cache. If the hash is already there, the packet is dropped.
2. If the node is active and the packet is for it, it processes the packet and does not relay it.
3. Otherwise it lowers the hop count by one, waits a random time (0 to 5 seconds by default) and sends the packet again. A packet with a hop count of 0 is heard but not sent on.

The random wait spreads out the nodes that all heard the packet at once, so they do not all talk at the same moment. The duplicate cache stops packets going round in circles. A node also puts its own packets in the cache before sending them, so it does not relay its own packet when a neighbour sends it back.

A relay does not read, check or understand a packet beyond this. That is why a passive node never needs updating: it only needs the hop count, the version and the packet type, and those never move.

### 2.3 Starting a conversation (the handshake)

Two contacts talk through a session. To start one, the two sides run a handshake, which is one packet each way:

1. The initiator makes a new temporary key pair and sends a signed handshake packet.
2. The responder checks it, makes its own temporary key pair, and sends back a signed handshake packet.
3. Both sides now work out the same shared secret and derive from it the keys used for this session only. Each direction has its own key.

A node checks a handshake in this order and drops it silently if any check fails: the sender is a contact and the packet is for me, the handshake rate limit has passed, the handshake counter is higher than the last one seen from that contact, the public key matches the sender's ID, and the signature is valid.

The handshake counter is a number that only goes up and is saved in flash before each handshake is sent. It stops an old recorded handshake being replayed later. The rate limit (5 seconds per contact by default) stops one contact from forcing a node to do cryptographic work over and over.

If both sides start a handshake at the same moment, the node with the lower ID stays the initiator and the other node answers it (spec 7.6).

### 2.4 Sending a message

Once the session is established, a message is encrypted and authenticated with AES-128-CCM and sent as one data packet. Each packet carries a counter. The counter makes sure the same key and nonce are never used twice. The receiver keeps a 64 packet window of the counters it has accepted, so packets can arrive out of order, a lost packet leaves a gap that does not matter, and a replayed packet is rejected.

The sender keeps a table of messages waiting for confirmation, with a local number for each. The number is never sent over the air.

### 2.5 Confirmation

The receiver of a valid message sends back a confirmation. The confirmation holds the tag of the message it confirms, encrypted, so only the sender can read it and it cannot be forged. It is sent as three identical copies (by default) a few seconds apart, because it is a packet like any other and can be lost. The copies are identical, so each node relays only the first one it hears.

If no confirmation arrives within 120 seconds (by default), the sender reports the message as unconfirmed. Unconfirmed does not mean not delivered. The message may have arrived with every copy of its confirmation lost. The session stays open and the application decides whether to send the message again. A message sent again is a new message.

### 2.6 Replacing and closing sessions

A new handshake from a contact that already has a working session does not replace that session straight away. It creates a tentative session beside it. The old session is replaced only when the first data packet arrives that is valid under the new keys. This means a recorded or delayed handshake cannot break a working session (spec 7.4).

A session ends when:

- the application closes it
- nothing has been exchanged for an hour (the idle timeout)
- the session table is full and this session has been idle the longest

The node then sends a close packet with the reason and erases the keys. A close packet is not confirmed and not repeated. If it is lost, the other side keeps its half of the session until its own idle timeout.

## 3. Node roles

**Passive node** (`passive/node.hpp`). Relays only. It needs a transport, a timer, a mutex, a random number source, SHA256 and a clock. It has no identity and uses no storage.

**Active node** (`active/node.hpp`). Has an identity, a contact list and sessions. It relays like a passive node. It needs everything a passive node needs, plus a filesystem and the rest of the cryptography.

## 4. Layout

| Path | What it is |
|---|---|
| `passive/node.hpp` | The passive node |
| `active/node.hpp` | The active node. This is the public interface for an active device. |
| `active/session.hpp` | Handshakes, sessions, sending, receiving and the session timers |
| `active/filesystem.hpp` | The contact list and the handshake counter saved for each contact |
| `active/rate_limit.hpp` | The handshake rate limit table |
| `active/types.hpp` | Events, the config struct and the two saved file layouts |
| `utils/platform.hpp` | The platform requirements, written as C++ concepts |
| `utils/config.hpp` | Settings you may change (section 8) |
| `utils/constants.hpp` | Values fixed by the protocol. Do not change them. |
| `utils/types.hpp` | Error codes, IDs, keys, and the signed and authenticated data layouts |
| `utils/packet.hpp` | Packet header and payload layouts |
| `utils/cache.hpp` | The duplicate cache |
| `utils/relay.hpp` | The duplicate hash and the relay step |
| `utils/timer.hpp` | Relay timers and session timer slots |
| `utils/mutex.hpp` | A scoped lock around the platform mutex |
| `utils/common.hpp` | Small helpers |
| `PROTOCOL_SPEC.md` | The protocol specification |

Put the `bridgehop/` directory on your include path. Headers are then included as `active/node.hpp`, `utils/config.hpp` and so on. The CMake target `bridgehop` (an interface library) does this for you.

## 5. What the platform provides

The library never talks to hardware. Each thing it needs is described as a C++ concept in `utils/platform.hpp`. A type that does not satisfy its concept does not compile, and the comments in that file say exactly what each function must do.

| Piece | Concept | What it does |
|---|---|---|
| Transport | `transport` | `init` registers the function to call when a packet arrives, `deinit` removes it, `transmit` sends one packet. |
| Timer | `timer` | One-shot timers. `create_start_timer` returns a handle, `delete_timer` cancels. |
| Filesystem | `filesystem` | `read` and `write` at an offset in the two files in section 9. Active nodes only. |
| Mutex | `mutex` | `take` and `give`. Blocks until free. |
| AES-128-CCM | `aes_128_ccm` | `encrypt` and `decrypt` with an 8 byte tag. |
| Ed25519 | `ed25519` | Public key from seed, sign, verify. |
| X25519 | `x25519` | Make a key pair, work out the shared secret. Reports an all zero secret. |
| Random numbers | `rng` | Fill a buffer with secure random bytes. |
| SHA256 | `sha256` | `hash` (with a salt) and `hkdf`. |
| System | `system` | `now_ms` (a 32 or 64 bit tick) and `secure_memset`. |

Things to know:

- The transport MUST hand over only packets that passed the radio's own integrity check (the CRC). The protocol has no checksum of its own.
- Received packets MUST be passed to the library from a thread, not from an interrupt handler, because handling a packet involves cryptography. If your radio signals reception from an interrupt, defer to a thread first (spec 10).
- The library asks for timers: one for each session and one for each packet waiting to be relayed. That is `MAX_ACTIVE_SESSIONS + MAX_PENDING_PACKETS_TO_RELAY` for an active node (28 by default) and `MAX_PENDING_PACKETS_TO_RELAY` for a passive node (20 by default). The platform must be able to provide that many at once. If it cannot create a timer, the library drops the packet.
- Every device in a network MUST use the same `TRANSPORT_MTU_BYTES`. There is no way to agree on it over the air.
- The tick returned by `now_ms` can be 32 or 64 bits. It changes the node size (section 7).

## 6. Using the library

### 6.1 Passive node

```cpp
bhop::passive::config_t<transport, timers, mutex> cfg{};
bhop::passive::node_t<transport, timers, mutex, rng, sha256, system> node(cfg);
node.init();
```

After `init`, the node relays by itself whenever the transport hands it a packet. There is nothing else to call.

### 6.2 Active node

```cpp
using node_t = bhop::active::node_t<transport, filesystem, timers, mutex,
                                    aes, ed25519, x25519, rng, sha256, system>;

bhop::active::config_t<transport, filesystem, timers, mutex> cfg{};
cfg.is_first_boot = first_boot;   // true only the very first time this device starts
cfg.event_sink    = on_event;     // required
cfg.arg           = &my_app;      // passed back to the event sink

node_t node(cfg);
node.init();
node.add_contact(peer_id);
auto id = node.send(peer_id, message);
```

On the first boot the node makes its identity and saves it. On every other boot it loads the identity and checks it. If the check fails, `init` returns `ERR_INVALID_CREDENTIALS`.

The functions of the active node:

| Function | What it does |
|---|---|
| `init`, `deinit` | Start and stop the node. `deinit` closes all sessions. |
| `add_contact`, `delete_contact` | Manage the contact list. Deleting a contact closes its session. |
| `is_contact_stored`, `get_num_contacts` | Ask about the contact list. |
| `open(peer)` | Start a session. Returns at once. The result arrives as an event. |
| `close(peer, force)` | Close a session. A session that is still pending has no keys yet, so it can only be dropped, which needs `force = true`. |
| `send(peer, message)` | Send one message. Returns a message ID, or an error. |
| `get_our_node_id` | The 12 byte node ID to give to other people. |
| `get_debug_counter` | How many packets were dropped because a check failed. |

Rules for `send`:

- If there is no session with the peer, `send` starts a handshake and returns `ERR_SESSION_PENDING`. The library never holds a message for you. Send again after the `SESSION_OPENED` event.
- A message cannot be empty and cannot be longer than `MAX_MESSAGE_SIZE_BYTES` (the MTU minus 22, so 233 by default). Otherwise it returns `ERR_INVALID_SIZE`.
- If the table of messages waiting for confirmation is full, it returns `ERR_NO_FREE_MESSAGE_SLOTS`.
- The message ID it returns is local only. It is never sent. It is reused once the message is confirmed or has failed.

Every function except `init` returns an error if the node is not initialized. `open`, `close` and `send` return `ERR_CONTACT_NOT_EXIST` for a peer that is not a contact.

## 7. Memory use

The library uses fixed memory only. These sizes are for the default settings, measured with the minimal stand-in platform in `../main.cpp`, so they are the library's own state. They are approximate.

| | 32-bit ticks | 64-bit ticks |
|---|---|---|
| Active node | 26,288 bytes | 29,584 bytes |
| Passive node | 11,632 bytes | 13,680 bytes |

What takes the space:

- **Duplicate cache.** 512 entries. Each holds an 8 byte hash and a timestamp, so 12 bytes with a 32-bit tick and 16 bytes with a 64-bit tick. That is 6,144 or 8,192 bytes, and it is more than half of a passive node.
- **Relay buffers.** 20 packets of up to 255 bytes each, 5,100 bytes, kept while they wait for their random delay.
- **Session table** (active node). 8 sessions, each with its keys, its receive window and its table of 16 messages waiting for confirmation.
- **Rate limit table** (active node). 20 peers.

Contacts are not kept in memory. They live in the filesystem (section 9).

The settings in section 8 set the sizes. A smaller cache or fewer relay buffers saves memory, but the node then forgets packets sooner or can relay fewer packets at once, and a duplicate may slip through. On a very small passive node, shrink these two first. Running the test executable prints the sizes for the current build.

## 8. Settings

Settings are constants in `utils/config.hpp`. Read the matching part of the spec before changing any of them.

| Setting | Default | What it does |
|---|---|---|
| `TRANSPORT_MTU_BYTES` | 255 | Largest packet. Must match on every device. |
| `STARTING_HOP_COUNT` | 10 | Hop count of every packet a node creates (0 to 15). |
| `DEDUPE_CACHE_SIZE` | 512 | Number of packet hashes remembered. |
| `DEDUPE_CACHE_ENTRY_TIMEOUT_MS` | 120 seconds | How long a hash is remembered. |
| `PROPAGATION_DELAY_MIN_MS`, `_MAX_MS` | 0 to 5 seconds | Random wait before relaying. |
| `MAX_PENDING_PACKETS_TO_RELAY` | 20 | Packets waiting to be relayed at one time. |
| `MAX_ACTIVE_SESSIONS` | 8 | Sessions at one time. |
| `MAX_MESSAGES_SEND_ALLOWED` | 16 | Messages waiting for confirmation, per session. |
| `MAX_CONTACTS` | 500 | Size of the contact list. |
| `HANDSHAKE_TIMEOUT_MS` | 60 seconds | How long a handshake can stay unfinished. |
| `MESSAGE_ACK_TIMEOUT_MS` | 120 seconds | How long to wait for a confirmation. |
| `SESSION_IDLE_TIMEOUT_MS` | 1 hour | Silence before a session is closed. |
| `RATE_LIMIT_INTERVAL_MS` | 5 seconds | Minimum time between accepted initiator handshakes from one peer. |
| `MAX_PEERS_TO_RATE_LIMIT` | 20 | Size of the rate limit table. |
| `NUM_OF_MESSAGE_ACK_PACKET_COPIES` | 3 | Copies of each confirmation. |
| `MESSAGE_ACK_PACKET_COPIES_DELAY_MIN_MS`, `_MAX_MS` | 1 to 5 seconds | Wait between confirmation copies. |

Static assertions in the same file reject values that would break the protocol, for example a starting hop count above 15 or an MTU too small to carry a handshake.

`utils/constants.hpp` holds the values the protocol itself fixes: packet sizes, offsets, key sizes, and the version. Do not change them. A device that does can no longer talk to others.

## 9. Saved files

An active node uses two files. The platform creates them and the library reads and writes them by offset.

| File | Size | What is in it |
|---|---|---|
| `CONFIG` | 84 bytes | The handshake counter (8), the node ID (12), the Ed25519 seed (32) and the Ed25519 public key (32) |
| `CONTACTS` | 21 bytes per contact (10,500 with the default 500) | For each slot: in use (1), node ID (12), and the highest handshake counter seen from that contact (8) |

The seed is the only secret. It is stored as it is, so protect the storage the same way you would protect any key. If the seed is lost, the node has to start over with a new identity, and its contacts have to be given the new ID.

The handshake counter is written before the handshake packet is sent. A power loss can skip a number but cannot repeat one.

## 10. Events

The application gets news through the event sink it gives in `config_t`.

| Event | Data | Meaning |
|---|---|---|
| `SESSION_OPENED` | peer ID | A session is ready for sending. |
| `SESSION_FAILED_TO_OPEN` | peer ID | The handshake did not complete. |
| `SESSION_CLOSED` | peer ID, reason | The session ended. Reasons: closed by user, idle timeout, evicted for space, other. |
| `MESSAGE_RECEIVED` | sender ID, message | A message arrived. The data is only valid during the call, so copy it. |
| `MESSAGE_SENT` | peer ID, message ID | The peer confirmed the message. |
| `MESSAGE_SEND_FAILED` | peer ID, message ID | No confirmation in time, or the session ended first. |

The event sink is called with the library's mutex held. It MUST NOT call back into the library. Copy what you need and return, then do the real work somewhere else, for example by posting to a queue.

## 11. Threading

Every public function and every callback (packet reception, timer expiry) takes the platform mutex first. Packets, timers and application calls may arrive at any time and from different threads. The same mutex must exist from the moment the node object is created until it is destroyed.

## 12. What gets dropped and what gets reported

Failed checks do nothing visible. The packet is dropped, no reply is sent, no state changes, and an optional debug counter goes up. This covers an unknown contact, a handshake that came too soon, a bad signature, a handshake counter that is too old, an all zero shared secret, a counter outside the receive window, and a bad tag. A packet that fails its checks at the target is still relayed like any other (spec 6, 11).

The application is told about: a session that could not be set up, a session that closed, a message that was not confirmed, a message that is too large, and a refused message because the table of messages waiting for confirmation is full.

## 13. Limits

These are properties of the protocol, listed in spec 12, that are worth knowing before you build on it.

- A message is one packet. The application splits long text.
- Delivery is best effort. The protocol never sends a message again, and does not keep messages in order.
- A confirmation shows the message reached the node. It does not show that a person read it.
- Anyone listening can see who talks to whom (the prefixes), how big the packets are and when they are sent. They cannot read the messages.
- A relay does not check packets, so anyone can make a node relay junk. A forged packet fails its check at the target and changes nothing, but it still costs airtime. Jamming and flooding are limited by rate limits only.
- IDs are 12 bytes, which gives 96 bits of strength. How IDs are exchanged between people is up to the application.

## 14. Status

The passive node is complete. The active node can create its identity, manage contacts, send and answer handshakes, derive session keys, send messages and close sessions.

Still to do in `active/session.hpp`:

- handling received messages, confirmations and close packets (the handlers exist as placeholders)
- sending confirmations
- the receive window
- promoting a tentative session on the first valid data packet
- the session timers. `reschedule` and `on_timer_expiry` are placeholders.

The tests for these are in `../tests/src/session.cpp` and `../tests/src/integration.cpp`, and are switched off until the code is ready. The test vectors in spec 13 are still undecided.
