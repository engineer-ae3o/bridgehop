# BridgeHop Protocol Specification (v1)

This document describes the BridgeHop protocol library. It does not depend on any particular hardware or radio.

MUST means required. SHOULD means strongly recommended. MAY means optional.

## 1. Scope

This document covers:

- packet formats
- cryptography
- sessions and handshakes
- relaying and duplicate suppression
- delivery confirmation
- what the library needs from the platform

BridgeHop is a multi-hop mesh messaging protocol with end-to-end encryption, forward secrecy and sender authentication. Every packet is flooded: each node that hears a packet sends it on, within a hop limit.

Delivery is best-effort. The protocol never retransmits a message on its own and does not guarantee order. When the target node receives, reassembles and verifies a whole message, it sends a confirmation back. If no confirmation arrives within the wait time, the sender reports the message as unconfirmed, closes the session, and the application decides whether to send the message again on a new session. Selective retransmission is planned for a later version.

## 2. Node roles

**Passive node.** Relays only. It has no identity and no keys. When it hears a packet it has not seen before, it lowers the hop count, waits a random time and sends the packet again.

**Active node.** Has an identity. It reads packets addressed to it and relays all others in the same way as a passive node.

There is no routing table.

## 3. Cryptography

| Purpose | Algorithm |
|---|---|
| Signatures | Ed25519. Seed 32 bytes, public key 32 bytes, signature 64 bytes (R 32, S 32) |
| Key agreement | X25519, new key pair for every handshake |
| Key derivation | HKDF with SHA256 |
| Encryption and authentication | AES-128-CCM, 12 byte nonce, 16 byte tag (nonce construction is in section 7.3) |
| Hashing | SHA256 |

Numbers longer than one byte are stored little-endian. This applies to the handshake counter, the counters used to build nonces and any other integer field, including when they are part of signed or authenticated data. Keys, signatures, IDs, tags and hashes are byte strings and are sent in the order the algorithm produces them.

## 4. Identity

- On first boot an active node creates a random 32 byte seed. The seed is the only secret that is saved.
- The Ed25519 private scalar and public key are derived from the seed. The public key is worked out at boot and kept in memory.
- The node ID is the first 16 bytes of SHA256(public key), in the order the hash produces them. Users give each other this ID.
- A node MAY save its ID. If it does, it SHOULD recompute the ID at boot and compare.
- The full public key arrives in the first handshake and is checked against the ID by hashing.
- Contacts are mutual. An active node MUST ignore a handshake from any ID that is not in its contact list. The device sets the maximum number of contacts that can be stored by any one particular node (default 500).
- Changing a node's ID without a full device reset is not supported.

## 5. Packet formats

The largest packet size (MTU) is set by the transport, and every device in a network MUST agree on it beforehand (see section 10). The sizes below assume 255 bytes (LoRa, which is the main target for BridgeHop).

### 5.1 Header (43 bytes, always plaintext)

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | hop count and reserved bits |
| 1 | 8 | packet ID |
| 9 | 1 | packet type and version |
| 10 | 1 | reserved byte (authenticated) |
| 11 | 16 | sender ID |
| 27 | 16 | target ID |

Byte 0 (not authenticated):

- bits 3 to 0: hop count
- bits 7 to 4: reserved for later versions

Byte 9 (authenticated):

- bits 7 to 4: packet type
- bits 3 to 0: protocol version (this document is version 1)

Packet types:

| Value | Type |
|---|---|
| 0 | data |
| 1 | handshake, initiator |
| 2 | handshake, responder |
| 3 | delivery confirmation (ack) |
| 4 | close |
| 5 to 15 | not assigned |

Rules:

- The hop count is 0 to 10 (configurable). A received value above this max hop count is dropped as corrupted.
- A relay changes only the hop count bits of byte 0. It passes the reserved bits of byte 0 on unchanged.
- A version 1 node sets the reserved bits of byte 0 to 0 and ignores their value on receipt. Because nothing covers them, they can be used freely by later versions.
- A packet with an unknown or unsupported version, or a packet type that is not assigned, is dropped and not relayed.
- The reserved byte at offset 10 is set to 0 by a version 1 node. A version 1 node ignores its value on receipt, but it is covered by the packet ID and by the authentication fields (5.6) exactly as received. This leaves room for later versions to use it without breaking version 1 nodes.
- The packet ID is the first 8 bytes of SHA256 over everything in the packet from offset 9 to the end: the type and version byte, the reserved byte, the sender ID, the target ID and the payload. This is one contiguous range of a valid received packet.
- Every node recomputes the packet ID and drops the packet if it does not match.
- The packet length is not in the header. The transport layer reports it.

### 5.2 Handshake payload (136 bytes, 179 bytes in total)

Used by both handshake types (initiator and responder).

| Size | Field |
|---|---|
| 8 | handshake counter |
| 32 | ephemeral X25519 public key |
| 32 | signature R |
| 32 | signature S |
| 32 | sender's Ed25519 public key |

The handshake counter is a number saved in flash on each device. It only increases. Each node saves the highest handshake counter seen from each contact. If the handshake fails, the application decides whether to retry.

The sender's Ed25519 signature covers, in order:

1. the packet type and version byte
2. the reserved byte
3. sender ID
4. target ID
5. the sender's handshake counter
6. the sender's ephemeral X25519 public key

Covering the type byte ties the signature to the role of the packet, so a captured initiator handshake cannot be replayed as a responder handshake or the other way round.

There is no ciphertext.

### 5.3 Data payload (18 bytes plus ciphertext)

| Size | Field |
|---|---|
| 16 | tag |
| 1 | total number of chunks (1 to 255) |
| 1 | chunk index (starts at 0) |
| rest | ciphertext chunk |

Each data packet has 61 bytes of overhead (43 header plus 18). At 255 bytes, a chunk carries up to 194 bytes of ciphertext.

Chunk size is the packet size minus 61. Every chunk except the last is exactly that size. The last chunk is between 1 byte and a full chunk. A chunk goes at position `index × chunk size`. The size of the whole message is only known once the last chunk arrives, because the size of the last chunk says how much ciphertext it holds and every chunk before it is full. A message cannot be empty.

The tag, total and reserved byte are the same in every chunk of one message. The message counter used for the nonce is not sent (section 7.3).

### 5.4 Confirmation payload (17 bytes, 60 bytes in total)

| Size | Field |
|---|---|
| 16 | tag |
| 1 | encrypted constant |

The constant is the single byte `0xA5`, encrypted and authenticated like any other payload.

Its value is arbitrary and carries no meaning. What a confirmation tells the receiver comes from the packet type and from the sender and target IDs in the header. The byte exists only so that the packet has a ciphertext and a tag computed with the session keys, and a valid tag is what proves the confirmation came from the peer. Any fixed byte would do the same job. A receiver whose tag check passes MAY ignore the decrypted value.

### 5.5 Close payload (17 bytes, 60 bytes in total)

| Size | Field |
|---|---|
| 16 | tag |
| 1 | reason |

The reason is the only thing encrypted. It also serves as the ciphertext that the tag is computed over, so no extra byte is needed.

Reason codes:

- 0 = closed by user (the application)
- 1 = idle timeout
- 2 = evicted for space
- 3 = confirmation timeout
- 4 = other/unknown/unspecified

### 5.6 Authenticated fields

The authentication fields as associated data are, in this order (all byte-appended):

- data: type and version byte, reserved byte, sender ID, target ID, total chunks
- confirmation: type and version byte, reserved byte, sender ID, target ID, the tag of the data message being confirmed
- close: type and version byte, reserved byte, sender ID, target ID
- handshake: not applicable here (see 5.2)

The type and version byte and the reserved byte are taken exactly as received. Byte 0 of the header (hop count and its reserved bits) is not authenticated.

The chunk index is not part of a data packet's authentication fields. A message is encrypted once and has one tag. A wrong index puts the chunks in the wrong order, and the tag check fails.

The tag of the confirmed message is not sent in the confirmation. Both sides already have it, and putting it in the associated data ties each confirmation to exactly one message.

## 6. Relaying and duplicate suppression

Every node keeps a duplicate cache of packet IDs.

| Setting | Default |
|---|---|
| Cache size | 2048 entries (configurable) |
| Entry lifetime | 120 seconds since the packet was first heard |
| When full | evict the oldest entry |
| Delay before relaying | random, 0 to 250 ms (configurable) |

When a packet arrives, every node does this, in order:

1. Look the packet ID up in the cache. If it is there, drop the packet. This applies to every node, including the target.
2. Check the version, that the packet type is assigned, and the hop count (not above the maximum (the default of 10)). Drop the packet if any is wrong.
3. Recompute the packet ID and drop the packet if it does not match the one in the packet's header.
4. Add the packet ID to the cache.
5. If this is an active node, the target ID is its own ID (that is, it is the target of the packet) and it has the sender's ID saved already, process the packet. Drop if it is the target but does not have the sender's ID saved.
6. If this is an active node and the target ID is not its own ID (that is, it is not the target of the packet) or this is a passive node, relay the packet following step 7 below.
7. If the hop count is 0, drop the packet. Otherwise lower the hop count by one, wait a random delay within the given interval and retransmit the packet again.

Before a node transmits any packet, whether it created the packet or is relaying it, it adds the packet ID to its own cache. Without this, the node would hear its own packet come back from a neighbour, take it for a new packet and relay it again. For a packet the node created, the ID is added without looking it up first.

A node MAY cancel a pending relay if it hears the same packet from another node first.

## 7. Sessions

An active node can have several sessions at once, one per peer. The maximum number is a setting.

A session holds:

- the peer's ID
- a send key and send IV
- a receive key and receive IV
- four counters, all starting at 0 (section 7.3): send data, send ack, receive data and receive ack
- the time of last activity
- the session state

### 7.1 States

There are 3 session states: `NONE`, `PENDING` and `ESTABLISHED`.
They have different meanings depending on who initiated the session.

#### Initiator:

1. `NONE`: No session exists with another peer yet.
2. `PENDING`: We have sent an initiation handshake packet to another peer and await its response.
3. `ESTABLISHED`: The peer has replied with its responder handshake packet and we have derived the session keys. We are free to start sending messages to this peer.

#### Responder:

1. `NONE`: No session exists with another peer yet.
2. `PENDING`: Another peer has sent an initiation handshake packet to us and we have replied with our responder handshake packet. We have derived the session keys. We await the first data packet from this peer.
3. `ESTABLISHED`: The initiator has sent the first data packet to us. We are free to start sending messages to this peer.

### 7.2 Handshake steps

1. Before starting a handshake, a node looks for an established session with the target. If one exists, it uses it.
2. The initiator makes a new X25519 key pair, increases its saved handshake counter, signs, and sends a handshake packet of the initiator type. The session is pending.
3. The responder checks the handshake (see below). If it passes, it makes its own key pair, derives the keys, increases its own handshake counter and sends a signed handshake packet of the responder type. The session is tentative.
4. The initiator checks the response (a responder type handshake from the peer it has a pending session with, addressed to it) against its own handshake counter, derives the keys, and the session is established.

Checks on a received handshake, in order:

1. The sender is in the contact list and the target ID is mine.
2. The handshake counter is higher than the last one saved for that sender.
3. SHA256(public key) starts with the sender ID.
4. The signature is valid.

The new handshake counter is saved to the contact's record only after all four checks pass. Failed checks drop the packet silently. A responder type handshake from a peer with whom there is no pending handshake is dropped.

### 7.3 Key derivation, nonces and counters

**Key derivation**

1. Shared secret = X25519(their ephemeral public key, my ephemeral private key).
2. HKDF extract: salt is the initiator's handshake counter followed by the responder's handshake counter, byte appended in order. Input key material is the shared secret.
3. HKDF expand: info is the initiator ID, the responder ID, the initiator's ephemeral public key and the responder's ephemeral public key. Output length is 56 bytes.
4. The 56 bytes are split into: initiator-to-responder key (16), initiator-to-responder IV (12), responder-to-initiator key (16), responder-to-initiator IV (12).
5. The initiator-to-responder key and IV are the initiator's send key and IV and the responder's receive key and IV. The responder-to-initiator key and IV are the responder's send key and IV and the initiator's receive key and IV. Each side sends with its own direction's key and IV and receives with the other.
6. The ephemeral private key is erased once the keys are derived.

**Nonce**

The nonce is the 12 byte IV XOR a 12 byte value built as:

| Size | Field |
|---|---|
| 7 | zero padding |
| 1 | type tag |
| 4 | counter, little-endian |

The type tag values chosen are arbitrary. We just need values to associate with the different nonces to give us unique nonces per type:

| Packet | Type tag | Counter used |
|---|---|---|
| data | 0xAB | the data counter of that direction |
| confirmation | 0xCD | the ack counter of that direction |
| close | 0xEF | always 0 |

**Counters**

- Each direction of a session has a data counter and an ack counter. They start at 0 when the keys are derived. The first message or confirmation sent in a direction uses 0, the next uses 1, and so on.
- A data message uses one data counter value, however many chunks it has. A confirmation uses one ack counter value.
- Counters are never sent. Both sides count in step, and a packet whose nonce does not match the receiver's counter fails its tag check. This is also how old and replayed packets are rejected.
- The sender advances a counter immediately after it seals a packet with it, whether or not the packet is ever received or confirmed. The receiver advances a counter only after the tag check on the packet passes. A failed tag check changes no state.
- The type tag is part of the nonce, so the data counter and the ack counter can hold the same value without ever making the same nonce. They count independently. A confirmation can therefore never be rejected because of the order in which it arrives relative to the chunks of a data message going the other way.
- A close packet always uses tag value 0xEF and counter 0. At most one close packet is ever sent with a given set of session keys, because the keys are erased as soon as it is sent. The nonce is therefore never used twice with the same key. A close packet does not depend on the state of any counter, so the peer can open it even if the counters of the two sides are out of step.
- The two directions have their own keys and IVs, so their counters do not interact.
- A (key, nonce) pair MUST NEVER be used twice.
- A node MUST start a new handshake before either of its send counters reaches 4,294,967,295 (moot for most applications).

### 7.4 Replacing a session

A handshake from a contact that passes every check replaces any existing session with that contact.

1. The old session stays until the new handshake has passed all checks.
2. The swap then happens in one step: new keys and IVs, all four counters set to 0.
3. Half-assembled messages from that peer are discarded and the application is told.
4. Messages waiting for confirmation on the old session are reported as failed.

### 7.5 Closing a session

A node closes a session by sending a close packet, then erasing the session keys.

A node sends a close when:

- the application closes the session
- the idle timeout ends
- the session is evicted to free a slot
- a message goes unconfirmed (section 9)

The close packet is sealed with the send key, tag 0xEF and counter 0 (section 7.3). It carries the reason, encrypted and authenticated (5.5).

When a node receives a close packet, it checks the tag under the session's receive key, tag 0xEF and counter 0. If it passes:

1. The session is erased.
2. Half-assembled messages from that peer are discarded and the application is told.
3. Messages waiting for confirmation are reported as failed.
4. The application is told the session was closed by the peer, with the reason.

A close packet is not confirmed and is not repeated. A close packet that fails its checks is dropped silently. If a close packet is lost, the peer keeps its half of the session until the idle timeout, but the sender can no longer use it. Any handshake between the two replaces it.

When the session table is full and a new session is needed, the session idle the longest is closed with reason 2.

### 7.6 Simultaneous handshakes

If a node has a pending handshake to X and a handshake of the initiator type arrives from X, it is a competing initiation. The node with the lower ID stays the initiator, comparing the two IDs as unsigned byte strings starting from the first byte. If my ID is lower, I ignore theirs. If my ID is higher, I drop my pending handshake and answer theirs.

A handshake of the responder type from X is the response to my pending handshake and is handled by step 4 of section 7.2.

### 7.7 Timeouts

| Timer | Default | Meaning |
|---|---|---|
| Handshake timeout | 60 seconds | A pending or tentative session that has not completed is dropped. The initiator reports the failure. |
| Session idle timeout | 1 hour | No valid data, confirmation or close in either direction. The session is closed. |
| Reassembly timeout | 45 seconds (30 to 60 allowed) | Starts when the first chunk arrives. An incomplete message is discarded and the application is told. |
| Confirmation wait | 120 seconds | See section 9. |

Handshake processing is rate-limited per sender and in total.

## 8. Sending and receiving data

A session carries traffic in both directions. A node MUST be able to send and receive on the same session at the same time, with one message pending in each direction. The protocol does not care whether the radio underneath can transmit and receive at once.

Only one message per direction can be pending (sent but neither confirmed nor failed) on a session at any time. A node MUST NOT start a second message to a peer until the first has been confirmed or has failed, and refuses to send it. The counters (section 7.3) rely on this.

**Sending.**

1. Make sure there is no message already waiting for confirmation from this peer, and that the message is not empty and not larger than the maximum size.
2. Encrypt the whole message once with AES-CCM, using the send key, the nonce from the data type tag and the send data counter, and the data authentication fields.
3. Advance the send data counter.
4. Split the ciphertext into chunks.
5. Send each chunk as its own packet with the same tag and total, and its own index.

The largest message is the number of chunks allowed times the chunk size. Default is 16 chunks (3,104 bytes at 255 bytes per packet).

All devices in a network must use the same packet size (section 10), because the receiver finds the place of a chunk from the chunk size.

**Receiving.**

1. Find the session by sender ID.
2. Collect chunks of the message in progress from that peer, by index. Check total, index and size against 5.3. Only one message per peer is assembled at a time.
3. Every chunk of a message carries the same tag, total and reserved byte. If chunks of the message in progress disagree on any of these, or two different chunks arrive for the same index, there is no way to tell which is genuine. The message is discarded and nothing else changes.
4. When every chunk is present, join them, decrypt with the receive key and the nonce from the data type tag and the receive data counter, and check the tag.
5. After the tag passes: advance the receive data counter, refresh the session timer, give the message to the application and send a confirmation.

A failed tag changes no state, and the buffer is freed.

When the reassembly timeout ends with chunks missing, the buffer is freed and the application is told the message was incomplete. The number of messages assembled at once is limited per peer (one) and in total.

## 9. Delivery confirmation

A confirmation tells the sender that the target node received every chunk, put them together, decrypted the message and the tag was valid.

**Receiver.**

1. After step 5 of section 8 succeeds, send a confirmation to the sender.
2. The confirmation is sealed once, with the send key, the nonce from the ack type tag and the send ack counter, and the confirmation authentication fields. The send ack counter is then advanced.
3. Send 3 copies by default, with a random gap of 1 to 5 seconds between copies. The copies are byte-for-byte identical, so they have the same packet ID. A node that has already heard one copy drops the rest, and a copy only helps where an earlier one was not heard.
4. No confirmation is sent for a duplicate, a replay or a message that failed a check.
5. A confirmation (message ack) is not confirmed.

**Sender.**

1. The message is waiting for confirmation from the moment it is sealed. After the last chunk has been transmitted, start a timer of 120 seconds (configurable).
2. Track the message waiting for confirmation by peer. There is at most one per session.
3. When a confirmation arrives, open it with the receive key, the nonce from the ack type tag and the receive ack counter, and the confirmation authentication fields (using the tag of the message waiting). If it is valid, report the message as confirmed and advance the receive ack counter. A valid confirmation also refreshes the session timer. If no message is waiting, the confirmation is dropped.
4. Later copies of the same confirmation are identical packets, so the duplicate cache drops them. If the cache has already forgotten them, they fail the tag check because the receive ack counter has moved on.
5. When the timer ends, send a close packet with reason 3 and erase the session, and report the message as unconfirmed (send failed) to the application. The application decides whether to send the message again.

The session is erased because the counters are never sent. A message or confirmation that does not arrive leaves the counters of the two sides out of step, and neither side can then authenticate anything from the other until the session ends. Sending again with the same counter is not an option either, because that would use the same nonce with the same key for different data. A new session is the only safe way to recover. Selective retransmission is planned for a later version.

The number of messages waiting for confirmation at once is at most the maximum number of open sessions, one per open session.

## 10. Platform requirements

| Piece | What it does |
|---|---|
| Transport | Sends a packet. Received packets are passed to the library with optional signal information. Reports the size of the received packet. |
| Clock | Returns a steadily increasing time in milliseconds |
| Scheduler | Runs a callback after a delay with the option to cancel a callback |
| Random numbers | Fills a buffer with secure random bytes |
| Crypto | SHA256, HKDF-SHA256, Ed25519 (public key from seed, sign, verify), X25519 (make key, agree), AES-128-CCM (seal, open), memory wipe |
| Mutual exclusion | Keeps the library's state safe from concurrent access. Packets, timers and application calls can all arrive at any time. |
| Identity and contacts | Loads and saves the seed. Looks up a contact by ID. Reads and writes the last handshake counter seen from a contact. Reads and writes this device's handshake counter. |
| Event sink | Receives: message received, message incomplete, session opened, session closed (with reason), send result (confirmed, unconfirmed) |

Packet size: all devices in a network MUST agree beforehand on the largest packet size (MTU) of the transport. The protocol has no way to negotiate it. Chunk sizes (5.3) come from it, so devices with different values cannot reassemble each other's messages.

Received packets MUST be passed to the library from a thread context, not from an interrupt handler, because handling a packet involves several checks and cryptographic work. If the underlying transport signals reception from an interrupt, the platform defers to a thread first and calls the library from there. The library has no scheduler of its own for this.

Settings chosen at build or start: node role, max (starting) hop count, cache size, relay delay, confirmation copies and gap, all timeouts, maximum sessions, maximum chunks, maximum messages waiting for confirmation.

A passive only build needs the transport, clock, scheduler, random numbers, SHA256 and mutual exclusion.

## 11. Errors and drops

Dropped silently, with no reply: unknown version, unassigned packet type, hop count above the maximum, wrong packet ID, unknown contact, bad signature, bad tag. Each increments an optional debug counter. A replayed or stale data, confirmation or close packet is a bad tag, because its nonce no longer matches the receiver's counters.

Reported to the application: no session could be set up, message incomplete, message unconfirmed (treated as a message send fail), session closed, message too large.

## 12. Security summary and limits

- Messages are encrypted and authenticated. Keys are new for every session.
- Senders are authenticated by signature over the handshake.
- Old handshakes are rejected by the handshake counter. Old data, confirmations and closes are rejected because their nonce no longer matches the receiver's counters.
- The ID is tied to the public key by a hash.
- Sender ID, target ID, packet type, version and the reserved byte are covered by the authentication fields (the signature for handshakes), as is the tag of the message a confirmation refers to.
- Sender ID, target ID, packet type, packet size and timing are visible to anyone listening.
- The hop count and the reserved bits of byte 0 are not covered by anything, so an attacker can change them in a copy of a packet.
- The packet ID is an unkeyed hash. It catches corruption, but an attacker who alters a packet can recompute it.
- A forged or conflicting chunk can make a receiver discard a message (section 8). The sender then sees the message as unconfirmed.
- Jamming, handshake flooding and battery drain are limited by rate limits only.
- A confirmation shows the node received the message. It does not show that a person read it.

## 13. Test Vectors

Still undecided.
