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

BridgeHop is a multi-hop mesh messaging protocol with end-to-end encryption, forward secrecy and sender authentication. Every packet is flooded: each node that hears a packet sends it on, until its hop count runs out.

Delivery is best-effort. A message is a single packet, and messages are independent of each other: losing one does not affect any other message or the session. The protocol never retransmits a message on its own and does not guarantee order. When the target node receives and verifies a message, it sends a confirmation back. If no confirmation arrives within the wait time, the sender reports that message as unconfirmed to the application. The session stays open. The application decides whether to send the message again (as a new message). A message that does not fit in one packet must be split by the application.

### 1.1 Terms

**Application.** The project/product that makes use of the library. For example, a project with a display would use a library like lvgl, and the code written on top of lvgl is its application. Here, the application is the code that uses BridgeHop.

**Device.** The physical build that runs an application that uses the BridgeHop protocol. A device is either an active node or a passive node (section 2).

**Message.** The data the application gives the library to send to one peer. A message is carried by exactly one data packet.

**Ed25519 Seed.** The 32-byte Ed25519 private key as defined in RFC 8032, section 5.1.5."

## 2. Node roles

**Passive node.** Relays only. It has no identity and no keys. When it hears a packet it has not seen before, it lowers the hop count, waits a random time and sends the packet again.

**Active node.** Has an identity. It reads packets addressed to it and relays all others in the same way as a passive node.

An active node only replies to packets that target it and match its version. It does not reply to packets of a version it does not support. It still relays them (section 6). Keeping active nodes up to date with the latest protocol version is a matter for the device and its application.

Passive nodes cannot be updated once deployed. For that reason, the relay rules in section 6 apply to every version of the protocol and never change.

## 3. Cryptography

| Purpose | Algorithm |
|---|---|
| Signatures | Ed25519. Seed 32 bytes, public key 32 bytes, signature 64 bytes (R 32B, S 32B) |
| Key agreement | X25519, new key pair for every handshake |
| Key derivation | HKDF with SHA256 |
| Encryption and authentication | AES-128-CCM, 12 byte nonce, 8 byte tag (nonce construction is in section 7.3) |
| Hashing | SHA256 (salt prefixed) |

Numbers longer than one byte are stored little-endian. This applies to the handshake counter, the session counter and any other integer field, including when they are part of signed or authenticated data. Keys, signatures, IDs, tags and hashes are byte strings and are sent in the order the algorithm produces them.

## 4. Identity

- On first boot an active node creates a random 32 byte seed. The seed is the only secret that is saved.
- The Ed25519 private scalar and public key are derived from the seed. The public key is worked out at boot and kept in memory.
- The node ID is the first 12 bytes of SHA256(public key), in the order the hash produces them. Users give each other this ID.
- A node MAY save its ID. If it does, it SHOULD recompute the ID at boot and compare.
- The full public key arrives in the handshake and is checked against the ID by hashing.
- Contacts are mutual. An active node MUST NOT process a handshake from any ID that is not in its contact list. The device sets the maximum number of contacts that can be stored by any one particular node (default 500).
- Changing a node's ID without a full device reset is not supported.
- On first boot, at the same time it derives its seed, public key and node ID, a node sets its own handshake counter to 1. When a node saves a new contact, it saves that contact's handshake counter as 0 (section 7.2).

### 4.1 ID prefix

A packet carries only the first 4 bytes of the sender's and the target's node ID (the ID prefix). The ID is already a SHA256 hash of the public key, so its first bytes are uniformly random and needs no further hashing.

A prefix is only a hint, because two nodes in range of each other can theoretically share a prefix. Every check and every authenticated field uses the full 12 byte IDs, never the prefixes:

- A node looks at a packet when the target prefix equals the first 4 bytes of its own ID. It then uses its own full 12 byte ID as the target, and, as the sender, the full 12 byte ID of each contact whose ID starts with the sender prefix (usually one).
- If a packet was meant for B, and C shares B's prefix, both B and C look at it. C's check fails, because the signature or tag was made over B's full ID. C does not treat the packet as its own and relays it like any other packet. Only B's check passes.
- When more than one contact or session matches a sender prefix, the node tries each of them. The signature (for handshakes) or the auth tag (for everything else) decides which one is right.

## 5. Packet formats

The largest packet size (MTU) is set by the transport, and every device in a network MUST agree on it beforehand (see section 10), because a node cannot relay a packet larger than its own MTU. The sizes below assume 255 bytes (LoRa, which is the main target for BridgeHop).

### 5.1 Header (10 bytes, always plaintext)

| Offset | Size | Field |
|---|---|---|
| 0x00 | 1 | hop count and reserved bits |
| 0x01 | 1 | packet type and version |
| 0x02 | 4 | sender ID prefix |
| 0x06 | 4 | target ID prefix |

Byte 0x00 (not authenticated):

- bits 3 to 0: hop count
- bits 7 to 4: reserved for later versions

Byte 0x01 (authenticated):

- bits 7 to 4: packet type
- bits 3 to 0: protocol version (this document is version 1)

Packet types:

| Value | Type | Type and version byte (v1) |
|---|---|---|
| 0 | data | 0x01 |
| 1 | handshake, initiator | 0x11 |
| 2 | handshake, responder | 0x21 |
| 3 | delivery confirmation (message ack) | 0x31 |
| 4 | close | 0x41 |
| 5 to 15 | not assigned | |

Rules:

- The starting hop count is a setting (0 to 15, default 10). A sender puts it in the hop count bits of every packet it creates.
- A relay lowers the hop count by one and changes nothing else in the packet. It passes the reserved bits of byte 0x00 on unchanged.
- There is no maximum hop count. A node does not drop or change a packet because of the hop count it received. A packet with a hop count of 0 is heard and processed normally but is not relayed.
- A version 1 node sets the reserved bits of byte 0x00 to 0 and ignores their value on receipt. Because nothing covers them, they can be used by later versions, but only for hints to relays, never for anything that affects security.
- A packet with an unknown version, or an unassigned packet type, is relayed and never processed (section 6).
- The packet length is not in the header. The transport layer reports it.

The default starting hop count is 10 and not the field's maximum of 15 because LoRa is a lossy transport. The chance of a packet reaching its destination is never 100%, and spread across many hops the chance of a packet surviving drops quickly, so there is no point in setting it that high.

Rules that every future version MUST keep, so that deployed relays keep working:

- The hop count stays in bits 3 to 0 of byte 0x00.
- The version stays in bits 3 to 0 of byte 0x01.
- The packet type stays in bits 7 to 4 of byte 0x01.
- Relays only need these two things and the rule in section 6. Everything else in a packet may change.

### 5.2 Handshake payload (136 bytes, 146 in total)

Used by both handshake types (initiator and responder).

| Offset | Size | Field |
|---|---|---|
| 0x0A | 8 | handshake counter |
| 0x12 | 32 | ephemeral X25519 public key |
| 0x32 | 32 | signature R |
| 0x52 | 32 | signature S |
| 0x72 | 32 | sender's Ed25519 public key |

The handshake counter is a number saved in flash on each device. It is global to the device and only increases. Each node saves the highest handshake counter seen from each contact. Section 7.2 gives the starting values and when it is saved.

The initiator's Ed25519 signature covers, in order:

1. the type (0x1) and version byte
2. the initiator's full ID (12 bytes)
3. the responder's full ID (12 bytes)
4. the initiator's handshake counter
5. the initiator's ephemeral X25519 public key

The responder's Ed25519 signature covers, in order:

1. the type (0x2) and version byte
2. the initiator's full ID (12 bytes)
3. the responder's full ID (12 bytes)
4. the initiator's handshake counter, as received in the initiation
5. the responder's handshake counter
6. the initiator's ephemeral X25519 public key, as received in the initiation
7. the responder's ephemeral X25519 public key

Items 4 and 6 tie a responder handshake to the one initiation it answers. A responder handshake cannot be used with any other initiation, so recording it and replaying it later fails signature verification.

Covering the type byte ties the signature to the role of the packet, so a captured initiator handshake cannot be replayed as a responder handshake or the other way round.

There is no ciphertext.

### 5.3 Data payload (12 bytes plus ciphertext)

| Offset | Size | Field |
|---|---|---|
| 0x0A | 4 | session counter |
| 0x0E | 8 | tag |
| 0x16 | [1...233] | ciphertext |

Each data packet has 22 bytes of overhead (10 header plus 12). At 255 bytes, a message can be up to 233 bytes. The ciphertext is as long as the message. A message cannot be empty. The largest message is MTU minus 22 bytes (233 bytes when MTU = 255B).

The session counter is the counter value used to build the nonce (section 7.3).

### 5.4 Confirmation payload (20 bytes, 30 in total)

| Offset | Size | Field |
|---|---|---|
| 0x0A | 4 | session counter |
| 0x0E | 8 | tag |
| 0x16 | 8 | ciphertext |

The ciphertext is the 8 byte tag of the data packet being confirmed, encrypted and authenticated like any other payload. The valid tag proves the confirmation came from the peer, and the encrypted tag says which message it confirms.

### 5.5 Close payload (13 bytes, 23 in total)

| Offset | Size | Field |
|---|---|---|
| 0x0A | 4 | session counter |
| 0x0E | 8 | tag |
| 0x16 | 1 | ciphertext |

The ciphertext is the 1 byte reason for closing the session.

Reason codes:

- 0 = closed by user (the application)
- 1 = idle timeout
- 2 = evicted for space
- 3 = other/unknown/unspecified (a receiver treats any value above 2 as 3)

### 5.6 Authenticated fields

For data, confirmation and close packets, the associated data of AES-CCM is the same, in this order (all byte-appended):

1. the type and version byte
2. the sender's full ID (12 bytes)
3. the target's full ID (12 bytes)
4. the session counter (4 bytes)

The type and version byte is taken exactly as received. Byte 0x00 of the header (hop count and its reserved bits) is not authenticated. Handshake packets use a signature instead (section 5.2).

The full IDs are not in the packet. Each node builds them from its own ID and the ID of its peer in the session or contact record.

### 5.7 Packet sizes (MTU 255B)

| Packet | Size |
|---|---|
| Handshake (either type) | 146 bytes (0x92) |
| Data | 22 bytes plus 1 to 233 bytes of message data |
| Confirmation | 30 bytes (0x1E) |
| Close | 23 bytes (0x17) |

## 6. Relaying and duplicate suppression

Every node keeps a duplicate cache.

The duplicate hash of a packet is the first 8 bytes of SHA256(salt followed by every byte of the packet from offset 0x01 to the end). The salt is 16 random bytes that a node picks at boot. It is not saved. Because the salt differs from node to node and is secret, nobody can make a packet whose hash collides with another packet's in the cache. The hop count byte is left out, so the same packet heard with a different hop count has the same hash.

| Setting | Default |
|---|---|
| Cache size | 512 entries (configurable) |
| Entry lifetime | 120 seconds since the packet was first heard |
| When full | evict the oldest entry |
| Delay before relaying | random, 0 to 5s (configurable) |

The packet carries no ID and no checksum of its own. Corrupted packets are dropped by the transport (section 10). A relay does not parse, check or validate a packet beyond what is listed here.

When a packet arrives, every node does this, in order:

1. If the packet is shorter than 2 bytes, drop it.
2. Work out the duplicate hash and look it up in the cache. If it is there, drop the packet. This applies to every node, including the target.
3. Add the hash of the packet (the packet ID) to the cache if this is a new packet (we haven't seen the packet before).
4. If this is an active node, the version is the one it supports, the packet type is assigned, the packet is long enough for that type, and the target prefix equals the first 4 bytes of its own ID, process the packet (sections 7, 8 and 9). If processing accepts the packet, the packet is consumed and is not relayed.
5. Otherwise (this is a passive node, the packet is for someone else, the version or type is not supported, or processing did not accept it), relay the packet following step 6.
6. If the hop count is 0, drop the packet. Otherwise lower the hop count by one, wait a random delay within the given interval and retransmit the packet.

Before a node transmits any packet, whether it created the packet or is relaying it, it adds the packet's hash to its own cache. Without this, the node would hear its own packet come back from a neighbour, take it for a new packet and relay it again. For a packet the node created, the hash is added without looking it up first. If a node was unable to create a timer to relay the packet (for reasons such as a lack of memory to allocate the necessary timer resources), it should remove it from its dedupe cache and drop the packet.

A node MAY cancel a pending relay if it hears the same packet from another node first.

A node that cannot tell if a packet is meant for it (because the version is not its own, or because a prefix matched but the checks failed) relays it. Packets that fail their checks at the target are therefore still relayed like any other packet.

## 7. Sessions

An active node can have several sessions at once, one per peer. The maximum number is a setting.

A session holds:

- the peer's full ID
- a send key and send IV
- a receive key and receive IV
- a send counter, starting at 1 (section 7.3)
- a receive window: the highest counter accepted, starting at 0, and a 64 bit map (section 7.3)
- a table of messages (or some means of identifying them) waiting for confirmation (section 9)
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
2. `PENDING` (AKA tentative): Another peer has sent an initiation handshake packet to us and we have replied with our responder handshake packet. We have derived the session keys. We await the first data packet from this peer. We do not send on the tentative session.
3. `ESTABLISHED`: The initiator has sent a data packet that passed its tag check under the new keys. We are free to start sending messages to this peer.

### 7.2 Handshake steps

1. A handshake is started because the application wants to send a message. Before starting one, a node looks for an established session with the target. If one exists, it uses it. Otherwise, the library attempts to open a session, reports the pending state of the session to the application, and later on, informs the application if the session could be setup or not. The application can then decide to try to resend the message or reopen the session. (if it failed to open)
2. The initiator makes a new X25519 key pair. It takes its handshake counter, saves the counter plus one to its filesystem, then signs and sends a handshake packet of the initiator type with the value it took. The session is pending. (A new node therefore sends 1 in its first handshake.)
3. The responder checks the handshake (see below). If it passes, it makes its own key pair, derives the keys, takes its own handshake counter and saves the counter plus one to its filesystem, then sends a signed handshake packet of the responder type with the value it took. The session is tentative. The existing session with this peer, if any, stays in force (section 7.4).
4. The initiator checks the response (a responder type handshake from the peer it has a pending session with, addressed to it, see below), derives the keys, and the session is established. The library informs the application that the session is open, and the application can now send messages on it. The library never holds or sends a message by itself.
5. The responder checks the first data packet under the new keys. When the tag passes, the session is established (section 7.4).

Both handshake counters are saved to the filesystem before the handshake packet is sent, so a value is never used twice, even after a power loss.

Checks on a received handshake, in order:

1. The sender prefix matches a contact, and the target prefix matches mine. From here on, the full 12 byte IDs are used (section 4.1).
2. For a handshake of the initiator type, the handshake rate limit interval (section 7.7) has passed since the last handshake from that sender was accepted.
3. The handshake counter is higher than the last one saved for that sender.
4. The first 12 bytes of SHA256(public key) equal the sender's full ID.
5. The signature is valid, over the fields in section 5.2.

A responder type handshake is only checked if there is a pending handshake with that peer. Otherwise it is not processed (and is relayed, section 6).

The new handshake counter is saved to the contact's record, and the time of acceptance is recorded for the rate limit, only after all five checks pass. A handshake that fails a check does not start the rate limit interval. Failed checks drop the packet silently and no state changes. Failing the checks does not stop the packet from being relayed.

**Starting values.** A node's own handshake counter starts at 1 (section 4). The counter saved for a contact starts at 0 when the node saves the contact. The first time A handshakes with B it sends 1, B has 0 saved for A, so the handshake proceeds as normal. If every node started at 0, two nodes would each see the other's counter as not greater than 0.

### 7.3 Key derivation, nonces and counters

**Key derivation**

1. Shared secret = X25519(their ephemeral public key, my ephemeral private key). If the shared secret is all zeros, the handshake MUST be rejected: the packet is dropped, no session state is created or changed, and no reply is sent. Where the rejected packet was a responder handshake, the initiator's pending session stays pending until the handshake timeout. A rejected handshake does not stop the packet from being relayed.
2. HKDF extract: salt is the initiator's handshake counter followed by the responder's handshake counter, byte appended in order. Input key material is the shared secret.
3. HKDF expand: info is the ASCII string `BridgeHop-v1` (12 bytes, no terminator), followed by the initiator's full ID, the responder's full ID, the initiator's ephemeral public key and the responder's ephemeral public key. Output length is 56 bytes.
4. The 56 bytes are split into: initiator-to-responder key (16), initiator-to-responder IV (12), responder-to-initiator key (16), responder-to-initiator IV (12).
5. The initiator-to-responder key and IV are the initiator's send key and IV and the responder's receive key and IV. The responder-to-initiator key and IV are the responder's send key and IV and the initiator's receive key and IV. Each side sends with its own direction's key and IV and receives with the other.
6. The ephemeral private key is erased once the keys are derived.

**Nonce**

The nonce is the 12 byte IV XOR a 12 byte value built as:

| Size | Field |
|---|---|
| 8 | zero padding |
| 4 | session counter, little-endian |

**Session counters**

Each direction of a session has one 4 byte counter, used by every packet sealed with AES-CCM in that direction: data, confirmation and close. There are no separate counters for each type, and no other counter state. The goal of the counter is to simply make the built nonce unique to that operation.

- The sender's counter starts at 1 when the keys are derived. A packet is sealed with the current value, the value is written into the packet, and the counter is then advanced by one. It is advanced whether or not the packet is ever received or confirmed. This keeps every nonce unique.
- The three copies of a confirmation (section 9) are one sealed packet sent more than once, and use one counter value.
- The counter is kept in memory only. A new session always has new keys, so it always starts again at 1.
- The two directions have their own keys and IVs, so their counters do not interact.
- The counter is sent in the packet. The receiver builds the nonce from it and keeps a receive window (below). It does not keep a counter of its own for the sender.
- A (key, nonce) pair MUST NEVER be used twice.

**Receive window**

The receiver keeps, for each session, `highest` (the highest counter accepted, starting at 0) and a 64 bit `bitmap`. Bit *i* of the bitmap is set if the counter `highest - i` has been accepted. Bit 0 stands for `highest` itself. The window covers the counters `highest - 63` to `highest`. At the start `highest` is 0 and `bitmap` is 1, so counter 0 counts as already seen. A sender never uses it.

For a packet with counter `c`:

1. If `c <= highest`: let `d = highest - c`. If `d >= 64` (too old) or bit `d` of the bitmap is set (already seen), this session rejects the packet. No cryptography is done. The packet is dropped, unless a tentative session exists for the peer, in which case section 7.4 says it is tried against that session.
2. Check the tag using the nonce built from `c`. If the tag fails, drop the packet. A failed tag changes no state.
3. Only after the tag passes, update the window:
   - If `c > highest`: let `s = c - highest`. If `s >= 64`, set the bitmap to 0, otherwise shift it left by `s`. Then set bit 0 and set `highest = c`.
   - Otherwise set bit `d` of the bitmap.

The window lets packets arrive out of order (flooding with random relay delays reorders packets) and lets a lost packet leave a gap without affecting any other packet. An old or replayed packet is rejected by the window or by its tag.

**Counter range**

A counter value from 1 to 4,294,967,295 can be used once in each direction. A counter never wraps in practice, so the protocol has no rekey step and no wrap handling:

- At one packet every 100 milliseconds, sent without a break, the counter would take about 13.6 years to run out. People send messages in bursts with long gaps between them, and the radio's airtime and duty cycle limits keep the packet rate of a real node far below that.
- A session does not last that long. It closes after the idle timeout (section 7.7) once the two sides stop exchanging packets, and the counter is kept in memory only, so a reboot also ends it. A new session starts again at counter 1.

### 7.4 Replacing a session

A new session replaces an existing session with the same peer only once the new session is established.

**Initiator.** When the responder handshake passes its checks, the new session is established and replaces the old one in one step.

**Responder.** A handshake that passes its checks creates a tentative session. The old session stays in force and keeps working. While a tentative session exists, a packet from that peer is tried against the old session first. If the old session rejects it for any reason, whether the receive window (section 7.3, step 1) or the tag, it is tried against the tentative session. A packet that both sessions reject is dropped. Only the session that accepts the packet updates its receive window. The tentative session becomes established when the first data packet passes its tag check under the new keys. Then the swap happens in one step: new keys and IVs, counters and windows as in a new session, and the old session is erased. If another valid initiation from the same peer arrives while a session is tentative, it replaces the tentative session. If the handshake timeout ends first (section 7.7), the tentative session is dropped and the old session is unchanged.

Between sending its responder handshake and the first data packet from the initiator, the responder still sends on the old session, if one exists. If the initiator has already replaced that session, it cannot open those packets, and they are lost. The sender sees the affected messages as unconfirmed, and the application decides whether to send them again. This is acceptable in practice because the window only lasts from the responder handshake until the initiator's first data packet, and a handshake over an existing session is uncommon.

Because a tentative session never replaces anything until a packet authenticated under the new keys arrives, a recorded or delayed handshake cannot end a working session.

In both cases, when the swap happens:

1. Messages waiting for confirmation on the old session are reported as failed (unconfirmed).
2. Copies of confirmations still to be sent on the old session are cancelled.

### 7.5 Closing a session

A node closes a session by sending a close packet, then erasing the session keys.

A node sends a close when:

- the application closes the session
- the idle timeout ends
- the session is evicted to free a slot

An unconfirmed message does not close a session (section 9).

The close packet is sealed like any other packet, with the send key, the next send counter and the authenticated fields in section 5.6. It carries the reason, encrypted and authenticated (5.5).

When a node receives a close packet, it checks the counter against the receive window and the tag under the session's receive key. If it passes:

1. The session is erased.
2. Messages waiting for confirmation are reported as failed.
3. The application is told the session was closed by the peer, with the reason.

A close packet is not confirmed and is not repeated. A close packet that fails its checks is dropped silently. If a close packet is lost, the peer keeps its half of the session until the idle timeout, but the sender can no longer use it. Any handshake between the two replaces it.

When the session table is full and a new session is needed, the session idle the longest is closed with reason 2.

### 7.6 Simultaneous handshakes

If a node has a pending handshake to X and a handshake of the initiator type arrives from X, it is a competing initiation. The node with the lower ID stays the initiator, comparing the two full 12 byte IDs as unsigned byte strings starting from the first byte. If my ID is lower, I ignore theirs. If my ID is higher, I drop my pending handshake and answer theirs.

A handshake of the responder type from X is the response to my pending handshake and is handled by step 4 of section 7.2.

### 7.7 Timeouts

| Timer | Default | Meaning |
|---|---|---|
| Handshake timeout | 60 seconds | A pending or tentative session that has not completed is dropped. The initiator reports the failure. |
| Session idle timeout | 1 hour | No valid data, confirmation or close in either direction. The session is closed. |
| Confirmation wait | 120 seconds | See section 9. |
| Handshake rate limit | 5 seconds | After a node accepts an initiator type handshake from a peer, it does not accept another initiator type handshake from the same peer until this time has passed. Handshakes that arrive sooner fail check 2 of section 7.2. |

## 8. Sending and receiving data

A session carries traffic in both directions. A node MUST be able to send and receive on the same session at the same time. The protocol does not care whether the radio underneath can transmit and receive at once.

A node can have several messages to one peer waiting for confirmation at the same time (section 9). The number is a setting chosen by the application, per session. A node keeps a table of messages sent and not yet confirmed or failed.

**Sending.**

1. Make sure there is an established session with the peer, that the message is not empty and not larger than MTU minus 22 bytes, and that the table of messages waiting for confirmation is not full. If the table is full, the node refuses to send the message and tells the application.
2. Encrypt the whole message with AES-CCM, using the send key, the nonce built from the send counter, and the authenticated fields (section 5.6).
3. Write the counter into the packet and advance the send counter.
4. Give the message a local identifier (it is never sent) and add it, with the packet's tag, to the table of messages waiting for confirmation. Send the packet as one packet.
5. After the packet has been transmitted, start the confirmation timer (section 9).

The application splits a message that is too long. Messages are independent, so the pieces are separate messages as far as the protocol is concerned.

**Receiving.**

1. Find the session by the sender prefix (section 4.1). If more than one session matches, try each.
2. Check the counter against the receive window, then the tag (section 7.3). If a tentative session exists, section 7.4 says which session is tried first and when the other one is tried.
3. If both pass: update the window, refresh the session timer, give the message to the application and send a confirmation.

A failed check changes no state.

## 9. Delivery confirmation

A confirmation tells the sender that the target node received the message, decrypted it and the tag was valid.

**Receiver.**

1. After step 3 of section 8 succeeds, send a confirmation to the sender.
2. The confirmation is sealed once, with the send key, the nonce built from the send counter, and the authenticated fields. Its plaintext is the 8 byte tag of the data packet being confirmed. The send counter is then advanced.
3. Send up to 3 copies by default (configurable), with a random gap of 1 to 5 seconds between copies. The copies are byte-for-byte identical, so they have the same duplicate hash. A node that has already heard one copy drops the rest, and a copy only helps where an earlier one was not heard.
4. No confirmation is sent for a duplicate, a replay or a message that failed a check.
5. A confirmation (message ack) is not confirmed.

**Sender.**

1. The message is waiting for confirmation from the moment it is sealed. After the packet has been transmitted, start a timer of 120 seconds (configurable) for it.
2. When a confirmation arrives, check its counter and tag as in section 7.3 and decrypt it. Compare the decrypted tag with the tags in the table of messages waiting for confirmation. If one matches, report that message as confirmed (using its local identifier) and remove it from the table. A valid confirmation also refreshes the session timer. If none matches, the confirmation is dropped.
3. Later copies of the same confirmation are identical packets, so the duplicate cache drops them. If the cache has already forgotten them, the receive window rejects them.
4. When a message's timer ends, report that message as unconfirmed (send failed) to the application, using its local identifier, and remove it from the table. The session stays open and nothing else changes. The application decides whether to send the message again. A confirmation that arrives after that is dropped.

Unconfirmed does not mean not delivered. The message may have arrived with every copy of its confirmation lost. A message sent again is a new message, and the protocol does not recognise it as a repeat.

## 10. Platform requirements

| Piece | What it does |
|---|---|
| Transport | Sends a packet. Received packets are passed to the library with optional signal information. Reports the size of the received packet. MUST deliver only packets that passed the radio's own integrity check (the CRC). |
| Clock | Returns a steadily increasing time in milliseconds |
| Timer | Runs a callback after a delay with the option to cancel the callback |
| Random numbers | Fills a buffer with secure random bytes |
| Crypto | SHA256, HKDF-SHA256, Ed25519 (public key from seed, sign, verify), X25519 (make key, agree), AES-128-CCM (seal, open) and a secure memory wipe |
| Mutual exclusion | Keeps the library's state safe from concurrent access. Packets, timers and application calls can all arrive at any time. |
| Filesystem | Creates, read and write access into necessary files on the device. |
| Event sink | Receives: message received, session opened, session failed to open, session closed (with reason), a message send successful and a message send failed (was unconfirmed by the peer) |

Packet size: all devices in a network MUST agree beforehand on the largest packet size (MTU) of the transport. The protocol has no way to negotiate it. A node cannot relay a packet larger than its own MTU, and the largest message a node can send is its MTU minus 22 bytes.

Received packets MUST be passed to the library from a thread context, not from an interrupt handler, because handling a packet involves several checks and cryptographic work. If the underlying transport signals reception from an interrupt, the platform should defer to a thread first and then call the library from there. The library has no scheduler of its own for this.

Settings chosen at build or start: node role, starting hop count, cache size, relay delay, confirmation copies and gap, all timeouts (including the handshake rate limit interval), maximum sessions, maximum contacts, maximum messages waiting for confirmation (per session).

A passive only build needs the transport, clock, scheduler, random numbers (for the duplicate hash salt), SHA256 and mutual exclusion. It needs no storage.

## 11. Errors and drops

A packet is dropped and never relayed when it is shorter than 2 bytes, when its duplicate hash is already in the cache, and when its hop count is 0 at relay time.

Every other packet that a node does not accept as its own is relayed (section 6). That includes packets of an unknown version, packets of an unassigned type, and packets that fail a check at a node that shares the target prefix.

Failed checks cause no reply and no state change: unknown contact, handshake rate limit not yet passed, bad signature, bad handshake counter, all zero X25519 shared secret, counter outside the receive window, bad tag. Each increments an optional debug counter. A replayed or stale data, confirmation or close packet is rejected by the receive window or by its tag.

Reported to the application: no session could be set up, message unconfirmed (treated as a message send fail), session closed, message too large, message refused because the table of messages waiting for confirmation is full.

## 12. Security summary and limits

- Messages are encrypted and authenticated. Keys are new for every session.
- Senders are authenticated by signature over the handshake. A responder handshake is signed over the initiation it answers, so it cannot be reused with another one.
- Old handshakes are rejected by the handshake counter. Old data, confirmations and closes are rejected by the receive window and the tag.
- A session is never replaced by a handshake alone. The new session has to authenticate a data packet first, so a recorded or delayed handshake cannot end a working session.
- The ID is tied to the public key by a hash. An ID is 12 bytes, so it has 96 bits of strength. How IDs are exchanged and how contacts are stored is up to the application.
- Packet type, version, the full sender and target IDs and the session counter are covered by the authentication fields (the signature for handshakes).
- Sender prefix, target prefix, packet type, packet size, session counter and timing are visible to anyone listening.
- The hop count and the reserved bits of byte 0x00 are not covered by anything, so an attacker can change them in a copy of a packet.
- A relay does not validate packets, and the packet has no checksum of its own (the transport's CRC is relied on). A packet that is new to a node's cache is relayed, whether it is genuine or not.
- A forged or altered packet fails its tag or signature at the target, costs the target one cryptographic check, and cannot change the state of a session.
- Tags are 8 bytes, so a blind forgery succeeds with probability 2^-64 per attempt. An attacker cannot test guesses offline and has to transmit each one, so the transport's airtime limits the guess rate. Implementations MAY drop a session after a configurable number of failed tag checks.
- Jamming, handshake flooding and battery drain are limited by rate limits only.
- A confirmation shows the node received the message. It does not show that a person read it.

## 13. Test Vectors

Still undecided.
