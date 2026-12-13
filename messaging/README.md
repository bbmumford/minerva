<!--
Copyright (c) 2026 Brandon Miller-Mumford.
Licensed under the MIT License; see LICENSE.
-->

# Minerva Messaging

**The canonical messaging SDK for apps on the Minerva stack.**

> Related: [Aether](https://github.com/ORBTR/aether) (wire protocol) · [Swarm](https://github.com/bbmumford/swarm) (topic transport) · [Ledger](https://github.com/bbmumford/ledger) (state directory) · [Mercury](https://github.com/bbmumford/mercury) (marketplace, first consumer)

---

## 1. Overview

`minerva/messaging` is the single, unified messaging front-door for every application built on the Minerva stack — Mercury today, future marketplace / collaboration / social apps tomorrow. It exposes one `Messenger` type that owns every chat-form capability the protocol supports: direct 1:1, group, broadcast, presence, receipts, attachments, edits, deletes, and store-and-forward relay.

There is no separate "direct chat" vs. "group chat" primitive. A `Conversation` with exactly 2 members **is** the direct-chat primitive — it always encrypts through the double ratchet with the other member, and a 3+ member Conversation through the sender-key scheme. One type, one API, one authentication path.

---

## 2. Capability matrix

| #  | Capability                              | Type / method                                                          | Underlying primitive                                                | Status |
|----|-----------------------------------------|------------------------------------------------------------------------|---------------------------------------------------------------------|--------|
| 1  | Direct 1-to-1 encrypted chat            | 2-member `Conversation`                                                | Double ratchet, session made by each member alone                   | Yes    |
| 2  | Group messaging (N &ge; 3)              | N-member `Conversation`                                                | Sender-key encryption + ORSet membership                            | Yes    |
| 3  | Broadcast channels (1 &rarr; many)      | `Broadcast` (publisher) / `SubscribeBroadcast` (consumer)              | Signed records over a swarm topic                                   | Yes    |
| 4  | Persistent history                      | `Conversation.History(since)`                                          | CRDT-backed `Sequence` + per-message log                            | Yes    |
| 5  | Signed sender auth                      | Every record signed Ed25519                                            | Author identity key                                                 | Yes    |
| 6  | Forward secrecy                         | Double-ratchet (2-member only)                                         | X25519 DH ratchet + HKDF chain + ChaCha20-Poly1305 AEAD             | Yes    |
| 7  | Message edit                            | `Conversation.Edit(msgID, newBody)`                                    | `EditOf` chain + `LatestVersion()` resolver                         | Yes    |
| 8  | Message delete (gossipable tombstone)   | `Conversation.Delete(msgID)`                                           | ORSet tombstone + `IsDeleted()`                                     | Yes    |
| 9  | File / blob attachments                 | `Messenger.Attach(ctx, content, mime, filename)`                       | Per-attachment ChaCha20 key + CID + `BlobStore`                     | Yes    |
| 10 | Typing indicators / presence            | `PresenceChannel`                                                      | LWW-Register with TTL heartbeat                                     | Yes    |
| 11 | Read receipts / delivery acks           | `ReceiptChannel`                                                       | Signed receipts in ORSet                                            | Yes    |
| 12 | Store-and-forward relay for offline     | `MessageRelay` via `Messenger.EnableRelay(role)`                       | Ring-buffer per recipient + replay on peer-online                   | Yes    |
| 13 | OTR-style deniability                   | &mdash;                                                                | &mdash;                                                             | **No — out of scope; cost &gt; benefit for this protocol** |

---

## 3. Choosing the encryption path

Every peer runs the same build, so nothing about the path is negotiated or advertised. `Conversation.Send` picks it from the conversation's shape:

- **2 members** — every send encrypts through the double-ratchet session with the other member, and is refused when that session cannot be made (a PeerID that is not an Ed25519 key, or a session with oneself).
- **3+ members** — always the sender-key path; the double ratchet does not generalise cleanly to multi-party.

### The two-member session

The Messenger makes the session the first time it sends to or opens a message from the other member, from its own identity key and the other member's PeerID; nothing is exchanged first and either member may send first.

- **Roles.** L is the member whose PeerID (lowercase hex) is the lower, H the other. `S = X25519(own identity scalar, other's identity X25519 public)`, `RK0 = SHA-256("minerva/ratchet/seed" || S)`.
- **L** draws a fresh ratchet key `E_L`; its first sending chain is `HKDF-SHA256(X25519(E_L, H's identity public), salt RK0, "minerva/ratchet/root")`, and only `E_L` starts the DH chain.
- **H** keeps its identity key as its first DH ratchet key and sends its first turn on a side chain from a fresh key `E_H0`: `HKDF-SHA256(X25519(E_H0, L's identity public), salt RK0, "minerva/ratchet/first-turn")`, header `Pub = E_H0`. The side chain never moves the root. H's first receive step answers `E_L`; it then rotates and the ratchet runs as usual.
- **Reading** a body tries, each on a copy of the session: the skipped-key cache, the receiving chain, L's first-turn chain, L's open first-turn slot, a DH receive step, and last the body as the first message of a fresh session start. When only the last opens, the other member restarted (sessions live in memory): the fresh session replaces the old one and the replacement is logged. A session-start key this process already accepted from that member is refused.
- **Signatures.** A ratchet body is read only when its message's Ed25519 author signature verifies, so a forged start needs the claimed author's own key.
- **Re-reads.** A ratchet message key serves once, so the Conversation keeps the plaintext of each ratchet message it opened and of each message it sent while the message is in History; `DecryptBody` returns it on every later read.

---

## 4. Getting started

```go
import (
    "context"
    "time"

    "github.com/aether-protocol/minerva/messaging"
)

// 1. Construct a Messenger.
m, err := messaging.NewMessenger(identity, transport)
if err != nil { /* ... */ }
defer m.Close()

// 2. Open a direct conversation (a 2-member group IS the direct primitive).
conv, err := m.OpenConversation(
    messaging.ChannelID("direct:"+peerIDHex),
    []messaging.PeerID{peerID},
)

// 3. Send: the double-ratchet session with the other member is made on first use.
msg, err := conv.Send(ctx, []byte("Hello"))

// 4. Receive.
unsubscribe := conv.Subscribe(func(incoming messaging.Message) {
    body, err := conv.DecryptBody(&incoming)
    _ = body
    _ = err
})
defer unsubscribe()

// 5. Edit.
_, _ = conv.Edit(ctx, msg.ID, []byte("Hello (edited)"))

// 6. Delete (gossipable tombstone).
_ = conv.Delete(ctx, msg.ID)

// 7. Attach a file. Attach uploads the encrypted blob and returns a reference;
//    MarshalAttachmentBody packs a text caption + the attachment into a message body.
att, err := m.Attach(ctx, fileBytes, "image/png", "photo.png")
body, _ := messaging.MarshalAttachmentBody("", []messaging.Attachment{*att})
_, _ = conv.SendKind(ctx, body, messaging.KindAttachment, "" /* replyTo */, "" /* editOf */)

// 8. Presence / typing indicator.
presence, _ := m.Presence(conv.ID(), 30*time.Second)
_ = presence.SetState(ctx, messaging.StateTyping)

// 9. Read receipts.
receipts, _ := m.Receipts(conv.ID())
_ = receipts.MarkRead(ctx, msg.ID)

// 10. Broadcast — e.g. a seller announcing shipping updates to all subscribers.
bcast, _ := m.OpenBroadcast(messaging.ChannelID("seller-updates:" + sellerID))
_, _ = bcast.Publish(ctx, []byte("Order shipped"))
```

> `OpenBroadcast` returns a publisher-owned handle; peers read the same channel via `m.SubscribeBroadcast(id, publisherPeerID)`.

---

## 5. Transport abstraction

The package is **decoupled from any specific wire**. Everything flows through the `Transport` interface, which exposes just `Publish`, `Subscribe`, and lifecycle methods against a `ChannelID`. Two concrete implementations ship:

| Transport         | Use                               | Notes |
|-------------------|-----------------------------------|-------|
| `LocalBus`        | Unit / integration tests          | In-process channel fan-out; no network, no crypto costs. Used in every `*_test.go` file in this package. |
| `sdk.SwarmTransport` | Production                  | In minerva/sdk: carries each channel as a topic on the host's swarm node (`swarm.Node`); a browser's node reaches the mesh through its relay host. |

Because the Messenger only ever speaks `Transport`, swapping the swarm node for a different topic layer (or plugging a mock for fuzz testing) is a one-line change.

---

## 6. CRDTs used

All conflict resolution lives in `minerva/crdt` — this package is strictly a consumer.

| CRDT           | Package file             | Where it appears in messaging                                 |
|----------------|--------------------------|---------------------------------------------------------------|
| `LWW-Register` | `crdt/lww_register.go`   | Presence state per peer (typing / online / away)              |
| `ORSet`        | `crdt/orset.go`          | Conversation membership, receipts, message tombstones         |
| `Sequence`     | `crdt/sequence.go`       | Ordered message log + edit chains                             |
| `HLC`          | `crdt/hlc.go`            | Hybrid-logical-clock for causal ordering of every op          |
| `GCounter`, `PNCounter` | `crdt/gcounter.go`, `crdt/pncounter.go` | Not used directly by messaging — available for apps (reactions, like counts). |

---

## 7. Persistence

Messaging records persist through Minerva's `Store` interface: file, IndexedDB, in-memory, or a tiered backend all satisfy the same shape. No backend lock-in.

Attachments persist through a `BlobStore` (see `attachments.go`), which is deliberately identical to `ledger.ContextBlobStore` — any implementation satisfying one satisfies the other. Blobs are:

1. Encrypted at rest with a **per-attachment** ChaCha20-Poly1305 key.
2. Content-addressed by the hash of the ciphertext (`EncryptedCID`) for mesh fetch.
3. Hash-stamped with the plaintext digest (`CID`) for dedupe.

The key itself rides inside the end-to-end encrypted Message body, so the blob store never sees plaintext and only intended recipients can decrypt.

---

## 8. Observability

Minerva intentionally does **not** import any specific tracing package. Consumers wire their own telemetry via a narrow hook:

```go
// Mercury (or any app) registers at SDK init.
messaging.SetMessageSentHook(func(ctx context.Context) {
    myTracer.Counter("messaging.sent").Add(ctx, 1)
})
```

The hook fires exactly once per successful `Conversation.Send` or `Broadcast.Publish`. Passing `nil` clears it. `MessagingSentCount` in Mercury's existing OTel setup is the canonical consumer; any app can shadow it.

---

## 9. Explicitly NOT supported

| Not supported                                             | Why |
|-----------------------------------------------------------|-----|
| OTR-style repudiation / deniability                       | Complex protocol surface, niche audience, conflicts with the signed-record story every other capability depends on. |
| Post-compromise group security beyond sender-key rotation | MLS-style continuous group key agreement is a major scope addition. Sender-key rotation (triggered on membership change and on a periodic schedule) covers the common "member left, rotate the key" case. |

---

## 10. Wire form

Every peer runs one build, so the wire has one form and no per-peer versions. The leading byte on every encrypted body names its encryption path (`ciphertextVersionSenderKey = 0x00`, `ciphertextVersionRatchet = 0x01`) so the decrypt path picks the branch without side-band metadata; a byte naming neither is refused.

---

## License

See the repository `LICENSE`. Copyright &copy; 2026 Brandon Miller-Mumford.
