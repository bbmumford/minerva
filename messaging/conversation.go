/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 *
 * Conversation — many-to-many encrypted chat built on ORSet (membership)
 * plus a message log keyed by MessageID. A Conversation with 3+ members
 * encrypts with the sender-keys scheme defined in senderkeys.go; a
 * 2-member Conversation always encrypts through the double-ratchet session
 * with the other member (ratchet.go), providing forward secrecy and
 * post-compromise security.
 *
 * A Conversation with exactly 2 members IS the direct-chat primitive —
 * there is no separate DirectChannel type. 3+ member Conversations always
 * use the sender-key path because the double ratchet does not generalise
 * to multi-party trivially.
 *
 * A Conversation is the bulkhead between the pure-CRDT bookkeeping and
 * the production wire path. Every mutation (add member, send, edit,
 * delete) produces a wire Envelope that is Publish()ed via the transport;
 * peers apply the envelope locally which updates the same CRDTs. This
 * file holds the type, its wire path and History; sending, reading,
 * membership and the errors live in the conversation_*.go files.
 */
package messaging

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/bbmumford/minerva/crdt"
)

// Envelope is the wire format for every message that crosses a conversation
// topic. Kind discriminates the payload; only the relevant field is set.
type envelope struct {
	Kind      envKind            `json:"kind"`
	Message   *Message           `json:"message,omitempty"`
	MemberAdd *memberOp          `json:"memberAdd,omitempty"`
	MemberRem *memberOp          `json:"memberRem,omitempty"`
	SenderKey *envelopeSenderKey `json:"senderKey,omitempty"`
}

// envKind discriminates envelope payloads.
type envKind int

const (
	envMessage envKind = iota
	envMemberAdd
	envMemberRemove
	envSenderKey
)

// memberOp is the payload for ORSet membership mutations.
type memberOp struct {
	Peer   PeerID `json:"peer"`
	Author PeerID `json:"author"`
	At     uint64 `json:"at"` // HLC
}

// envelopeSenderKey carries a sealed sender key to one recipient.
type envelopeSenderKey struct {
	Author    PeerID   `json:"author"`
	AuthorPub [32]byte `json:"authorPub"` // curve25519 public key
	Recipient PeerID   `json:"recipient"`
	Nonce     [24]byte `json:"nonce"`
	Sealed    []byte   `json:"sealed"`
}

// ciphertextVersion is the leading byte prepended to every encrypted body
// so the decrypt path can choose between sender-key and double-ratchet.
// Version 0 = sender-key (channel-wide symmetric key). Version 1 = double
// ratchet (per-peer, per-direction forward-secret chain). The version byte
// is outside the AEAD so it is not covered by authentication; a byte naming
// neither is refused, and a byte naming the wrong one fails that branch's
// authentication.
const (
	ciphertextVersionSenderKey byte = 0x00
	ciphertextVersionRatchet   byte = 0x01
)

// Conversation is the many-to-many encrypted chat primitive. A
// Conversation with exactly 2 members models 1:1 direct messages; there
// is no separate DirectChannel type. 3+ member Conversations always use
// the sender-key path; 2-member Conversations may upgrade to double
// ratchet when both peers advertise v1-ratchet support (see Messenger's
// capability registry).
type Conversation struct {
	id       ChannelID
	identity Identity
	exchange *ExchangeIdentity
	trans    Transport
	topic    string

	// hlc drives both the membership ORSet and the message ordering.
	hlc *crdt.HLC

	mu sync.RWMutex

	// members is an ORSet of member PeerIDs. Add/remove are soft (ORSet
	// tombstone) which means history is preserved for delta-sync even
	// after a peer has left the channel.
	members *crdt.ORSet

	// log is the ordered message store keyed by MessageID. It is a plain
	// map rather than a CRDT because messages are immutable after send —
	// edits live as new messages whose EditOf points at the original;
	// deletes are tombstones on the top-level `tombstones` ORSet.
	log map[MessageID]*Message

	// order is the insertion order (MessageID list) for History().
	order []MessageID

	// tombstones records deleted MessageIDs (author-signed).
	tombstones map[MessageID]bool

	// edits indexes edits by the original MessageID so a UI can walk the
	// edit chain without scanning the whole log.
	edits map[MessageID][]MessageID

	// ratchet holds the local sender key + known peer sender keys.
	ratchet *SenderKeyRatchet

	// peerExchange maps PeerID to the curve25519 public key we use when
	// sealing sender-key envelopes. Populated whenever a peer publishes
	// their key (either on join or on sender-key rotation).
	peerExchange map[PeerID][32]byte

	// subscribers are notified when a new Message is decrypted and
	// applied. Registered via Subscribe, detached via the returned
	// unsubscribe func.
	subMu      sync.RWMutex
	subs       map[int]func(Message)
	nextSubID  int
	unsubTrans func()
	closed     bool

	// ratchetBridge is the Messenger's double-ratchet sessions, through
	// which a two-member conversation encrypts and opens every body.
	ratchetBridge ratchetBridge

	// plain keeps the plaintext of this member's own sent messages and of
	// the ratchet messages it opened, by message ID, only while the message
	// is in History: a ratchet message key serves once, and readers such
	// as a UI re-read the whole History. ownPending holds a sent message's
	// plaintext until the message is applied to the log.
	plain      map[MessageID][]byte
	ownPending map[MessageID][]byte
}

// ratchetBridge is the narrow hook the Conversation uses to reach the
// double-ratchet session with the other member of a two-member
// conversation without importing the full Messenger type. Implemented by
// *Messenger.
type ratchetBridge interface {
	// sealTo encrypts plain on the session with peer, made on first use.
	sealTo(peer PeerID, plain []byte) ([]byte, error)
	// openFrom opens a ratchet body from peer through its session, or as a
	// fresh session start that replaces it.
	openFrom(peer PeerID, body []byte) ([]byte, error)
}

// newConversation creates a Conversation bound to the given identity,
// transport and double-ratchet sessions. Messenger.OpenConversation, its
// one caller, adds the members.
func newConversation(id ChannelID, ident Identity, exch *ExchangeIdentity, trans Transport, bridge ratchetBridge) (*Conversation, error) {
	if ident == nil {
		return nil, ErrNoIdentity
	}
	if trans == nil {
		return nil, errors.New("messaging: nil transport")
	}
	if exch == nil {
		return nil, errors.New("messaging: nil exchange identity")
	}
	if bridge == nil {
		return nil, errors.New("messaging: nil ratchet sessions")
	}
	hlc := crdt.NewHLC(string(ident.PeerID()))
	ratchet, err := NewSenderKeyRatchet()
	if err != nil {
		return nil, err
	}

	c := &Conversation{
		id:            id,
		identity:      ident,
		exchange:      exch,
		trans:         trans,
		topic:         "mnrv.conv." + string(id),
		hlc:           hlc,
		members:       crdt.NewORSet("members", string(ident.PeerID()), hlc),
		log:           make(map[MessageID]*Message),
		tombstones:    make(map[MessageID]bool),
		edits:         make(map[MessageID][]MessageID),
		ratchet:       ratchet,
		peerExchange:  make(map[PeerID][32]byte),
		subs:          make(map[int]func(Message)),
		ratchetBridge: bridge,
		plain:         make(map[MessageID][]byte),
		ownPending:    make(map[MessageID][]byte),
	}

	// Self is always an installed sender key so that SealBody/OpenBody
	// round-trips locally (useful for tests and for re-hydrating history).
	c.ratchet.Install(ident.PeerID(), ratchet.OwnKey())
	c.peerExchange[ident.PeerID()] = exch.Pub

	c.unsubTrans = trans.Subscribe(c.topic, c.onWire)
	return c, nil
}

// ID returns the channel identifier.
func (c *Conversation) ID() ChannelID { return c.id }

// Topic returns the transport topic used by this conversation.
func (c *Conversation) Topic() string { return c.topic }

// Close detaches the transport subscription and rejects further
// operations. Close is idempotent.
func (c *Conversation) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	unsub := c.unsubTrans
	c.mu.Unlock()
	if unsub != nil {
		unsub()
	}
	return nil
}

// --- History / Subscribe ------------------------------------------------

// History returns every non-tombstoned message with SentAt >= since,
// sorted by SentAt ascending. Edits replace their originals so only the
// latest version per original-ID is returned.
func (c *Conversation) History(since time.Time) []Message {
	c.mu.RLock()
	defer c.mu.RUnlock()

	// Resolve latest per original ID using the same tiebreak rules as
	// LatestVersion (edits beat originals on equal SentAt; ID lex break
	// on otherwise equal edits).
	latest := make(map[MessageID]*Message, len(c.log))
	for _, m := range c.log {
		root := m.ID
		if m.EditOf != "" {
			root = m.EditOf
		}
		if c.tombstones[root] || c.tombstones[m.ID] {
			continue
		}
		if existing, ok := latest[root]; ok {
			if versionBeats(m, existing) {
				latest[root] = m
			}
		} else {
			latest[root] = m
		}
	}

	out := make([]Message, 0, len(latest))
	for _, m := range latest {
		if m.SentAt.Before(since) {
			continue
		}
		out = append(out, *m)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].SentAt.Equal(out[j].SentAt) {
			return out[i].ID < out[j].ID
		}
		return out[i].SentAt.Before(out[j].SentAt)
	})
	return out
}

// Subscribe registers cb for every message (including membership /
// sender-key envelopes applied locally). Returns an idempotent
// unsubscribe func.
func (c *Conversation) Subscribe(cb func(Message)) func() {
	c.subMu.Lock()
	id := c.nextSubID
	c.nextSubID++
	c.subs[id] = cb
	c.subMu.Unlock()
	return func() {
		c.subMu.Lock()
		delete(c.subs, id)
		c.subMu.Unlock()
	}
}

// --- Wire path -----------------------------------------------------------

// publish marshals env and hands it to the transport.
func (c *Conversation) publish(env envelope) error {
	data, err := json.Marshal(env)
	if err != nil {
		return fmt.Errorf("messaging: marshal envelope: %w", err)
	}
	return c.trans.Publish(c.topic, data)
}

// onWire receives every envelope published on our topic and applies it.
// Concurrent deliveries are serialised by c.mu.
func (c *Conversation) onWire(payload []byte) {
	var env envelope
	if err := json.Unmarshal(payload, &env); err != nil {
		return // malformed; drop
	}
	switch env.Kind {
	case envMessage:
		if env.Message != nil {
			c.applyMessage(env.Message)
		}
	case envMemberAdd:
		if env.MemberAdd != nil {
			added := env.MemberAdd.Peer
			c.mu.Lock()
			c.members.Add(string(added))
			// If we have an exchange pub for the newcomer and they aren't
			// us, seal our current sender key to them. This is the
			// "catch-up" path: when a peer joins late, every existing
			// author responds to their AddMember announcement by
			// distributing their own sender key.
			recipPub, havePub := c.peerExchange[added]
			ownKey := c.ratchet.OwnKey()
			isSelf := added == c.identity.PeerID()
			c.mu.Unlock()
			if !isSelf && havePub {
				_ = c.distributeSenderKeyTo(added, recipPub, ownKey)
			}
		}
	case envMemberRemove:
		if env.MemberRem != nil {
			c.mu.Lock()
			c.members.Remove(string(env.MemberRem.Peer))
			c.ratchet.Forget(env.MemberRem.Peer)
			delete(c.peerExchange, env.MemberRem.Peer)
			c.mu.Unlock()
		}
	case envSenderKey:
		if env.SenderKey != nil {
			c.applySenderKey(env.SenderKey)
		}
	}
}

// applyMessage verifies the author signature and adds the message to the
// log / tombstone index. Idempotent on MessageID.
func (c *Conversation) applyMessage(msg *Message) {
	if msg.ChannelID != c.id {
		return
	}
	authorPub, err := peerIDFromHex(msg.Author)
	if err != nil {
		return
	}
	if !ed25519.Verify(authorPub, msg.signingBytes(), msg.Signature) {
		return
	}

	c.mu.Lock()
	if _, exists := c.log[msg.ID]; exists {
		c.mu.Unlock()
		return
	}
	cp := *msg
	c.log[msg.ID] = &cp
	c.order = append(c.order, msg.ID)
	if msg.Deleted && msg.EditOf != "" {
		c.tombstones[msg.EditOf] = true
	}
	if msg.EditOf != "" && !msg.Deleted {
		c.edits[msg.EditOf] = append(c.edits[msg.EditOf], msg.ID)
	}
	if p, ok := c.ownPending[msg.ID]; ok {
		delete(c.ownPending, msg.ID)
		c.keepLocked(msg.ID, p)
	}
	if msg.EditOf != "" {
		c.pruneKeptLocked(msg.EditOf)
	}
	c.mu.Unlock()

	c.fanoutToSubs(cp)
}

// applySenderKey stores a peer's sender key if the envelope was
// addressed to us and unwraps under the author's curve25519 key.
func (c *Conversation) applySenderKey(sk *envelopeSenderKey) {
	// Remember the author's exchange pub regardless of whether the
	// envelope is addressed to us — we may need it later.
	c.mu.Lock()
	c.peerExchange[sk.Author] = sk.AuthorPub
	c.mu.Unlock()

	if sk.Recipient != c.identity.PeerID() {
		return
	}
	key, err := c.exchange.OpenSealed(sk.AuthorPub, sk.Nonce, sk.Sealed)
	if err != nil {
		return
	}
	c.ratchet.Install(sk.Author, key)
}

// fanoutToSubs delivers msg to every registered subscriber under a
// snapshot of the subs map (so subscribers can unsubscribe without
// deadlocking).
func (c *Conversation) fanoutToSubs(msg Message) {
	c.subMu.RLock()
	subs := make([]func(Message), 0, len(c.subs))
	for _, cb := range c.subs {
		subs = append(subs, cb)
	}
	c.subMu.RUnlock()
	for _, cb := range subs {
		cb(msg)
	}
}

// DebugExchangePub returns the local author's curve25519 public key.
// Exposed for tests and for SDKs that publish the key out-of-band.
func (c *Conversation) DebugExchangePub() [32]byte { return c.exchange.Pub }

// DebugHexPub returns the exchange pubkey hex for logs.
func (c *Conversation) DebugHexPub() string {
	p := c.exchange.Pub
	return hex.EncodeToString(p[:])
}
