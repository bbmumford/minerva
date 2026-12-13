/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 *
 * Identity abstraction + pluggable Transport. The messaging subsystem runs
 * over a host's swarm node (minerva/sdk's SwarmTransport) and over a pure
 * in-memory bus for testing. Neither case leaks into the higher-level APIs,
 * so the package exposes a narrow Transport interface; LocalBus is the
 * in-memory implementation kept here.
 */
package messaging

import (
	"crypto/ed25519"
	"errors"
	"sync"

	"github.com/bbmumford/minerva/identity"
)

// Identity captures the minimum an author needs to send signed messages.
// Consumers wire this via adapters around *identity.Keypair, a hardware
// token, a KMS, etc. Keeping the surface this small means the messaging
// package does not depend on any particular key-management story.
type Identity interface {
	// PeerID returns the author's hex-encoded Ed25519 public key.
	PeerID() PeerID
	// Sign produces an Ed25519 signature over data.
	Sign(data []byte) []byte
	// Public returns the 32-byte Ed25519 public key. Used to pre-share a
	// curve25519 box key with peers (derived in senderkeys.go).
	Public() ed25519.PublicKey
	// Private returns the 64-byte Ed25519 private key. Required to derive
	// the curve25519 scalar for nacl/box. Callers that cannot expose the
	// raw private key may substitute an Identity whose SenderKeyEnvelope /
	// OpenEnvelope methods are pre-negotiated out-of-band.
	Private() ed25519.PrivateKey
}

// KeypairIdentity adapts a *identity.Keypair to the Identity interface.
// Most consumers will use this directly; it is the wiring used by the
// Messenger constructor below.
type KeypairIdentity struct {
	KP *identity.Keypair
}

// PeerID returns the hex-encoded public key.
func (k *KeypairIdentity) PeerID() PeerID { return PeerIDFromBytes(k.KP.PublicKey) }

// Sign delegates to the underlying keypair.
func (k *KeypairIdentity) Sign(data []byte) []byte { return k.KP.Sign(data) }

// Public returns the Ed25519 public key.
func (k *KeypairIdentity) Public() ed25519.PublicKey { return k.KP.PublicKey }

// Private returns the Ed25519 private key.
func (k *KeypairIdentity) Private() ed25519.PrivateKey { return k.KP.PrivateKey }

// Transport is a narrow fan-out interface used by every channel. Its
// implementations:
//
//   - minerva/sdk's SwarmTransport — carries each channel as a topic on
//     the host's swarm node.
//   - LocalBus — in-process fan-out, used by tests and intra-process
//     peers sharing a single Messenger.
//
// Transports MUST NOT mutate the payload after Publish returns; the
// channel layer retains no back-reference.
type Transport interface {
	// Publish pushes payload to every peer subscribed to topic. May be
	// called concurrently from many goroutines.
	Publish(topic string, payload []byte) error
	// Subscribe registers cb for messages delivered to topic. The returned
	// unsubscribe func is safe to call concurrently and is idempotent.
	Subscribe(topic string, cb func(payload []byte)) (unsubscribe func())
}

// ErrTransportClosed indicates the underlying transport has been torn down.
var ErrTransportClosed = errors.New("messaging: transport closed")

// --- LocalBus ------------------------------------------------------------

// LocalBus is an in-process fan-out used by tests (and by a single
// Messenger to broadcast to multiple in-process channel instances). It is
// safe for concurrent use.
type LocalBus struct {
	mu     sync.RWMutex
	subs   map[string]map[int]func([]byte)
	nextID int
	closed bool
}

// NewLocalBus returns a ready-to-use in-process bus.
func NewLocalBus() *LocalBus {
	return &LocalBus{subs: make(map[string]map[int]func([]byte))}
}

// Publish fans out payload to every subscriber of topic.
func (b *LocalBus) Publish(topic string, payload []byte) error {
	b.mu.RLock()
	if b.closed {
		b.mu.RUnlock()
		return ErrTransportClosed
	}
	// Snapshot to avoid holding the lock while invoking callbacks that
	// may re-enter Publish (tests occasionally do this).
	subs := make([]func([]byte), 0, len(b.subs[topic]))
	for _, cb := range b.subs[topic] {
		subs = append(subs, cb)
	}
	b.mu.RUnlock()

	// Deliver a defensive copy so callbacks can retain the slice.
	for _, cb := range subs {
		buf := make([]byte, len(payload))
		copy(buf, payload)
		cb(buf)
	}
	return nil
}

// Subscribe registers cb for topic and returns an idempotent
// unsubscribe function.
func (b *LocalBus) Subscribe(topic string, cb func([]byte)) func() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.subs[topic] == nil {
		b.subs[topic] = make(map[int]func([]byte))
	}
	id := b.nextID
	b.nextID++
	b.subs[topic][id] = cb

	return func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		if m, ok := b.subs[topic]; ok {
			delete(m, id)
			if len(m) == 0 {
				delete(b.subs, topic)
			}
		}
	}
}

// Close marks the bus as closed; further Publish calls return
// ErrTransportClosed. Existing subscribers are not invoked again. Close is
// idempotent.
func (b *LocalBus) Close() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.closed = true
	b.subs = nil
}
