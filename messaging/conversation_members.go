/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */
package messaging

import (
	"context"
)

// --- Membership ----------------------------------------------------------

// AddMember inserts peer into the ORSet and publishes a sealed sender-key
// envelope addressed to peer so they can decrypt future messages. The
// caller must have previously learned peer's curve25519 exchange public
// key via RegisterExchangeKey (normally the SDK does that as soon as a
// peer joins the Messenger).
func (c *Conversation) AddMember(ctx context.Context, peer PeerID) error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return ErrChannelClosed
	}
	recipPub, ok := c.peerExchange[peer]
	ownKey := c.ratchet.OwnKey()
	c.members.Add(string(peer))
	c.mu.Unlock()

	env := envelope{
		Kind: envMemberAdd,
		MemberAdd: &memberOp{
			Peer:   peer,
			Author: c.identity.PeerID(),
			At:     c.hlc.Now(),
		},
	}
	if err := c.publish(env); err != nil {
		return err
	}

	// Distribute our sender key to the newly-added member. If we don't yet
	// know their exchange key, skip — the recipient will request it
	// (see onWire / envSenderKey below) when they first see a message
	// they can't decrypt. This keeps the add atomic rather than tying it
	// to a blocking out-of-band lookup.
	if ok {
		if err := c.distributeSenderKeyTo(peer, recipPub, ownKey); err != nil {
			return err
		}
	}
	return nil
}

// RemoveMember soft-removes peer from the conversation (ORSet tombstone)
// and rotates the local sender key so future messages are forward-secret
// against the departed member. The rotated key is distributed to
// remaining members.
func (c *Conversation) RemoveMember(ctx context.Context, peer PeerID) error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return ErrChannelClosed
	}
	c.members.Remove(string(peer))
	c.ratchet.Forget(peer)
	delete(c.peerExchange, peer)
	c.mu.Unlock()

	env := envelope{
		Kind: envMemberRemove,
		MemberRem: &memberOp{
			Peer:   peer,
			Author: c.identity.PeerID(),
			At:     c.hlc.Now(),
		},
	}
	if err := c.publish(env); err != nil {
		return err
	}

	// Rotate and re-distribute. Errors in distribution are returned to
	// the caller — leaving a stale key would compromise the whole point
	// of rotation.
	if err := c.ratchet.Rotate(); err != nil {
		return err
	}
	c.ratchet.Install(c.identity.PeerID(), c.ratchet.OwnKey())
	return c.redistributeSenderKey()
}

// Members returns the current live member PeerIDs (sorted).
func (c *Conversation) Members() []PeerID {
	c.mu.RLock()
	defer c.mu.RUnlock()
	vals := c.members.Elements()
	out := make([]PeerID, 0, len(vals))
	for _, v := range vals {
		out = append(out, PeerID(v))
	}
	return out
}

// IsMember reports whether peer is currently in the ORSet.
func (c *Conversation) IsMember(peer PeerID) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.members.Contains(string(peer))
}

// RegisterExchangeKey associates peer's curve25519 public key with their
// PeerID so subsequent AddMember / re-distribute calls can seal sender-key
// envelopes to them. Typically called by the SDK on peer discovery.
func (c *Conversation) RegisterExchangeKey(peer PeerID, pub [32]byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.peerExchange[peer] = pub
}

// distributeSenderKeyTo seals the current own-sender-key and publishes a
// SenderKey envelope to a single recipient. Called under no lock.
func (c *Conversation) distributeSenderKeyTo(recipient PeerID, recipPub [32]byte, key [senderKeyLen]byte) error {
	nonce, sealed, err := c.exchange.SealFor(recipPub, key)
	if err != nil {
		return err
	}
	return c.publish(envelope{
		Kind: envSenderKey,
		SenderKey: &envelopeSenderKey{
			Author:    c.identity.PeerID(),
			AuthorPub: c.exchange.Pub,
			Recipient: recipient,
			Nonce:     nonce,
			Sealed:    sealed,
		},
	})
}

// redistributeSenderKey seals the current own-sender-key for every live
// member (except self) whose exchange key is known.
func (c *Conversation) redistributeSenderKey() error {
	c.mu.RLock()
	var recipients []struct {
		id  PeerID
		pub [32]byte
	}
	for _, m := range c.members.Elements() {
		pid := PeerID(m)
		if pid == c.identity.PeerID() {
			continue
		}
		if pub, ok := c.peerExchange[pid]; ok {
			recipients = append(recipients, struct {
				id  PeerID
				pub [32]byte
			}{pid, pub})
		}
	}
	own := c.ratchet.OwnKey()
	c.mu.RUnlock()

	for _, r := range recipients {
		if err := c.distributeSenderKeyTo(r.id, r.pub, own); err != nil {
			return err
		}
	}
	return nil
}
