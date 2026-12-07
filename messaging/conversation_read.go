/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */
package messaging

import (
	"crypto/ed25519"
	"fmt"
)

// DecryptBody opens the ciphertext of a message. Dispatches on the leading
// version byte: 0x01 = double ratchet, 0x00 = sender-key; any other byte is
// refused as an unknown version. A ratchet body is read only when the
// message's author signature verifies, and only through the session with
// its author; a message this member sent, and a ratchet message it opened,
// return the plaintext kept while the message is in History, so a reader
// may call DecryptBody on the same message again. Returns the plaintext,
// or an error if we lack the key / the ciphertext is invalid.
func (c *Conversation) DecryptBody(msg *Message) ([]byte, error) {
	if msg.Deleted {
		return nil, nil
	}
	body := msg.Body
	if len(body) == 0 {
		return nil, nil
	}

	c.mu.RLock()
	bridge := c.ratchetBridge
	c.mu.RUnlock()

	// Version byte dispatch.
	switch body[0] {
	case ciphertextVersionRatchet:
		authorPub, err := peerIDFromHex(msg.Author)
		if err != nil || !ed25519.Verify(authorPub, msg.signingBytes(), msg.Signature) {
			return nil, ErrBadAuthorSignature
		}
		if pt, ok := c.keptPlaintext(msg.ID); ok {
			return pt, nil
		}
		if msg.Author == c.identity.PeerID() {
			return nil, ErrOwnRatchetMessage
		}
		if bridge == nil {
			return nil, ErrRatchetSessionMissing
		}
		pt, err := bridge.openFrom(msg.Author, body[1:])
		if err != nil {
			return nil, err
		}
		c.mu.Lock()
		c.keepLocked(msg.ID, pt)
		c.mu.Unlock()
		return pt, nil
	case ciphertextVersionSenderKey:
		if pt, ok := c.keptPlaintext(msg.ID); ok {
			return pt, nil
		}
		return c.ratchet.OpenBody(msg.Author, body[1:])
	default:
		return nil, fmt.Errorf("messaging: unknown ciphertext version %#x", body[0])
	}
}

// keptPlaintext returns a copy of the plaintext kept for id.
func (c *Conversation) keptPlaintext(id MessageID) ([]byte, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	p, ok := c.plain[id]
	if !ok {
		return nil, false
	}
	return append([]byte(nil), p...), true
}

// keepLocked keeps pt for id while the message is in History. Caller holds
// c.mu for writing.
func (c *Conversation) keepLocked(id MessageID, pt []byte) {
	if c.inHistoryLocked(id) {
		c.plain[id] = append([]byte(nil), pt...)
	}
}

// pruneKeptLocked drops the kept plaintext of every version of the message
// rooted at root that History no longer returns (an edit replaced it, or a
// tombstone deleted it). Caller holds c.mu for writing.
func (c *Conversation) pruneKeptLocked(root MessageID) {
	ids := append([]MessageID{root}, c.edits[root]...)
	for _, id := range ids {
		if _, ok := c.plain[id]; ok && !c.inHistoryLocked(id) {
			delete(c.plain, id)
		}
	}
}

// inHistoryLocked reports whether History returns the message id: it is in
// the log, neither it nor its original is tombstoned, and it is the latest
// version of its original under the same order History uses. Caller holds
// c.mu.
func (c *Conversation) inHistoryLocked(id MessageID) bool {
	m, ok := c.log[id]
	if !ok {
		return false
	}
	root := m.ID
	if m.EditOf != "" {
		root = m.EditOf
	}
	if c.tombstones[root] || c.tombstones[m.ID] {
		return false
	}
	latest := c.log[root]
	for _, e := range c.edits[root] {
		em, ok := c.log[e]
		if !ok {
			continue
		}
		if latest == nil || versionBeats(em, latest) {
			latest = em
		}
	}
	return latest != nil && latest.ID == id
}
