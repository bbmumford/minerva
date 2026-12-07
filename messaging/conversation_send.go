/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */
package messaging

import (
	"context"
	"fmt"
	"sort"
	"time"
)

// --- Send / Edit / Delete -----------------------------------------------

// Send encrypts body, signs the resulting message, and publishes it. In a
// 2-member conversation the body is ciphertext from the double-ratchet
// session with the other member, and Send is refused when that session
// cannot be made; otherwise it is ciphertext from the sender-key ratchet.
// The returned Message reflects what peers will see (Body is ciphertext);
// the sender reads its own message back through DecryptBody, which returns
// the plaintext kept here while the message is in History.
func (c *Conversation) Send(ctx context.Context, body []byte) (*Message, error) {
	return c.sendKind(ctx, body, KindText, "", "")
}

// SendKind is like Send but lets the caller pick the MessageKind and
// optional ReplyTo / EditOf references. Used by Edit and by higher-level
// feature code (attachments, announcements, etc.).
func (c *Conversation) SendKind(ctx context.Context, body []byte, kind MessageKind, replyTo, editOf MessageID) (*Message, error) {
	return c.sendKind(ctx, body, kind, replyTo, editOf)
}

func (c *Conversation) sendKind(ctx context.Context, body []byte, kind MessageKind, replyTo, editOf MessageID) (*Message, error) {
	c.mu.RLock()
	closed := c.closed
	bridge := c.ratchetBridge
	c.mu.RUnlock()
	if closed {
		return nil, ErrChannelClosed
	}

	// Only members may send; authors are always their own members once
	// the initial AddMember has run.
	if !c.IsMember(c.identity.PeerID()) {
		return nil, ErrNotMember
	}

	ct, err := c.encryptBody(bridge, body)
	if err != nil {
		return nil, err
	}

	msg := &Message{
		ID:        NewMessageID(),
		ChannelID: c.id,
		Author:    c.identity.PeerID(),
		SentAt:    time.Now().UTC(),
		Body:      ct,
		Kind:      kind,
		ReplyTo:   replyTo,
		EditOf:    editOf,
	}
	msg.Signature = c.identity.Sign(msg.signingBytes())

	// The plaintext waits in ownPending until applyMessage puts the message
	// in the log (the transport may deliver it back during publish).
	c.mu.Lock()
	c.ownPending[msg.ID] = append([]byte(nil), body...)
	c.mu.Unlock()
	if err := c.publish(envelope{Kind: envMessage, Message: msg}); err != nil {
		c.mu.Lock()
		delete(c.ownPending, msg.ID)
		c.mu.Unlock()
		return nil, err
	}
	c.applyMessage(msg)
	// Mirror the MessagingSentCount metric Mercury publishes on its own
	// send path. The hook is registered by higher-level SDKs (Mercury in
	// Session C) so Minerva stays free of the plutus/observability
	// dependency. Invoked unconditionally — the hook is idempotent and
	// nil-safe.
	if ctx == nil {
		ctx = context.Background()
	}
	invokeMessageSentHook(ctx)
	// Apply locally too — publishers process their own envelopes via
	// onWire (LocalBus fans out to every subscriber including the sender;
	// WhisperTransport also notifies local subscribers). No double-apply
	// because applyMessage is idempotent on ID.
	return msg, nil
}

// encryptBody routes a 2-member conversation through the double ratchet
// with the other member, and everything else through the sender-key
// ratchet. The returned bytes carry a leading version byte so DecryptBody
// can dispatch without needing side-band metadata.
func (c *Conversation) encryptBody(bridge ratchetBridge, plain []byte) ([]byte, error) {
	remotes := c.remoteMembers()
	if len(remotes) == 1 {
		if bridge == nil {
			return nil, ErrRatchetSessionMissing
		}
		ct, err := bridge.sealTo(remotes[0], plain)
		if err != nil {
			return nil, err
		}
		out := make([]byte, 0, len(ct)+1)
		out = append(out, ciphertextVersionRatchet)
		out = append(out, ct...)
		return out, nil
	}

	// Fall back to the sender-key path.
	raw, err := c.ratchet.SealBody(plain)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(raw)+1)
	out = append(out, ciphertextVersionSenderKey)
	out = append(out, raw...)
	return out, nil
}

// remoteMembers returns every live member except the local identity,
// sorted so the output is deterministic.
func (c *Conversation) remoteMembers() []PeerID {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]PeerID, 0)
	for _, m := range c.members.Elements() {
		pid := PeerID(m)
		if pid == c.identity.PeerID() {
			continue
		}
		out = append(out, pid)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// Edit creates a new Message with EditOf=msgID and the same ChannelID.
// Consumers resolve "latest" by walking EditOf and picking the most
// recent by SentAt.
func (c *Conversation) Edit(ctx context.Context, msgID MessageID, newBody []byte) (*Message, error) {
	c.mu.RLock()
	orig, ok := c.log[msgID]
	c.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("messaging: edit target %s not found", msgID)
	}
	if orig.Author != c.identity.PeerID() {
		return nil, fmt.Errorf("messaging: cannot edit another author's message")
	}
	return c.SendKind(ctx, newBody, orig.Kind, orig.ReplyTo, msgID)
}

// Delete tombstones msgID. The tombstone is itself a signed Message of
// KindText with Deleted=true so peers can verify the author actually
// requested the deletion.
func (c *Conversation) Delete(ctx context.Context, msgID MessageID) error {
	c.mu.RLock()
	orig, ok := c.log[msgID]
	c.mu.RUnlock()
	if !ok {
		return fmt.Errorf("messaging: delete target %s not found", msgID)
	}
	if orig.Author != c.identity.PeerID() {
		return fmt.Errorf("messaging: cannot delete another author's message")
	}

	tomb := &Message{
		ID:        NewMessageID(),
		ChannelID: c.id,
		Author:    c.identity.PeerID(),
		SentAt:    time.Now().UTC(),
		Kind:      KindText,
		EditOf:    msgID,
		Deleted:   true,
	}
	tomb.Signature = c.identity.Sign(tomb.signingBytes())
	return c.publish(envelope{Kind: envMessage, Message: tomb})
}
