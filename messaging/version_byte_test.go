/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */
package messaging

import (
	"context"
	"testing"
	"time"
)

// DecryptBody reads a body only under the version byte encryptBody wrote: the
// sender-key ciphertext a member can open under its version byte is refused
// once that byte is gone, as a body with an unknown version.
func TestDecryptBodyRefusesABodyWithoutItsVersionByte(t *testing.T) {
	peers := buildConversation(t, 3, "version-byte")
	sent := 0
	for attempt := 0; attempt < 32; attempt++ {
		if _, err := peers[0].g.Send(context.Background(), []byte("versioned")); err != nil {
			t.Fatalf("send: %v", err)
		}
		sent++
		var texts []Message
		waitFor(t, time.Second, func() bool {
			texts = texts[:0]
			for _, m := range peers[1].received() {
				if m.Kind == KindText && !m.Deleted {
					texts = append(texts, m)
				}
			}
			return len(texts) >= sent
		})
		msg := texts[len(texts)-1]
		if len(msg.Body) < 2 || msg.Body[0] != ciphertextVersionSenderKey {
			t.Fatalf("a three-member conversation's body does not lead with the sender-key version byte: %x", msg.Body[:1])
		}
		if plain, err := peers[1].g.DecryptBody(&msg); err != nil || string(plain) != "versioned" {
			t.Fatalf("the versioned body: %q, %v", plain, err)
		}
		bare := msg
		bare.Body = append([]byte(nil), msg.Body[1:]...)
		if bare.Body[0] == ciphertextVersionSenderKey || bare.Body[0] == ciphertextVersionRatchet {
			continue // the bare ciphertext happens to lead with a version byte; send again
		}
		if plain, err := peers[1].g.DecryptBody(&bare); err == nil {
			t.Fatalf("a body with no version byte was opened as %q; want it refused", plain)
		}
		return
	}
	t.Fatal("no bare ciphertext led with a byte other than a version byte in 32 sends")
}
