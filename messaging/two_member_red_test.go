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

// A two-member conversation opened through the Messenger, with no session
// set up by hand, sends through the double ratchet and the other member
// reads it.
func TestTwoMemberConversationSendsARatchetBodyWithNoBootstrap(t *testing.T) {
	bus := NewLocalBus()
	t.Cleanup(func() { bus.Close() })
	x, _ := newTestIdentity(t)
	y, _ := newTestIdentity(t)
	mx, err := NewMessenger(x, bus)
	if err != nil {
		t.Fatal(err)
	}
	my, err := NewMessenger(y, bus)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mx.Close(); _ = my.Close() })
	cx, err := mx.OpenConversation("pair", []PeerID{y.PeerID()})
	if err != nil {
		t.Fatal(err)
	}
	cy, err := my.OpenConversation("pair", []PeerID{x.PeerID()})
	if err != nil {
		t.Fatal(err)
	}
	msg, err := cx.Send(context.Background(), []byte("just us"))
	if err != nil {
		t.Fatal(err)
	}
	if len(msg.Body) == 0 || msg.Body[0] != ciphertextVersionRatchet {
		t.Fatalf("a two-member conversation sent version byte %#x, want the double ratchet's %#x", msg.Body[0], ciphertextVersionRatchet)
	}
	var got []byte
	for _, m := range cy.History(time.Time{}) {
		if m.ID == msg.ID {
			if got, err = cy.DecryptBody(&m); err != nil {
				t.Fatalf("the other member reads it: %v", err)
			}
		}
	}
	if string(got) != "just us" {
		t.Fatalf("the other member read %q", got)
	}
}
