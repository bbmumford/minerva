/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */
package messaging

import (
	"context"
	"errors"
	"testing"
)

func decryptTwice(t *testing.T, d *dmSide, id MessageID, want string) {
	t.Helper()
	for i := 0; i < 2; i++ {
		m := inHistory(t, d, id)
		pt, err := d.c.DecryptBody(&m)
		if err != nil || string(pt) != want {
			t.Fatalf("read %d: %q, %v; want %q", i+1, pt, err, want)
		}
	}
}

func TestDecryptBodyReturnsAnOpenedRatchetMessageAgain(t *testing.T) {
	_, l, h := newDM(t)
	m1 := sendDM(t, h, "once")
	decryptTwice(t, l, m1.ID, "once")
	m2 := sendDM(t, l, "reply")
	decryptTwice(t, h, m2.ID, "reply")
	decryptTwice(t, l, m1.ID, "once")
}

func TestDecryptBodyReturnsOwnSentMessage(t *testing.T) {
	_, l, h := newDM(t)
	mine := sendDM(t, l, "mine")
	decryptTwice(t, l, mine.ID, "mine")
	theirs := sendDM(t, h, "theirs")
	decryptTwice(t, h, theirs.ID, "theirs")
	decryptTwice(t, l, theirs.ID, "theirs")
	decryptTwice(t, l, mine.ID, "mine")
}

func TestARatchetBodyWithABadAuthorSignatureIsRefusedBeforeAnyTry(t *testing.T) {
	_, l, h := newDM(t)
	msg := sendDM(t, h, "signed")
	forged := inHistory(t, l, msg.ID)
	forged.Signature = append([]byte(nil), forged.Signature...)
	forged.Signature[0] ^= 0x01
	if pt, err := l.c.DecryptBody(&forged); !errors.Is(err, ErrBadAuthorSignature) {
		t.Fatalf("a body under a bad signature: %q, %v; want ErrBadAuthorSignature", pt, err)
	}
	if _, made := l.m.ratchet.sessions[h.ident.PeerID()]; made {
		t.Fatal("a body under a bad signature reached the ratchet (a session was made for it)")
	}
	expectRead(t, l, msg, "signed")
}

func TestKeptPlaintextLeavesHistoryWithItsMessage(t *testing.T) {
	_, l, h := newDM(t)
	v1 := sendDM(t, l, "v1")
	expectRead(t, h, v1, "v1")
	v2, err := l.c.Edit(context.Background(), v1.ID, []byte("v2"))
	if err != nil {
		t.Fatal(err)
	}
	expectRead(t, h, v2, "v2")
	for _, d := range []*dmSide{l, h} {
		if _, ok := d.c.keptPlaintext(v1.ID); ok {
			t.Fatal("the edited original's plaintext is still kept")
		}
	}
	stale := *v1
	if _, err := l.c.DecryptBody(&stale); !errors.Is(err, ErrOwnRatchetMessage) {
		t.Fatalf("own original after its edit: %v, want ErrOwnRatchetMessage", err)
	}
	if err := l.c.Delete(context.Background(), v2.ID); err != nil {
		t.Fatal(err)
	}
	for _, d := range []*dmSide{l, h} {
		if _, ok := d.c.keptPlaintext(v2.ID); ok {
			t.Fatal("a deleted message's plaintext is still kept")
		}
	}
}
