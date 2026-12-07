/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */
package messaging

import (
	"errors"
	"fmt"
	"testing"
)

// registryPair returns the registries of two members, l holding the lower
// PeerID.
func registryPair(t *testing.T) (l, h *ratchetRegistry, lp, hp PeerID) {
	t.Helper()
	x, _ := newTestIdentity(t)
	y, _ := newTestIdentity(t)
	if string(y.PeerID()) < string(x.PeerID()) {
		x, y = y, x
	}
	return newRatchetRegistry(x.Private()), newRatchetRegistry(y.Private()), x.PeerID(), y.PeerID()
}

func TestRatchetRoundTripsAcrossTurns(t *testing.T) {
	l, h, lp, hp := registryPair(t)
	for turn := 0; turn < 4; turn++ {
		from, to, fp, tp := l, h, lp, hp
		if turn%2 == 1 {
			from, to, fp, tp = h, l, hp, lp
		}
		for i := 0; i < 3; i++ {
			want := fmt.Sprintf("turn %d message %d", turn, i)
			ct, err := from.seal(tp, []byte(want))
			if err != nil {
				t.Fatal(err)
			}
			pt, err := to.open(fp, ct)
			if err != nil || string(pt) != want {
				t.Fatalf("%q: read %q, %v", want, pt, err)
			}
		}
	}
}

func TestRatchetReadsOutOfOrderWithinAChain(t *testing.T) {
	l, h, lp, hp := registryPair(t)
	var cts [][]byte
	for i := 0; i < 5; i++ {
		ct, err := l.seal(hp, []byte{byte(i)})
		if err != nil {
			t.Fatal(err)
		}
		cts = append(cts, ct)
	}
	for _, idx := range []int{3, 0, 4, 1, 2} {
		pt, err := h.open(lp, cts[idx])
		if err != nil || len(pt) != 1 || int(pt[0]) != idx {
			t.Fatalf("message %d: %v, %v", idx, pt, err)
		}
	}
}

func TestRatchetUsedMessageKeyDoesNotOpenAgain(t *testing.T) {
	l, h, lp, hp := registryPair(t)
	if _, err := h.open(lp, mustSeal(t, l, hp, "start")); err != nil {
		t.Fatal(err)
	}
	reply := mustSeal(t, h, lp, "reply")
	if _, err := l.open(hp, reply); err != nil {
		t.Fatal(err)
	}
	if _, err := l.open(hp, reply); err == nil {
		t.Fatal("a message whose key was used opened again")
	}
}

func TestRatchetRefusesASkippedGapOverTheCap(t *testing.T) {
	l, h, lp, hp := registryPair(t)
	first := mustSeal(t, l, hp, "first")
	var last []byte
	for i := 0; i < maxSkippedKeys+1; i++ {
		last = mustSeal(t, l, hp, "later")
	}
	if _, err := h.open(lp, last); !errors.Is(err, ErrRatchetDecryptFailed) {
		t.Fatalf("a gap over the cap: %v, want ErrRatchetDecryptFailed", err)
	}
	if pt, err := h.open(lp, first); err != nil || string(pt) != "first" {
		t.Fatalf("after the refused gap: %q, %v", pt, err)
	}
}

func mustSeal(t *testing.T, r *ratchetRegistry, to PeerID, text string) []byte {
	t.Helper()
	ct, err := r.seal(to, []byte(text))
	if err != nil {
		t.Fatal(err)
	}
	return ct
}
