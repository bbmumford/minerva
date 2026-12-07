/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */
package messaging

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bbmumford/minerva/identity"
)

// fixedReader yields its blocks in order, then crypto/rand: fixed ratchet
// keys for the vector test.
type fixedReader struct{ blocks [][]byte }

func (f *fixedReader) Read(p []byte) (int, error) {
	if len(f.blocks) == 0 {
		return rand.Read(p)
	}
	n := copy(p, f.blocks[0])
	f.blocks[0] = f.blocks[0][n:]
	if len(f.blocks[0]) == 0 {
		f.blocks = f.blocks[1:]
	}
	return n, nil
}

func seqBytes(start byte) []byte {
	b := make([]byte, 32)
	for i := range b {
		b[i] = start + byte(i)
	}
	return b
}

func seededIdentity(t *testing.T, start byte) Identity {
	t.Helper()
	kp, err := identity.FromSeed(seqBytes(start))
	if err != nil {
		t.Fatal(err)
	}
	return &KeypairIdentity{KP: kp}
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The protocol's vectors (identity seeds 00..1f and 20..3f; L's ratchet key
// 40..5f, H's first-turn key 80..9f and second ratchet key 60..7f; a second
// session's first-turn key a0..bf), computed by a program that shares no
// code with this package.
func TestSessionStartReproducesTheVectors(t *testing.T) {
	a, b := seededIdentity(t, 0x00), seededIdentity(t, 0x20)
	if string(a.PeerID()) != "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8" ||
		string(b.PeerID()) != "29acbae141bccaf0b22e1a94d34d0bc7361e526d0bfe12c89794bc9322966dd7" {
		t.Fatalf("identities differ from the vectors: %s %s", a.PeerID(), b.PeerID())
	}
	l, h := newRatchetRegistry(a.Private()), newRatchetRegistry(b.Private())
	l.rand = &fixedReader{blocks: [][]byte{seqBytes(0x40)}}
	h.rand = &fixedReader{blocks: [][]byte{seqBytes(0x80), seqBytes(0x60)}}

	hFirst, err := h.seal(a.PeerID(), []byte("first from H"))
	if err != nil {
		t.Fatal(err)
	}
	if want := mustHex(t, "493e82fc74464a59268817623d2053c5eb8e2cc4a988b4fee179ec6b010d531d00000000000000004049bbd753277e6665d89ab736706f761e6ed67fb0a2ee51ac4e1cea"); !bytes.Equal(hFirst, want) {
		t.Fatalf("H's first-turn body\n got %x\nwant %x", hFirst, want)
	}
	lFirst, err := l.seal(b.PeerID(), []byte("first from L"))
	if err != nil {
		t.Fatal(err)
	}
	if want := mustHex(t, "79a631eede1bf9c98f12032cdeadd0e7a079398fc786b88cc846ec89af85a51a000000000000000048f500b0aac00606a5e930c48a91e1f882ed0131e86d685507f335be"); !bytes.Equal(lFirst, want) {
		t.Fatalf("L's first body\n got %x\nwant %x", lFirst, want)
	}
	if pt, err := l.open(b.PeerID(), hFirst); err != nil || string(pt) != "first from H" {
		t.Fatalf("L reads H's first turn: %q, %v", pt, err)
	}
	if pt, err := h.open(a.PeerID(), lFirst); err != nil || string(pt) != "first from L" {
		t.Fatalf("H reads L's first message: %q, %v", pt, err)
	}
	hSecond, err := h.seal(a.PeerID(), []byte("second from H"))
	if err != nil {
		t.Fatal(err)
	}
	if want := mustHex(t, "675dd574ed7789310b3d2e7681f3790b466c773b1521fecf36577958371ea52f00000001000000006406dc9171121eda02cae1bfca1916a180fffb85e409bfbb817b09cf3e"); !bytes.Equal(hSecond, want) {
		t.Fatalf("H's second-chain body\n got %x\nwant %x", hSecond, want)
	}
	if pt, err := l.open(b.PeerID(), hSecond); err != nil || string(pt) != "second from H" {
		t.Fatalf("L reads H's second chain: %q, %v", pt, err)
	}

	// H restarts with first-turn key a0..bf: its first turn matches the
	// second-session vector and L recovers on it, logging the replacement.
	h2 := newRatchetRegistry(b.Private())
	h2.rand = &fixedReader{blocks: [][]byte{seqBytes(0xa0)}}
	again, err := h2.seal(a.PeerID(), []byte("first from H"))
	if err != nil {
		t.Fatal(err)
	}
	if want := mustHex(t, "605a725d2a4adfeeb1a29e17edd621c1b7593ee8cdbc44ac6c4ab6e2f805d23c00000000000000005f61668da8f89e53b6562d9a47ff85be9d166af8395befb7d5ea286b"); !bytes.Equal(again, want) {
		t.Fatalf("the second session's first turn\n got %x\nwant %x", again, want)
	}
	var logged []string
	l.logf = func(f string, args ...any) { logged = append(logged, fmt.Sprintf(f, args...)) }
	if pt, err := l.open(b.PeerID(), again); err != nil || string(pt) != "first from H" {
		t.Fatalf("L reads the restarted H's first turn: %q, %v", pt, err)
	}
	if len(logged) != 1 || !strings.Contains(logged[0], string(b.PeerID())) {
		t.Fatalf("the replacement was not logged with H's PeerID: %q", logged)
	}
}

// dmSide is one member of a two-member conversation on a shared bus.
type dmSide struct {
	ident Identity
	m     *Messenger
	c     *Conversation
	mu    sync.Mutex
	logs  []string
}

func (d *dmSide) logged() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.logs...)
}

func openDM(t *testing.T, bus *LocalBus, ident Identity, peer PeerID, ch ChannelID) *dmSide {
	t.Helper()
	m, err := NewMessenger(ident, bus)
	if err != nil {
		t.Fatal(err)
	}
	d := &dmSide{ident: ident, m: m}
	m.ratchet.logf = func(f string, args ...any) {
		d.mu.Lock()
		d.logs = append(d.logs, fmt.Sprintf(f, args...))
		d.mu.Unlock()
	}
	c, err := m.OpenConversation(ch, []PeerID{peer})
	if err != nil {
		t.Fatal(err)
	}
	d.c = c
	t.Cleanup(func() { _ = m.Close() })
	return d
}

// newDM opens a two-member conversation with no bootstrap: l holds the
// lower PeerID.
func newDM(t *testing.T) (bus *LocalBus, l, h *dmSide) {
	t.Helper()
	bus = NewLocalBus()
	t.Cleanup(func() { bus.Close() })
	x, _ := newTestIdentity(t)
	y, _ := newTestIdentity(t)
	if string(y.PeerID()) < string(x.PeerID()) {
		x, y = y, x
	}
	l = openDM(t, bus, x, y.PeerID(), "dm")
	h = openDM(t, bus, y, x.PeerID(), "dm")
	return bus, l, h
}

func sendDM(t *testing.T, d *dmSide, text string) *Message {
	t.Helper()
	msg, err := d.c.Send(context.Background(), []byte(text))
	if err != nil {
		t.Fatalf("send %q: %v", text, err)
	}
	if len(msg.Body) == 0 || msg.Body[0] != ciphertextVersionRatchet {
		t.Fatalf("a two-member conversation sent %q without the ratchet version byte", text)
	}
	return msg
}

// inHistory returns msg as d's conversation holds it.
func inHistory(t *testing.T, d *dmSide, id MessageID) Message {
	t.Helper()
	for _, m := range d.c.History(time.Time{}) {
		if m.ID == id {
			return m
		}
	}
	t.Fatalf("message %s is not in History", id)
	return Message{}
}

func readDM(t *testing.T, d *dmSide, msg *Message) string {
	t.Helper()
	m := inHistory(t, d, msg.ID)
	pt, err := d.c.DecryptBody(&m)
	if err != nil {
		t.Fatalf("reading %s: %v", msg.ID, err)
	}
	return string(pt)
}

func expectRead(t *testing.T, d *dmSide, msg *Message, want string) {
	t.Helper()
	if got := readDM(t, d, msg); got != want {
		t.Fatalf("read %q, want %q", got, want)
	}
}

func TestTwoMemberSessionEitherMemberSendsFirst(t *testing.T) {
	t.Run("H first", func(t *testing.T) {
		_, l, h := newDM(t)
		m1 := sendDM(t, h, "h1")
		expectRead(t, l, m1, "h1")
		m2 := sendDM(t, l, "l1")
		expectRead(t, h, m2, "l1")
		m3 := sendDM(t, h, "h2")
		expectRead(t, l, m3, "h2")
	})
	t.Run("L first", func(t *testing.T) {
		_, l, h := newDM(t)
		m1 := sendDM(t, l, "l1")
		expectRead(t, h, m1, "l1")
		m2 := sendDM(t, h, "h1")
		expectRead(t, l, m2, "h1")
		m3 := sendDM(t, l, "l2")
		expectRead(t, h, m3, "l2")
	})
	t.Run("both before either reads", func(t *testing.T) {
		_, l, h := newDM(t)
		mh := sendDM(t, h, "h1")
		ml := sendDM(t, l, "l1")
		expectRead(t, l, mh, "h1")
		expectRead(t, h, ml, "l1")
		m3 := sendDM(t, h, "h2")
		expectRead(t, l, m3, "h2")
		m4 := sendDM(t, l, "l2")
		expectRead(t, h, m4, "l2")
	})
}

// L takes its first DH receive step after reading only the first of H's
// three first-turn messages; the other two arrive late and open from the
// keys that step kept.
func TestFirstDHStepKeepsLateFirstTurnMessages(t *testing.T) {
	_, l, h := newDM(t)
	h0, h1, h2 := sendDM(t, h, "h0"), sendDM(t, h, "h1"), sendDM(t, h, "h2")
	expectRead(t, l, h0, "h0")
	l0 := sendDM(t, l, "l0")
	expectRead(t, h, l0, "l0")
	h3 := sendDM(t, h, "h3")
	expectRead(t, l, h3, "h3")
	expectRead(t, l, h2, "h2")
	expectRead(t, l, h1, "h1")
}

func TestTwoSessionsBetweenTheSamePairDiffer(t *testing.T) {
	x, y := seededIdentity(t, 0x00), seededIdentity(t, 0x20)
	first := func(own Identity, peer PeerID) ratchetState {
		k, err := deriveStartKeys(own.Private(), peer)
		if err != nil {
			t.Fatal(err)
		}
		st, err := newStartState(k, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return st
	}
	for _, side := range []struct {
		name string
		own  Identity
		peer PeerID
	}{{"H's first turn", y, x.PeerID()}, {"L's first chain", x, y.PeerID()}} {
		s1, s2 := first(side.own, side.peer), first(side.own, side.peer)
		r1, _ := advanceChain(s1.sendChain)
		r2, _ := advanceChain(s2.sendChain)
		k1, n1, _ := deriveMsgKey(r1)
		k2, n2, _ := deriveMsgKey(r2)
		if k1 == k2 || n1 == n2 {
			t.Fatalf("%s: two sessions repeat the first message key or nonce", side.name)
		}
	}
}

func restartSide(t *testing.T, bus *LocalBus, d *dmSide, peer PeerID) *dmSide {
	t.Helper()
	if err := d.m.Close(); err != nil {
		t.Fatal(err)
	}
	return openDM(t, bus, d.ident, peer, "dm")
}

func TestRestartRecoversOnTheRestartedMembersNextMessage(t *testing.T) {
	for _, who := range []string{"L restarts", "H restarts"} {
		t.Run(who, func(t *testing.T) {
			bus, l, h := newDM(t)
			expectRead(t, l, sendDM(t, h, "h1"), "h1")
			expectRead(t, h, sendDM(t, l, "l1"), "l1")
			expectRead(t, l, sendDM(t, h, "h2"), "h2")
			x, y := l, h
			if who == "H restarts" {
				x, y = h, l
			}
			x = restartSide(t, bus, x, y.ident.PeerID())

			old := sendDM(t, y, "sealed under the old session")
			m := inHistory(t, x, old.ID)
			if pt, err := x.c.DecryptBody(&m); err == nil {
				t.Fatalf("the restarted member read %q from the session it lost", pt)
			}
			expectRead(t, y, sendDM(t, x, "after restart"), "after restart")
			if got := y.logged(); len(got) != 1 || !strings.Contains(got[0], string(x.ident.PeerID())) {
				t.Fatalf("the replacement was not logged once with the restarted member's PeerID: %q", got)
			}
			expectRead(t, x, sendDM(t, y, "reply"), "reply")
			expectRead(t, y, sendDM(t, x, "and on"), "and on")
		})
	}
}

func TestReplayedSessionStartsAreRefused(t *testing.T) {
	for _, who := range []string{"H's first turn", "L's first message"} {
		t.Run(who, func(t *testing.T) {
			bus, l, h := newDM(t)
			x, y := h, l // x restarts and its start bodies are replayed to y
			if who == "L's first message" {
				x, y = l, h
			}
			before := sendDM(t, x, "start one")
			expectRead(t, y, before, "start one")
			expectRead(t, x, sendDM(t, y, "answer"), "answer")
			x = restartSide(t, bus, x, y.ident.PeerID())
			after := sendDM(t, x, "start two")
			expectRead(t, y, after, "start two")

			sess := y.m.ratchet.sessions[x.ident.PeerID()]
			kept := sess.st.clone()
			for _, replay := range []*Message{before, after} {
				if pt, err := y.m.openFrom(x.ident.PeerID(), replay.Body[1:]); !errors.Is(err, ErrRatchetStartReplayed) {
					t.Fatalf("replayed start opened (%q) or failed otherwise: %v", pt, err)
				}
			}
			if !reflect.DeepEqual(kept, sess.st) {
				t.Fatal("a refused replay changed the live session")
			}
			expectRead(t, x, sendDM(t, y, "still live"), "still live")
			expectRead(t, y, sendDM(t, x, "both ways"), "both ways")
		})
	}
}

func TestABodyThatOpensNoWayLeavesTheSessionAsItWas(t *testing.T) {
	_, l, h := newDM(t)
	expectRead(t, l, sendDM(t, h, "h1"), "h1")
	expectRead(t, h, sendDM(t, l, "l1"), "l1")
	expectRead(t, l, sendDM(t, h, "h2"), "h2")
	sess := l.m.ratchet.sessions[h.ident.PeerID()]
	kept := sess.st.clone()
	if !kept.recvChainSet {
		t.Fatal("L holds no receiving chain to stash from")
	}
	for _, hdr := range []ratchetHeader{
		{PrevN: kept.recvN + 3, N: 2},                      // an unknown ratchet key: a DH step is tried
		{Pub: kept.remotePub, PrevN: 0, N: kept.recvN + 2}, // the current chain, two keys ahead
	} {
		if hdr.Pub == ([32]byte{}) {
			if _, err := rand.Read(hdr.Pub[:]); err != nil {
				t.Fatal(err)
			}
		}
		junk := make([]byte, 40)
		if _, err := rand.Read(junk); err != nil {
			t.Fatal(err)
		}
		body := append(hdr.marshal(), junk...)
		if _, err := l.m.openFrom(h.ident.PeerID(), body); !errors.Is(err, ErrRatchetDecryptFailed) {
			t.Fatalf("a forged body: %v, want ErrRatchetDecryptFailed", err)
		}
		if !reflect.DeepEqual(kept, sess.st) {
			t.Fatal("a body that opened no way changed the session")
		}
	}
	expectRead(t, l, sendDM(t, h, "h3"), "h3")
}

func TestThreeMembersUseSenderKeys(t *testing.T) {
	peers := buildConversation(t, 3, "three")
	msg, err := peers[0].g.Send(context.Background(), []byte("all of us"))
	if err != nil {
		t.Fatal(err)
	}
	if msg.Body[0] != ciphertextVersionSenderKey {
		t.Fatalf("a three-member conversation used version byte %#x", msg.Body[0])
	}
}

func TestSendIsRefusedWhenNoSessionCanBeMade(t *testing.T) {
	bus := NewLocalBus()
	t.Cleanup(func() { bus.Close() })
	ident, _ := newTestIdentity(t)
	m, err := NewMessenger(ident, bus)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	c, err := m.OpenConversation("no-key", []PeerID{"not-an-ed25519-key"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Send(context.Background(), []byte("x")); !errors.Is(err, ErrRatchetSessionMissing) {
		t.Fatalf("send to a PeerID that is no key: %v, want ErrRatchetSessionMissing", err)
	}
	if _, err := deriveStartKeys(ident.Private(), ident.PeerID()); !errors.Is(err, ErrRatchetSessionMissing) {
		t.Fatalf("a session with oneself: %v, want ErrRatchetSessionMissing", err)
	}
}
