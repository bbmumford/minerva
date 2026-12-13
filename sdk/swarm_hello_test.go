/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */

package sdk

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/bbmumford/minerva/identity"
	"github.com/bbmumford/swarm"
)

func newKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func idOf(t *testing.T, pub ed25519.PublicKey) swarm.NodeID {
	t.Helper()
	id, err := nodeIDOf(pub)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

type connEnd struct {
	t      *ConnTransport
	mu     sync.Mutex
	joined []swarm.NodeID
	left   []swarm.NodeID
	frames [][]byte
	from   []swarm.NodeID
	done   chan error
}

func runEnd(t *testing.T, priv ed25519.PrivateKey, c net.Conn) *connEnd {
	t.Helper()
	ct, err := NewConnTransport(priv, c)
	if err != nil {
		t.Fatal(err)
	}
	e := &connEnd{t: ct, done: make(chan error, 1)}
	e.t.OnPeerJoin(func(p swarm.NodeID) { e.mu.Lock(); e.joined = append(e.joined, p); e.mu.Unlock() })
	e.t.OnPeerLeave(func(p swarm.NodeID) { e.mu.Lock(); e.left = append(e.left, p); e.mu.Unlock() })
	e.t.OnReceive(func(from swarm.NodeID, f []byte) {
		e.mu.Lock()
		e.from, e.frames = append(e.from, from), append(e.frames, f)
		e.mu.Unlock()
	})
	go func() { e.done <- e.t.Run() }()
	return e
}

func (e *connEnd) joins() int { e.mu.Lock(); defer e.mu.Unlock(); return len(e.joined) }

// closeChecked closes c and fails the test when Close reports an error; a
// test defers it where it would defer c.Close().
func closeChecked(t *testing.T, c io.Closer) {
	t.Helper()
	if err := c.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("timed out")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func waitErr(t *testing.T, done chan error) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not return")
		return nil
	}
}

func readRaw(c net.Conn) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		return nil, err
	}
	b := make([]byte, binary.BigEndian.Uint32(hdr[:]))
	_, err := io.ReadFull(c, b)
	return b, err
}

func writeRaw(c net.Conn, b []byte) error {
	buf := make([]byte, 4+len(b))
	binary.BigEndian.PutUint32(buf, uint32(len(b)))
	copy(buf[4:], b)
	_, err := c.Write(buf)
	return err
}

// fakeHello plays the far end of a hello by hand: it reads the transport's
// offer, sends offer, reads the transport's proof and sends proof(offer it
// read). It returns what it read.
func fakeHello(c net.Conn, offer []byte, proof func(theirOffer []byte) []byte) (theirOffer, theirProof []byte) {
	theirOffer, err := readRaw(c)
	if err != nil {
		return nil, nil
	}
	if writeRaw(c, offer) != nil {
		return theirOffer, nil
	}
	theirProof, err = readRaw(c)
	if err != nil {
		return theirOffer, nil
	}
	_ = writeRaw(c, proof(theirOffer))
	return theirOffer, theirProof
}

// signedProof is the proof an honest holder of priv sends to the side whose
// offer was theirOffer, having offered ownNonce; nil for an offer that does
// not parse. It runs on the fake end's goroutine, so it reports nothing to t.
func signedProof(priv ed25519.PrivateKey, ownNonce []byte, theirOffer []byte) []byte {
	theirPub, theirNonce, _, err := parseHelloOffer(theirOffer)
	if err != nil {
		return nil
	}
	return ed25519.Sign(priv, helloProofMessage(theirNonce, ownNonce, priv.Public().(ed25519.PublicKey), theirPub))
}

func nonce(t *testing.T) []byte {
	t.Helper()
	b := make([]byte, helloNonceSize)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

// Two ends of one connection prove each other in the hello, carry frames
// both ways with the sender as from, refuse any other NodeID, and report the
// peer gone when the connection ends.
func TestConnTransportCarriesFramesBetweenTheTwoProvedEnds(t *testing.T) {
	pubA, privA := newKey(t)
	pubB, privB := newKey(t)
	idA, idB := idOf(t, pubA), idOf(t, pubB)
	ca, cb := net.Pipe()
	a, b := runEnd(t, privA, ca), runEnd(t, privB, cb)
	waitFor(t, func() bool { return len(a.t.Peers()) == 1 && len(b.t.Peers()) == 1 })
	if a.t.Peers()[0] != idB || b.t.Peers()[0] != idA || a.t.Peer() != idB {
		t.Fatalf("peers %v / %v, want each other", a.t.Peers(), b.t.Peers())
	}
	if err := a.t.Send(idB, []byte("f1")); err != nil {
		t.Fatal(err)
	}
	if err := b.t.Broadcast([]byte("f2")); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { b.mu.Lock(); defer b.mu.Unlock(); return len(b.frames) == 1 })
	waitFor(t, func() bool { a.mu.Lock(); defer a.mu.Unlock(); return len(a.frames) == 1 })
	if string(b.frames[0]) != "f1" || b.from[0] != idA || string(a.frames[0]) != "f2" || a.from[0] != idB {
		t.Fatalf("b got %q from %v, a got %q from %v", b.frames, b.from, a.frames, a.from)
	}
	if err := a.t.Send("node-c", []byte("x")); !errors.Is(err, ErrNotThePeer) {
		t.Fatalf("Send to another node = %v, want ErrNotThePeer", err)
	}
	_ = a.t.Close()
	if err := waitErr(t, a.done); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("Run of the end that closed = %v, want io.ErrClosedPipe", err)
	}
	if err := waitErr(t, b.done); !errors.Is(err, io.EOF) {
		t.Fatalf("Run of the other end = %v, want io.EOF", err)
	}
	if len(a.left) != 1 || a.left[0] != idB || len(b.left) != 1 || b.left[0] != idA {
		t.Fatalf("left %v / %v, want each other once", a.left, b.left)
	}
}

// A peer that claims a NodeID its key does not name, offers this node's own
// key back, or offers another node's key it cannot sign for, is refused and
// never published.
func TestHelloRefusesAForgedIdentity(t *testing.T) {
	victimPub, _ := newKey(t)
	_, privA := newKey(t)
	attPub, attPriv := newKey(t)
	cases := []struct {
		name  string
		offer func(aOffer []byte) []byte // nil: built from the pieces below
		pub   ed25519.PublicKey
		id    swarm.NodeID
		want  error
	}{
		{name: "victim's NodeID with the attacker's key", pub: attPub, id: idOf(t, victimPub), want: ErrHelloForged},
		{name: "the victim's key and NodeID, proved with the attacker's key", pub: victimPub, id: idOf(t, victimPub), want: ErrHelloUnproved},
		{name: "this node's own offer reflected", offer: func(aOffer []byte) []byte { return aOffer }, want: ErrHelloForged},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ca, cb := net.Pipe()
			a := runEnd(t, privA, ca)
			n := nonce(t)
			go func() {
				theirOffer, err := readRaw(cb)
				if err != nil {
					return
				}
				offer := helloOffer(tc.pub, n, tc.id)
				if tc.offer != nil {
					offer = tc.offer(theirOffer)
				}
				if writeRaw(cb, offer) != nil {
					return
				}
				if _, err := readRaw(cb); err != nil {
					return
				}
				_ = writeRaw(cb, signedProof(attPriv, n, theirOffer))
			}()
			if err := waitErr(t, a.done); !errors.Is(err, tc.want) {
				t.Fatalf("Run = %v, want %v", err, tc.want)
			}
			if a.joins() != 0 || len(a.t.Peers()) != 0 || a.t.Peer() != "" {
				t.Fatalf("a refused peer was published: joined %v, peers %v", a.joined, a.t.Peers())
			}
			select {
			case <-a.t.Authenticated():
				t.Fatal("Authenticated closed for a refused peer")
			default:
			}
		})
	}
}

// A proof recorded from one connection does not prove its signer on another,
// even to the same node: it signed that connection's challenge, not this
// one's.
func TestHelloRefusesAReplayedProof(t *testing.T) {
	pubA, privA := newKey(t)
	_, privB := newKey(t)

	// B proves itself honestly to A (played here by hand with A's key); the
	// recording keeps B's offer and proof.
	c1, c2 := net.Pipe()
	b := runEnd(t, privB, c1)
	nA := nonce(t)
	bOffer, bProof := fakeHello(c2, helloOffer(pubA, nA, idOf(t, pubA)), func(theirOffer []byte) []byte {
		return signedProof(privA, nA, theirOffer)
	})
	waitFor(t, func() bool { return b.joins() == 1 })
	if bOffer == nil || bProof == nil {
		t.Fatal("the recording missed B's hello")
	}
	_ = c2.Close()

	// The attacker replays B's offer and proof to A on a new connection.
	d1, d2 := net.Pipe()
	a := runEnd(t, privA, d1)
	go fakeHello(d2, bOffer, func([]byte) []byte { return bProof })
	if err := waitErr(t, a.done); !errors.Is(err, ErrHelloUnproved) {
		t.Fatalf("Run = %v, want ErrHelloUnproved", err)
	}
	if a.joins() != 0 || a.t.Peer() != "" {
		t.Fatal("a replayed proof published its signer")
	}
}

// The browser's trust check admits any record whose signature and key
// binding verify, whoever signed it, and refuses a record whose body, key or
// NodeID was changed after signing, or that carries no signature.
func TestVerifiedRecordTrustAdmitsAnyVerifiedRecord(t *testing.T) {
	pub, priv := newKey(t)
	otherPub, _ := newKey(t)
	n, err := swarm.New(swarm.Config{PrivKey: priv, TrustCheck: func(swarm.Record) error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = n.Stop() }()
	// A node publishes only once a transport is wired; this one has no peers.
	relay, err := NewRelayTransport(priv, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = relay.Close() }()
	if err := swarm.Wire(n, relay); err != nil {
		t.Fatal(err)
	}
	if err := n.PublishKeyed("market.t", "k", []byte("signed")); err != nil {
		t.Fatal(err)
	}
	rec, ok := n.GetKeyed("market.t", idOf(t, pub), "k")
	if !ok {
		t.Fatal("the node holds no record it published")
	}
	if err := VerifiedRecordTrust(rec); err != nil {
		t.Fatalf("a record another node signed was refused: %v", err)
	}
	for name, mutate := range map[string]func(r *swarm.Record){
		"body changed":           func(r *swarm.Record) { r.Body = []byte("forged") },
		"key swapped":            func(r *swarm.Record) { r.PubKey = otherPub },
		"NodeID of another node": func(r *swarm.Record) { r.NodeID = idOf(t, otherPub) },
		"no signature":           func(r *swarm.Record) { r.Sig = nil },
	} {
		forged := rec
		forged.Body = append([]byte(nil), rec.Body...)
		mutate(&forged)
		if err := VerifiedRecordTrust(forged); !errors.Is(err, ErrUnverifiedRecord) {
			t.Fatalf("%s: VerifiedRecordTrust = %v, want ErrUnverifiedRecord", name, err)
		}
	}
}

// A length prefix beyond the bound ends the connection instead of being
// allocated.
func TestConnTransportRefusesAnOversizedFrame(t *testing.T) {
	_, privA := newKey(t)
	_, privB := newKey(t)
	ca, cb := net.Pipe()
	a, b := runEnd(t, privA, ca), runEnd(t, privB, cb)
	waitFor(t, func() bool { return a.joins() == 1 && b.joins() == 1 })
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], maxConnFrame+1)
	go func() { _, _ = cb.Write(hdr[:]) }()
	if err := waitErr(t, a.done); err == nil || !bytes.Contains([]byte(err.Error()), []byte("exceeds")) {
		t.Fatalf("Run = %v, want the frame bound refusal", err)
	}
}

// ComposeSwarmNode needs the minerva identity key and a relay connection
// keyed by it: no transport, a typed-nil one, one keyed for another node, a
// typed-nil connection and no key are each refused without a panic, and a
// working transport composes a node.
func TestComposeSwarmNodeRefusesMissingOrMismatchedDependencies(t *testing.T) {
	defer func() {
		if p := recover(); p != nil {
			t.Fatalf("a missing dependency panicked: %v", p)
		}
	}()
	kp, err := identity.Generate()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ComposeSwarmNode(kp, nil); err == nil {
		t.Fatal("composed with no transport")
	}
	var typed *ConnTransport
	if _, err := ComposeSwarmNode(kp, typed); err == nil {
		t.Fatal("composed with a typed-nil transport")
	}
	var nilConn *net.TCPConn
	if _, err := NewConnTransport(kp.PrivateKey, nilConn); err == nil {
		t.Fatal("a transport was built over a typed-nil connection")
	}
	if _, err := NewConnTransport(kp.PrivateKey, nil); err == nil {
		t.Fatal("a transport was built over no connection")
	}
	ca, cb := net.Pipe()
	defer closeChecked(t, cb)
	_, otherPriv := newKey(t)
	other, err := NewConnTransport(otherPriv, ca)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ComposeSwarmNode(kp, other); err == nil {
		t.Fatal("composed over a transport keyed for another node")
	}
	if _, err := ComposeSwarmNode(nil, other); err == nil {
		t.Fatal("composed with no identity key")
	}
	working, err := NewConnTransport(kp.PrivateKey, ca)
	if err != nil {
		t.Fatal(err)
	}
	n, err := ComposeSwarmNode(kp, working)
	if err != nil || n == nil {
		t.Fatalf("ComposeSwarmNode over a working transport = %v, %v", n, err)
	}
	_ = n.Stop()
}
