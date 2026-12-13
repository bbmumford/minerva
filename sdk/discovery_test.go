/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */
package sdk

import (
	"context"
	"crypto/ed25519"
	"errors"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	rdisc "github.com/bbmumford/reach/discovery"
	sgossip "github.com/bbmumford/swarm/gossip"
)

// The browser's DNS answers are host:port strings; each dialable one becomes
// a reach candidate from the layer's source, and the rest are left out.
func TestHostPortLayerAnswersReachPeerAddresses(t *testing.T) {
	l := newHostPortLayer("dns", func(context.Context) ([]string, error) {
		return []string{"seed.example.com:4001", "[2001:db8::1]:4002", "noport", "zero.example.com:0", "word.example.com:x", ":4003"}, nil
	})
	got, err := l.Discover(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := []rdisc.PeerAddress{
		{Host: "seed.example.com", Port: 4001, Source: "dns"},
		{Host: "2001:db8::1", Port: 4002, Source: "dns"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("candidates %+v, want %+v", got, want)
	}
}

// An answer with candidates is kept for the layer's TTL; a failed lookup is
// returned and not kept, and neither is an empty answer.
func TestHostPortLayerKeepsAnAnswerForItsTTL(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	var calls int
	answers := [][]string{nil, {"a.example.com:1"}}
	var fail bool
	l := newHostPortLayer("dns", func(context.Context) ([]string, error) {
		calls++
		if fail {
			return nil, errors.New("doh down")
		}
		a := answers[0]
		if len(answers) > 1 {
			answers = answers[1:]
		}
		return a, nil
	})
	l.now = func() time.Time { return now }
	ctx := context.Background()
	if got, _ := l.Discover(ctx); len(got) != 0 || calls != 1 {
		t.Fatalf("first ask: %d candidates after %d lookups, want 0 after 1", len(got), calls)
	}
	if got, _ := l.Discover(ctx); len(got) != 1 || calls != 2 {
		t.Fatalf("an empty answer was kept: %d candidates after %d lookups, want 1 after 2", len(got), calls)
	}
	now = now.Add(dnsCacheTTL - time.Second)
	if got, _ := l.Discover(ctx); len(got) != 1 || calls != 2 {
		t.Fatalf("within the TTL: %d candidates after %d lookups, want the kept 1 after 2", len(got), calls)
	}
	now = now.Add(2 * time.Second)
	fail = true
	if got, err := l.Discover(ctx); err == nil || got != nil || calls != 3 {
		t.Fatalf("past the TTL with a failing lookup: %v, %v after %d lookups, want the error after 3", got, err, calls)
	}
	if _, err := l.Discover(ctx); err == nil || calls != 4 {
		t.Fatalf("a failed lookup was kept: %v after %d lookups, want a new lookup", err, calls)
	}
}

// Peer exchange yields a candidate per dialable address an entry advertises,
// and one with no host for an entry with none, so its peer is still recorded.
func TestPEXLayerAnswersEachAdvertisedAddress(t *testing.T) {
	l := pexLayer{known: func() []sgossip.PEXEntry {
		return []sgossip.PEXEntry{
			{NodeID: "p1", Addresses: []string{"10.0.0.1:4001", "10.0.0.2:4001"}},
			{NodeID: "p2"},
			{NodeID: "p3", Addresses: []string{"not-an-address"}},
		}
	}}
	got, err := l.Discover(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := []rdisc.PeerAddress{
		{Host: "10.0.0.1", Port: 4001, NodeID: "p1", Source: "pex"},
		{Host: "10.0.0.2", Port: 4001, NodeID: "p1", Source: "pex"},
		{NodeID: "p2", Source: "pex"},
		{NodeID: "p3", Source: "pex"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("candidates %+v, want %+v", got, want)
	}
}

// A candidate is recorded under its node ID with its address, a second address
// joins the first, and candidates with no node ID or with the node's own are
// not recorded; one with no host is recorded without an address.
func TestADiscoveredPeerIsRecordedUnderItsNodeID(t *testing.T) {
	n := NewNode()
	n.peerID = "self"
	n.ingestDiscoveredPeer(rdisc.PeerAddress{Host: "10.0.0.1", Port: 4001, NodeID: "p1", Source: "mdns"})
	n.ingestDiscoveredPeer(rdisc.PeerAddress{Host: "::1", Port: 4002, NodeID: "p1", Source: "pex"})
	p := n.peerManager.Get("p1")
	if p == nil || p.State != PeerStateDiscovered || !reflect.DeepEqual(p.Addresses, []string{"10.0.0.1:4001", "[::1]:4002"}) {
		t.Fatalf("p1 recorded as %+v, want Discovered at 10.0.0.1:4001 and [::1]:4002", p)
	}
	n.ingestDiscoveredPeer(rdisc.PeerAddress{Host: "seed.example.com", Port: 4001, Source: "dns"})
	n.ingestDiscoveredPeer(rdisc.PeerAddress{Host: "10.0.0.9", Port: 4001, NodeID: "self", Source: "mdns"})
	if c := n.peerManager.Count(); c != 1 {
		t.Fatalf("%d peers after a candidate with no node ID and one with the node's own, want 1", c)
	}
	n.ingestDiscoveredPeer(rdisc.PeerAddress{NodeID: "p2", Source: "pex"})
	if p := n.peerManager.Get("p2"); p == nil || len(p.Addresses) != 0 {
		t.Fatalf("p2 recorded as %+v, want a peer with no address", p)
	}
}

// fakeLayer answers one candidate and counts its start and stop.
type fakeLayer struct {
	starts, stops, asks atomic.Int32
}

func (f *fakeLayer) Discover(context.Context) ([]rdisc.PeerAddress, error) {
	f.asks.Add(1)
	return []rdisc.PeerAddress{{Host: "10.0.0.1", Port: 4001, NodeID: "p1", Source: "fake"}}, nil
}

// Discovery starts its layers, asks them at once rather than after the first
// interval, and stopDiscovery stops each layer once the loop has returned.
func TestDiscoveryAsksAtOnceAndStopsItsLayers(t *testing.T) {
	n := NewNode()
	n.peerID = "self"
	f := &fakeLayer{}
	ctx, cancel := context.WithCancel(context.Background())
	n.startDiscovery(ctx, []discoveryLayer{{
		name:  "fake",
		d:     f,
		start: func(context.Context) error { f.starts.Add(1); return nil },
		stop:  func() { f.stops.Add(1) },
	}}, time.Hour)
	deadline := time.Now().Add(5 * time.Second)
	for n.peerManager.Get("p1") == nil {
		if time.Now().After(deadline) {
			cancel()
			t.Fatalf("no candidate recorded within 5s of starting with an hour's interval (asks %d)", f.asks.Load())
		}
		time.Sleep(5 * time.Millisecond)
	}
	if f.starts.Load() != 1 || f.stops.Load() != 0 {
		t.Fatalf("starts %d, stops %d while running, want 1 and 0", f.starts.Load(), f.stops.Load())
	}
	cancel()
	n.stopDiscovery()
	if f.stops.Load() != 1 {
		t.Fatalf("stops %d after stopDiscovery, want 1", f.stops.Load())
	}
	n.stopDiscovery()
	if f.stops.Load() != 1 {
		t.Fatalf("stops %d after a second stopDiscovery, want 1", f.stops.Load())
	}
}

// The mDNS layer's key lookup answers the key the PeerManager holds, and nil
// for an unknown peer or one with no key, which reach keeps on first use.
func TestPeerPublicKeyIsTheKeyThePeerManagerHolds(t *testing.T) {
	n := NewNode()
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	var key [32]byte
	copy(key[:], pub)
	n.peerManager.Add(&Peer{ID: "keyed", PublicKey: key})
	n.peerManager.Add(&Peer{ID: "unkeyed"})
	if got := n.peerPublicKey("keyed"); !pub.Equal(got) {
		t.Fatalf("key of a keyed peer %x, want %x", got, pub)
	}
	if got := n.peerPublicKey("unkeyed"); got != nil {
		t.Fatalf("key of a peer with none %x, want nil", got)
	}
	if got := n.peerPublicKey("unknown"); got != nil {
		t.Fatalf("key of an unknown peer %x, want nil", got)
	}
}
