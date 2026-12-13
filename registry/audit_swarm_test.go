/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */

package registry

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"testing"
	"time"

	"github.com/bbmumford/minerva/internal/swarmtopic"
	"github.com/bbmumford/swarm"
)

// nopTransport reaches no peer: a node wired to it signs its records and
// delivers them to its own subscribers, as every node does, and sends nothing.
type nopTransport struct{}

func (nopTransport) LocalID() swarm.NodeID                { return "" }
func (nopTransport) Send(swarm.NodeID, []byte) error      { return nil }
func (nopTransport) Broadcast([]byte) error               { return nil }
func (nopTransport) Peers() []swarm.NodeID                { return nil }
func (nopTransport) OnReceive(func(swarm.NodeID, []byte)) {}
func (nopTransport) OnPeerJoin(func(swarm.NodeID))        {}
func (nopTransport) OnPeerLeave(func(swarm.NodeID))       {}

// swarmNode returns a wired swarm node: its Broadcast delivers to this node's
// own subscribers on the caller's goroutine before it returns.
func swarmNode(t *testing.T) swarmtopic.Node {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	n, err := swarm.New(swarm.Config{PrivKey: priv, TrustCheck: func(swarm.Record) error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	if err := swarm.Wire(n, nopTransport{}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = n.Stop() })
	sn, ok := n.(swarmtopic.Node)
	if !ok {
		t.Fatal("the swarm node does not broadcast")
	}
	return sn
}

// within runs fn and fails the test when it has not returned after d: a call
// that waits on a lock its own goroutine holds never returns.
func within(t *testing.T, d time.Duration, what string, fn func() error) {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- fn() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
	case <-time.After(d):
		t.Fatalf("%s did not return within %s", what, d)
	}
}

func signedAttestation(t *testing.T, appCID string) *AuditAttestation {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	a := &AuditAttestation{AuditorPubKey: pub, AppCID: appCID, Verdict: AuditSafe, Timestamp: time.Now()}
	SignAttestation(a, priv)
	return a
}

// A valid attestation submitted on a node that delivers its own broadcast to
// this registry's subscriber is stored once and Submit returns.
func TestSubmitThroughASubscribedNodeReturns(t *testing.T) {
	r := NewAuditRegistry(swarmNode(t))
	defer r.Close()
	a := signedAttestation(t, "bafy-app")
	within(t, 2*time.Second, "Submit", func() error { return r.Submit(a) })
	if got := r.Lookup("bafy-app"); len(got) != 1 {
		t.Fatalf("Lookup = %d attestations, want 1", len(got))
	}
}

// A peer's attestation is stored and not broadcast again: the broadcast
// already reached every node its tree reaches.
func TestAPeersAttestationIsStoredAndNotBroadcastAgain(t *testing.T) {
	n := swarmtopic.NewLoopback("self")
	r := NewAuditRegistry(n)
	defer r.Close()
	data, err := json.Marshal(signedAttestation(t, "bafy-peer"))
	if err != nil {
		t.Fatal(err)
	}
	within(t, 2*time.Second, "delivery", func() error {
		n.Deliver(swarm.Record{Topic: auditTopic, NodeID: "peer-1", Body: data, Broadcast: true})
		return nil
	})
	if got := r.Lookup("bafy-peer"); len(got) != 1 {
		t.Fatalf("Lookup = %d attestations, want 1", len(got))
	}
	if sent := n.Sent(); len(sent) != 0 {
		t.Fatalf("the registry sent %+v for a received attestation, want nothing", sent)
	}
}

// After Close no attestation reaches the registry, and a registry built again
// on the same node is the topic's only subscriber.
func TestCloseReleasesTheAuditSubscription(t *testing.T) {
	n := swarmtopic.NewLoopback("self")
	r := NewAuditRegistry(n)
	r.Close()
	data, err := json.Marshal(signedAttestation(t, "bafy-late"))
	if err != nil {
		t.Fatal(err)
	}
	n.Deliver(swarm.Record{Topic: auditTopic, NodeID: "peer-1", Body: data, Broadcast: true})
	if got := r.Lookup("bafy-late"); len(got) != 0 {
		t.Fatalf("a closed registry stored %d attestations", len(got))
	}
	again := NewAuditRegistry(n)
	defer again.Close()
	if subs := n.Subscribers(auditTopic); subs != 1 {
		t.Fatalf("the audit topic has %d subscribers after a rebuild, want 1", subs)
	}
}
