/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */

package gossip

import (
	"bytes"
	"context"
	"errors"
	"testing"

	gossippb "github.com/bbmumford/minerva/gossip/proto"
	"github.com/bbmumford/minerva/identity"
	"github.com/bbmumford/minerva/sdk"
	"github.com/bbmumford/swarm"
	"google.golang.org/protobuf/proto"
)

func newWriter(t *testing.T) *identity.Keypair {
	t.Helper()
	kp, err := identity.Generate()
	if err != nil {
		t.Fatal(err)
	}
	return kp
}

// signedDelta is one delta on "todos" that a fresh writer signed for appID.
func signedDelta(t *testing.T, appID, key string) *gossippb.CRDTDelta {
	t.Helper()
	d := &gossippb.CRDTDelta{Collection: "todos", Key: key, Value: []byte("v"), Hlc: 1}
	signDelta(appID, d, newWriter(t))
	return d
}

func rumorOf(t *testing.T, appID string, d *gossippb.CRDTDelta) []byte {
	t.Helper()
	b, err := proto.Marshal(&gossippb.GossipEnvelope{AppId: appID, SenderId: "peer-1", Deltas: []*gossippb.CRDTDelta{d}})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// signedRumor is a peer's rumor for appID carrying one delta its writer
// signed.
func signedRumor(t *testing.T, appID, key string) []byte {
	t.Helper()
	return rumorOf(t, appID, signedDelta(t, appID, key))
}

// A local change goes out signed by the manager's writer, for its app.
func TestALocalDeltaIsSignedByItsWriter(t *testing.T) {
	f := newSyncFixture(t)
	sm := f.start(t)
	defer func() { _ = sm.Stop() }()
	f.bus.Emit(sdk.Event{Type: sdk.EventStateChange, Collection: "todos", Key: "local", Value: []byte("v")})
	settle(func() bool { return f.rumorsSent(sm) >= 1 })
	var sent []byte
	for _, s := range f.node.Sent() {
		if s.Topic == swarm.Topic(sm.rumorTopicName()) {
			sent = s.Body
		}
	}
	var env gossippb.GossipEnvelope
	if err := proto.Unmarshal(sent, &env); err != nil || len(env.Deltas) != 1 {
		t.Fatalf("the rumor sent = %v (%v), want one delta", &env, err)
	}
	d := env.Deltas[0]
	if !bytes.Equal(d.WriterPubKey, f.writer.PublicKey) {
		t.Fatalf("the delta names writer %x, want the manager's %x", d.WriterPubKey, f.writer.PublicKey)
	}
	if err := verifyDelta("app", d); err != nil {
		t.Fatalf("the pushed delta does not verify: %v", err)
	}
}

// A peer's delta reaches the event bus only with its writer's valid
// signature for this app: unsigned, signed for another app, changed after
// signing, or carrying another writer's key, it is refused.
func TestAPeersDeltaWithoutItsWritersSignatureIsRefused(t *testing.T) {
	f := newSyncFixture(t)
	sm := f.start(t)
	defer func() { _ = sm.Stop() }()
	deliver := func(body []byte) {
		f.node.Deliver(swarm.Record{Topic: swarm.Topic(sm.rumorTopicName()), NodeID: "peer-1", Body: body, Broadcast: true})
	}
	unsigned := &gossippb.CRDTDelta{Collection: "todos", Key: "unsigned", Value: []byte("v"), Hlc: 1}
	changed := signedDelta(t, "app", "changed")
	changed.Value = []byte("forged")
	swapped := signedDelta(t, "app", "swapped")
	swapped.WriterPubKey = newWriter(t).PublicKey
	for name, body := range map[string][]byte{
		"unsigned":              rumorOf(t, "app", unsigned),
		"signed for other-app":  rumorOf(t, "app", signedDelta(t, "other-app", "replayed")),
		"changed after signing": rumorOf(t, "app", changed),
		"another writer's key":  rumorOf(t, "app", swapped),
	} {
		deliver(body)
		if got := f.changes.Load(); got != 0 {
			t.Fatalf("%s: the delta reached the event bus", name)
		}
	}
	deliver(signedRumor(t, "app", "signed"))
	if got := f.changes.Load(); got != 1 {
		t.Fatalf("%d state changes for a signed delta, want 1", got)
	}
}

// Without a writer, Start refuses before it subscribes or registers anything
// (its own refusal, not the pusher's wrapped one), and the pusher starts
// nothing.
func TestStartRefusesWithoutAWriter(t *testing.T) {
	f := newSyncFixture(t)
	sm := NewSyncManager(f.node, "app", f.store, f.bus, nil)
	if err := sm.Start(context.Background()); err != errNoWriter {
		t.Fatalf("Start without a writer = %v, want errNoWriter itself", err)
	}
	if subs := f.node.Subscribers(swarm.Topic(sm.rumorTopicName())); subs != 0 {
		t.Fatalf("the rumor topic has %d subscribers after a refused Start, want 0", subs)
	}
	short := &identity.Keypair{PublicKey: f.writer.PublicKey}
	if err := NewRumorPusher(f.node, "app", short).Start(context.Background()); !errors.Is(err, errNoWriter) {
		t.Fatalf("RumorPusher.Start without a private key = %v, want errNoWriter", err)
	}
}
