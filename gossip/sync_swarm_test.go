/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */

package gossip

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bbmumford/minerva/identity"
	"github.com/bbmumford/minerva/internal/swarmtopic"
	"github.com/bbmumford/minerva/sdk"
	"github.com/bbmumford/swarm"
)

// syncFixture is a store with one collection, an event bus that counts the
// state changes it emits for it, a loopback node, and the identity this
// node's deltas are signed by.
type syncFixture struct {
	store   *sdk.Store
	bus     *sdk.EventBus
	node    *swarmtopic.Loopback
	writer  *identity.Keypair
	changes atomic.Int64
}

func newSyncFixture(t *testing.T) *syncFixture {
	t.Helper()
	f := &syncFixture{store: sdk.NewStore(), bus: sdk.NewEventBus(), node: swarmtopic.NewLoopback("self"),
		writer: newWriter(t)}
	if err := f.store.Register("todos", sdk.TypeLWWMap); err != nil {
		t.Fatal(err)
	}
	f.bus.OnStateChange("todos", func(string, []byte) { f.changes.Add(1) })
	return f
}

func (f *syncFixture) start(t *testing.T) *SyncManager {
	t.Helper()
	sm := NewSyncManager(f.node, "app", f.store, f.bus, f.writer)
	if err := sm.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	return sm
}

// peerRumor is a peer's rumor carrying one delta its writer signed.
func peerRumor(t *testing.T, key string) []byte {
	t.Helper()
	return signedRumor(t, "app", key)
}

func (f *syncFixture) deliverRumor(t *testing.T, sm *SyncManager, key string) {
	t.Helper()
	f.node.Deliver(swarm.Record{Topic: swarm.Topic(sm.rumorTopicName()), NodeID: "peer-1",
		Body: peerRumor(t, key), Broadcast: true})
}

// rumorsSent counts the broadcasts on the rumor topic.
func (f *syncFixture) rumorsSent(sm *SyncManager) int {
	n := 0
	for _, s := range f.node.Sent() {
		if s.Topic == swarm.Topic(sm.rumorTopicName()) && s.Broadcast {
			n++
		}
	}
	return n
}

// Stop releases the rumor subscription: the node keeps no subscriber and a
// peer's rumor reaches nothing.
func TestSyncManagerStopReleasesTheRumorSubscription(t *testing.T) {
	f := newSyncFixture(t)
	sm := f.start(t)
	if err := sm.Stop(); err != nil {
		t.Fatal(err)
	}
	if subs := f.node.Subscribers(swarm.Topic(sm.rumorTopicName())); subs != 0 {
		t.Fatalf("the rumor topic has %d subscribers after Stop, want 0", subs)
	}
	f.deliverRumor(t, sm, "after-stop")
	if got := f.changes.Load(); got != 0 {
		t.Fatalf("%d state changes after Stop, want 0", got)
	}
}

// A manager built again on the same node is the rumor topic's only
// subscriber, and a peer's rumor is emitted once.
func TestARebuiltSyncManagerIsTheOnlySubscriber(t *testing.T) {
	f := newSyncFixture(t)
	first := f.start(t)
	if err := first.Stop(); err != nil {
		t.Fatal(err)
	}
	second := f.start(t)
	defer func() { _ = second.Stop() }()
	if subs := f.node.Subscribers(swarm.Topic(second.rumorTopicName())); subs != 1 {
		t.Fatalf("the rumor topic has %d subscribers after a rebuild, want 1", subs)
	}
	f.deliverRumor(t, second, "once")
	if got := f.changes.Load(); got != 1 {
		t.Fatalf("%d state changes for one rumor, want 1", got)
	}
}

// A start that fails after subscribing releases the subscription.
func TestAFailedStartReleasesTheRumorSubscription(t *testing.T) {
	f := newSyncFixture(t)
	sm := NewSyncManager(f.node, "app", f.store, f.bus, f.writer)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := sm.rumor.Start(ctx); err != nil {
		t.Fatal(err)
	}
	if err := sm.Start(ctx); err == nil {
		t.Fatal("Start succeeded with its rumor pusher already running")
	}
	if subs := f.node.Subscribers(swarm.Topic(sm.rumorTopicName())); subs != 0 {
		t.Fatalf("the rumor topic has %d subscribers after a failed Start, want 0", subs)
	}
}

// A delivery already inside the subscriber when Stop ran emits nothing.
func TestARumorInFlightAtStopEmitsNothing(t *testing.T) {
	f := newSyncFixture(t)
	sm := f.start(t)
	if err := sm.Stop(); err != nil {
		t.Fatal(err)
	}
	(&rumorSubscriber{sm: sm}).OnBroadcast(sm.rumorTopicName(), "peer-1", peerRumor(t, "in-flight"))
	if got := f.changes.Load(); got != 0 {
		t.Fatalf("%d state changes from a delivery after Stop, want 0", got)
	}
}

// settle waits until cond holds or a second passes, then a further quiet
// period, so a loop that keeps sending has time to show itself.
func settle(cond func() bool) {
	deadline := time.Now().Add(time.Second)
	for !cond() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(300 * time.Millisecond)
}

// A local change is broadcast once: this node's own broadcast comes back to
// its own subscriber, and the change it emits is not pushed again.
func TestALocalChangeIsBroadcastOnce(t *testing.T) {
	f := newSyncFixture(t)
	sm := f.start(t)
	defer func() { _ = sm.Stop() }()
	f.bus.Emit(sdk.Event{Type: sdk.EventStateChange, Collection: "todos", Key: "local", Value: []byte("v")})
	settle(func() bool { return f.rumorsSent(sm) >= 1 })
	if got := f.rumorsSent(sm); got != 1 {
		t.Fatalf("%d rumor broadcasts for one local change, want 1", got)
	}
}

// A peer's delta reaches the event bus and is not pushed back out.
func TestAPeersDeltaIsNotPushedBack(t *testing.T) {
	f := newSyncFixture(t)
	sm := f.start(t)
	defer func() { _ = sm.Stop() }()
	f.deliverRumor(t, sm, "from-peer")
	settle(func() bool { return false })
	if got := f.changes.Load(); got != 1 {
		t.Fatalf("%d state changes for the peer's delta, want 1", got)
	}
	if got := f.rumorsSent(sm); got != 0 {
		t.Fatalf("%d rumor broadcasts for a peer's delta, want 0", got)
	}
}
