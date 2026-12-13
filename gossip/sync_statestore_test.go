/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */

package gossip

import (
	"context"
	"testing"

	gossippb "github.com/bbmumford/minerva/gossip/proto"
	"github.com/bbmumford/minerva/internal/swarmtopic"
	"github.com/bbmumford/minerva/sdk"
	"github.com/bbmumford/swarm"
	"google.golang.org/protobuf/proto"
)

// The collection store holds no records yet, so a delta handed to it is not
// merged anywhere: Apply must refuse it rather than report it applied, which
// a record store's caller counts as a record landed.
func TestCRDTStateStore_ApplyRefusesWhatItCannotMerge(t *testing.T) {
	cs := &CRDTStateStore{collection: "todos", crdtType: sdk.TypeLWWMap, appID: "app"}
	data, err := proto.Marshal(&gossippb.CRDTDelta{Collection: "todos", Key: "k", Value: []byte("v")})
	if err != nil {
		t.Fatal(err)
	}
	if err := cs.Apply(data); err == nil {
		t.Fatal("Apply reported a delta applied that no CRDT state received")
	}
}

// Until the collection store holds its records, SyncManager publishes no
// collection as stateful records: a store that serves nothing and merges
// nothing would be state sync in name only. Deltas travel on the rumor topic,
// which Start subscribes: a peer's rumor reaches the event bus, and a record
// on the collection's own topic reaches nothing.
func TestSyncManager_RegistersNoCollectionAsAStateTopic(t *testing.T) {
	store := sdk.NewStore()
	if err := store.Register("todos", sdk.TypeLWWMap); err != nil {
		t.Fatal(err)
	}
	node := swarmtopic.NewLoopback("self")
	bus := sdk.NewEventBus()
	got := make(chan string, 4)
	bus.OnStateChange("todos", func(key string, _ []byte) { got <- key })
	sm := NewSyncManager(node, "app", store, bus, newWriter(t))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := sm.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() {
		if err := sm.Stop(); err != nil {
			t.Errorf("Stop: %v", err)
		}
	}()

	rumor := signedRumor(t, "app", "from-rumor")
	node.Deliver(swarm.Record{Topic: swarm.Topic(sm.topicName("todos")), NodeID: "peer-1", Body: rumor})
	node.Deliver(swarm.Record{Topic: swarm.Topic(sm.rumorTopicName()), NodeID: "peer-1", Body: rumor, Broadcast: true})
	select {
	case key := <-got:
		if key != "from-rumor" {
			t.Fatalf("state change for %q, want from-rumor", key)
		}
	default:
		t.Fatal("the peer's rumor did not reach the event bus")
	}
	select {
	case key := <-got:
		t.Fatalf("a second state change (%q): the collection's topic is subscribed", key)
	default:
	}
	for _, s := range node.Sent() {
		if !s.Broadcast {
			t.Fatalf("Start published a stateful record: %+v", s)
		}
	}
}
