/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */
package gossip

import (
	"context"
	"fmt"
	"sync"

	"github.com/bbmumford/minerva/crdt"
	gossippb "github.com/bbmumford/minerva/gossip/proto"
	"github.com/bbmumford/minerva/identity"
	"github.com/bbmumford/minerva/internal/swarmtopic"
	"google.golang.org/protobuf/proto"
)

// RumorPusher listens for local CRDT mutations and pushes them immediately
// as broadcasts on the swarm node. This provides sub-second propagation of
// state changes to the peers the broadcast reaches. Every delta it pushes is
// signed by writer, the minerva identity that wrote it, since a receiver
// refuses a delta whose writer signature does not verify.
type RumorPusher struct {
	node   swarmtopic.Node
	appID  string
	writer *identity.Keypair

	mu      sync.Mutex
	pending chan rumorItem
	cancel  context.CancelFunc
	stopped bool
}

// rumorItem is a queued delta waiting to be published.
type rumorItem struct {
	collection string
	delta      crdt.Delta
}

// NewRumorPusher creates a RumorPusher on the host's swarm node whose deltas
// writer signs; Start refuses to run without a writer that can sign.
func NewRumorPusher(node swarmtopic.Node, appID string, writer *identity.Keypair) *RumorPusher {
	return &RumorPusher{
		node:    node,
		appID:   appID,
		writer:  writer,
		pending: make(chan rumorItem, 256),
	}
}

// PushDelta queues a CRDT delta for immediate broadcast to peers.
// Non-blocking: if the queue is full, the delta is dropped and the error says
// so; the change stays in the store it came from.
func (rp *RumorPusher) PushDelta(collection string, delta crdt.Delta) error {
	select {
	case rp.pending <- rumorItem{collection: collection, delta: delta}:
		return nil
	default:
		return fmt.Errorf("gossip: rumor queue full, delta dropped (collection=%s key=%s)", collection, delta.Key)
	}
}

// Start begins the rumor push loop. It drains the pending queue and publishes
// each delta, signed by the writer, as a protobuf GossipEnvelope on the
// broadcast topic. Without a writer that can sign it starts nothing.
func (rp *RumorPusher) Start(ctx context.Context) error {
	if err := checkWriter(rp.writer); err != nil {
		return err
	}
	rp.mu.Lock()
	defer rp.mu.Unlock()

	if rp.cancel != nil {
		return fmt.Errorf("gossip: rumor pusher already started")
	}

	ctx, cancel := context.WithCancel(ctx)
	rp.cancel = cancel

	go rp.run(ctx)
	return nil
}

// Stop signals the rumor pusher to shut down.
func (rp *RumorPusher) Stop() error {
	rp.mu.Lock()
	defer rp.mu.Unlock()

	if rp.cancel != nil {
		rp.cancel()
		rp.cancel = nil
	}
	rp.stopped = true
	return nil
}

func (rp *RumorPusher) run(ctx context.Context) {
	topicName := fmt.Sprintf("minerva.%s.rumor", rp.appID)

	for {
		select {
		case <-ctx.Done():
			return
		case item := <-rp.pending:
			d := deltaToProto(item.collection, item.delta)
			signDelta(rp.appID, d, rp.writer)
			env := &gossippb.GossipEnvelope{
				AppId:    rp.appID,
				SenderId: item.delta.NodeID,
				Deltas:   []*gossippb.CRDTDelta{d},
			}

			payload, err := proto.Marshal(env)
			if err != nil {
				continue
			}

			// Broadcast on the rumor topic; the eager tree fans it out.
			_ = swarmtopic.Broadcast(rp.node, topicName, payload)
		}
	}
}
