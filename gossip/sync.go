/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */
package gossip

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bbmumford/minerva/crdt"
	gossippb "github.com/bbmumford/minerva/gossip/proto"
	"github.com/bbmumford/minerva/identity"
	"github.com/bbmumford/minerva/internal/swarmtopic"
	"github.com/bbmumford/minerva/sdk"
	"github.com/bbmumford/swarm"
	"google.golang.org/protobuf/proto"
)

// SyncManager orchestrates CRDT gossip sync on the host's swarm node.
// It subscribes to the app's rumor topic on the host's swarm node and drives
// immediate rumor propagation for local mutations.
type SyncManager struct {
	store    *sdk.Store
	node     swarmtopic.Node
	appID    string
	topics   *TopicManager
	tracker  *DeltaTracker
	rumor    *RumorPusher
	eventBus *sdk.EventBus
	// writer signs every delta this node pushes; a peer's delta is admitted
	// only with its own writer's valid signature (verifyDelta).
	writer *identity.Keypair

	mu      sync.Mutex
	started bool
	cancel  context.CancelFunc
	// unsub releases the rumor subscription Start made on the host's node,
	// which outlives the manager.
	unsub swarm.Unsubscribe
	// running gates the callbacks Start registered: the event bus keeps a
	// handler for good, and the node can be mid-delivery when Stop runs, so
	// each callback checks it before it acts.
	running atomic.Bool

	// applying holds the peer deltas rumorSubscriber is emitting on the
	// event bus. The bus calls Start's state-change handler for them on the
	// same goroutine, and that handler pushes only local changes: a peer's
	// delta pushed back out would come back from every node it reached, and
	// this node's own broadcast is delivered to its own subscriber too.
	applyMu  sync.Mutex
	applying map[appliedDelta]int
}

// appliedDelta names one peer delta while it is being emitted.
type appliedDelta struct {
	collection string
	key        string
	value      string
}

// NewSyncManager creates a SyncManager that bridges the SDK store to the
// host's swarm node, signing the deltas it pushes with writer, the minerva
// identity whose changes the store holds; Start refuses without one.
func NewSyncManager(node swarmtopic.Node, appID string, store *sdk.Store, eventBus *sdk.EventBus, writer *identity.Keypair) *SyncManager {
	return &SyncManager{
		store:    store,
		node:     node,
		appID:    appID,
		topics:   NewTopicManager(),
		tracker:  NewDeltaTracker(),
		rumor:    NewRumorPusher(node, appID, writer),
		eventBus: eventBus,
		writer:   writer,
		applying: make(map[appliedDelta]int),
	}
}

// Start subscribes to the rumor topic and starts the rumor pusher for
// immediate delta propagation. Without a writer that can sign it subscribes
// nothing and registers no handler.
func (sm *SyncManager) Start(ctx context.Context) error {
	sm.mu.Lock()
	defer sm.mu.Unlock()

	if sm.started {
		return fmt.Errorf("gossip: sync manager already started")
	}
	if err := checkWriter(sm.writer); err != nil {
		return err
	}

	ctx, cancel := context.WithCancel(ctx)
	sm.cancel = cancel

	// No collection is published as stateful records: CRDTStateStore holds
	// none of the collection's records, so it would serve nothing and merge
	// nothing it was sent. Deltas travel on the rumor topic below.
	// TODO: publish each collection record into a keyed slot once crdt.Store
	// holds the collection's records and CRDTStateStore serves and merges them.
	collections := sm.store.All()

	// Subscribe to rumor broadcasts to apply incoming deltas.
	rumorTopic := sm.rumorTopicName()
	unsub, err := swarmtopic.Subscribe(sm.node, rumorTopic, &rumorSubscriber{sm: sm})
	if err != nil {
		cancel()
		return fmt.Errorf("gossip: subscribe to the rumor topic: %w", err)
	}
	sm.topics.Subscribe(rumorTopic)

	// Wire up state-change events to the rumor pusher for immediate propagation.
	for _, col := range collections {
		colName := col.Name
		colType := col.CRDTType
		sm.eventBus.OnStateChange(colName, func(key string, value []byte) {
			if !sm.running.Load() || sm.isApplying(colName, key, value) {
				return
			}
			// PushDelta fails only when the rumor queue is full and drops the
			// delta; the change stays in this node's store, and no other path
			// sends it to peers until the collection anti-entropy (the TODOs
			// below) exists. This callback has no caller to return it to.
			_ = sm.rumor.PushDelta(colName, crdt.Delta{
				Type:  crdt.CRDTType(colType),
				Key:   key,
				Value: value,
			})
		})
	}

	// Start the rumor pusher.
	if err := sm.rumor.Start(ctx); err != nil {
		unsub()
		cancel()
		return fmt.Errorf("gossip: start rumor pusher: %w", err)
	}

	sm.unsub = unsub
	sm.started = true
	sm.running.Store(true)
	return nil
}

// Stop shuts down the sync manager and rumor pusher.
func (sm *SyncManager) Stop() error {
	sm.mu.Lock()
	defer sm.mu.Unlock()

	if !sm.started {
		return nil
	}
	sm.started = false
	sm.running.Store(false)
	if sm.unsub != nil {
		sm.unsub()
		sm.unsub = nil
	}

	if sm.cancel != nil {
		sm.cancel()
	}
	return sm.rumor.Stop()
}

// markApplying records that the peer delta (collection, key, value) is being
// emitted, until the returned function runs.
func (sm *SyncManager) markApplying(collection, key string, value []byte) func() {
	d := appliedDelta{collection: collection, key: key, value: string(value)}
	sm.applyMu.Lock()
	sm.applying[d]++
	sm.applyMu.Unlock()
	return func() {
		sm.applyMu.Lock()
		if sm.applying[d]--; sm.applying[d] <= 0 {
			delete(sm.applying, d)
		}
		sm.applyMu.Unlock()
	}
}

// isApplying reports whether (collection, key, value) is a peer delta being
// emitted, which the state-change handler must not push back out.
func (sm *SyncManager) isApplying(collection, key string, value []byte) bool {
	sm.applyMu.Lock()
	defer sm.applyMu.Unlock()
	return sm.applying[appliedDelta{collection: collection, key: key, value: string(value)}] > 0
}

// Tracker returns the per-peer delta watermark tracker.
func (sm *SyncManager) Tracker() *DeltaTracker {
	return sm.tracker
}

// Topics returns the topic manager.
func (sm *SyncManager) Topics() *TopicManager {
	return sm.topics
}

// topicName returns the swarm topic name for a CRDT collection.
func (sm *SyncManager) topicName(collection string) string {
	return fmt.Sprintf("minerva.%s.crdt.%s", sm.appID, collection)
}

// rumorTopicName returns the broadcast topic for immediate delta pushes.
func (sm *SyncManager) rumorTopicName() string {
	return fmt.Sprintf("minerva.%s.rumor", sm.appID)
}

// rumorSubscriber implements swarmtopic.Receiver to receive broadcast rumors.
type rumorSubscriber struct {
	sm *SyncManager
}

func (rs *rumorSubscriber) OnBroadcast(topic string, from string, payload []byte) {
	var env gossippb.GossipEnvelope
	if err := proto.Unmarshal(payload, &env); err != nil {
		return
	}
	if env.AppId != rs.sm.appID {
		return
	}

	for _, d := range env.Deltas {
		// A delivery the node had begun before Stop ran stops here.
		if !rs.sm.running.Load() {
			return
		}
		// A delta without its writer's valid signature for this app is
		// refused: the record's signer is the node that sent it, not the
		// identity that wrote the change.
		if verifyDelta(env.AppId, d) != nil {
			continue
		}
		// Advance the watermark for the sender.
		rs.sm.tracker.Advance(env.SenderId, d.Hlc)

		// Emit a state-change event so the SDK store stays in sync.
		done := rs.sm.markApplying(d.Collection, d.Key, d.Value)
		rs.sm.eventBus.Emit(sdk.Event{
			Type:       sdk.EventStateChange,
			Collection: d.Collection,
			Key:        d.Key,
			Value:      d.Value,
		})
		done()
	}
}

// CRDTStateStore adapts the CRDT layer to a record store (Fingerprint,
// Snapshot, Delta, Apply). It is unfinished: it holds none of the collection's records, so
// SyncManager.Start registers no topic with it, and Apply refuses every delta
// rather than report one applied that no CRDT state received.
type CRDTStateStore struct {
	collection string
	crdtType   sdk.CRDTType
	appID      string
}

// Fingerprint returns 0, which a digest comparison never counts as a match.
// TODO: derive it from the collection's records once crdt.Store holds them.
func (cs *CRDTStateStore) Fingerprint() uint64 {
	return 0
}

// Snapshot returns no records: this store keeps no collection state of its
// own, and deltas reach peers through the rumor topic instead.
// TODO: serialise the collection's records as CRDTDelta messages once
// crdt.Store holds them.
func (cs *CRDTStateStore) Snapshot() [][]byte {
	return nil
}

// Delta returns the snapshot, for the reason Snapshot states.
func (cs *CRDTStateStore) Delta(_ time.Time) [][]byte {
	return cs.Snapshot()
}

// Apply decodes an incoming delta and refuses it: a record store counts a
// nil return as a record applied, and no CRDT state holds the collection
// to merge it into.
// TODO: merge the delta into the collection's CRDT state once crdt.Store
// holds it.
func (cs *CRDTStateStore) Apply(data []byte) error {
	var delta gossippb.CRDTDelta
	if err := proto.Unmarshal(data, &delta); err != nil {
		return fmt.Errorf("gossip: unmarshal delta: %w", err)
	}

	// Validate the delta matches this store's collection.
	if delta.Collection != cs.collection {
		return fmt.Errorf("gossip: delta collection mismatch: got %q, want %q", delta.Collection, cs.collection)
	}

	return fmt.Errorf("gossip: collection %q holds no CRDT state to merge delta %q into", cs.collection, delta.Key)
}

// deltaToProto converts a crdt.Delta to the protobuf representation.
func deltaToProto(collection string, d crdt.Delta) *gossippb.CRDTDelta {
	return &gossippb.CRDTDelta{
		Collection: collection,
		CrdtType:   int32(d.Type),
		Key:        d.Key,
		Value:      d.Value,
		Hlc:        d.HLC,
		NodeId:     d.NodeID,
		Tombstone:  d.Tombstone,
	}
}

// keep json import used (for future serialization paths)
var _ = json.Marshal
