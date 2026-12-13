/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */
package sdk

import (
	"context"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/ORBTR/aether"
	"github.com/bbmumford/minerva/identity"
	"github.com/bbmumford/minerva/persistence"
	pmem "github.com/bbmumford/minerva/persistence/memory"
	"github.com/bbmumford/swarm"
	sgossip "github.com/bbmumford/swarm/gossip"
)

// stopTimeout bounds how long Node.Stop will wait for in-flight
// per-session accept-loop goroutines and stream handlers to drain before
// logging a warning and returning. Handlers that ignore ctx cancellation
// will still be counted here so shutdown never hangs the process.
const stopTimeout = 5 * time.Second

// LifecycleHook is a pluggable subsystem that wants to start and stop with the
// Node. External packages (such as gossip.SyncManager, which imports sdk and
// therefore cannot be imported from here) register themselves via
// Node.AddLifecycleHook so that Start/Stop invoke them automatically.
type LifecycleHook interface {
	Start(ctx context.Context) error
	Stop() error
}

// Node is the central Minerva type. It manages identity, peer connections,
// CRDT state, and gossip synchronisation. Applications interact with the P2P
// network exclusively through Node.
type Node struct {
	config      NodeConfig
	peerManager *PeerManager
	eventBus    *EventBus
	store       *Store

	// identity holds the Ed25519 keypair for this node.
	identity *identity.Keypair
	// peerID is derived from the public key.
	peerID identity.PeerID
	// persistence is the backing store for state (memory by default).
	persistence persistence.Store

	// swarmNode is the host's swarm node broadcasts go out on (nil until
	// wired). The host composes and stops it; the Node never does.
	swarmNode SwarmNode
	// pex is the host's peer-exchange manager the PEX discovery layer reads
	// (nil until wired).
	pex *sgossip.PEXManager

	// sessions maps peer IDs to active Aether sessions.
	sessions map[string]aether.Session
	// sessionCancels tracks the per-session accept-loop cancel funcs so
	// UnregisterSession / Stop can tear them down.
	sessionCancels map[string]context.CancelFunc
	// sessionLoops counts in-flight accept-loop goroutines so Stop can
	// wait for them to drain.
	sessionLoops sync.WaitGroup

	// streamHandlers is the set of OnStream-registered handlers keyed by
	// Aether stream ID. Protected by streamMu.
	streamMu       sync.RWMutex
	streamHandlers map[uint64]StreamHandler

	// discoveryDone is closed when the discovery loop returns; discoveryStops
	// stop the discovery layers that run their own listener (startDiscovery).
	discoveryDone  chan struct{}
	discoveryStops []func()

	// hooks are subsystems registered via AddLifecycleHook.
	hooks        []LifecycleHook
	startedHooks []LifecycleHook // tracks hooks whose Start succeeded, for reverse Stop.

	mu      sync.RWMutex
	started bool
	cancel  context.CancelFunc
}

// NewNode creates a Minerva node with functional options applied over defaults.
// Does not start networking — call Start() for that.
func NewNode(opts ...NodeOption) *Node {
	n := &Node{
		config:   DefaultConfig(),
		eventBus: NewEventBus(),
		store:    NewStore(),
	}
	for _, opt := range opts {
		opt(n)
	}
	n.peerManager = NewPeerManager(n.config.MaxPeers)
	return n
}

// AddLifecycleHook registers a subsystem whose Start/Stop should be driven by
// the Node. Hooks are started after the node's own subsystems and stopped in
// reverse order during Stop. If the node is already started, the hook is
// started immediately.
func (n *Node) AddLifecycleHook(hook LifecycleHook) error {
	if hook == nil {
		return fmt.Errorf("minerva: nil lifecycle hook")
	}
	n.mu.Lock()
	n.hooks = append(n.hooks, hook)
	started := n.started
	n.mu.Unlock()

	if !started {
		return nil
	}
	// Already running — start the hook against the node's context.
	n.mu.RLock()
	cancel := n.cancel
	n.mu.RUnlock()
	if cancel == nil {
		return nil
	}
	// We reconstruct a background context; the hook will be cancelled via its
	// own Stop() call at shutdown since we cannot re-derive the node context.
	if err := hook.Start(context.Background()); err != nil {
		return fmt.Errorf("minerva: start lifecycle hook: %w", err)
	}
	n.mu.Lock()
	n.startedHooks = append(n.startedHooks, hook)
	n.mu.Unlock()
	return nil
}

// Start initialises the node: loads identity, brings up configured discovery
// mechanisms, and runs all registered lifecycle hooks (gossip SyncManager,
// etc.). The swarm node is the host's and is already running.
func (n *Node) Start(ctx context.Context) error {
	n.mu.Lock()
	if n.started {
		n.mu.Unlock()
		return ErrAlreadyStarted
	}

	// --- Persistence -------------------------------------------------------
	if n.persistence == nil {
		n.persistence = pmem.New()
	}

	// --- Identity ----------------------------------------------------------
	hasKey, err := n.persistence.HasKeypair()
	if err != nil {
		n.mu.Unlock()
		return fmt.Errorf("minerva: check keypair: %w", err)
	}
	if hasKey {
		kp, err := n.persistence.LoadKeypair(nil)
		if err != nil {
			n.mu.Unlock()
			return fmt.Errorf("minerva: load keypair: %w", err)
		}
		n.identity = kp
	} else {
		kp, err := identity.Generate()
		if err != nil {
			n.mu.Unlock()
			return fmt.Errorf("minerva: generate keypair: %w", err)
		}
		n.identity = kp
		if err := n.persistence.SaveKeypair(kp, nil); err != nil {
			n.mu.Unlock()
			return fmt.Errorf("minerva: save keypair: %w", err)
		}
	}

	n.peerID = identity.PeerIDFromPublicKey(n.identity.PublicKey)
	n.sessions = make(map[string]aether.Session)
	n.sessionCancels = make(map[string]context.CancelFunc)

	// Derive the node's context for all background goroutines.
	runCtx, cancel := context.WithCancel(ctx)
	n.cancel = cancel

	// Snapshot hooks under the same lock so we can release it before running
	// any Start that may itself acquire n.mu (e.g. via SDK accessors).
	hooks := append([]LifecycleHook(nil), n.hooks...)
	n.started = true
	n.mu.Unlock()

	// --- Discovery ---------------------------------------------------------
	layers := platformDiscoverers(n.config, string(n.peerID), n.identity.PrivateKey, n.peerPublicKey)

	// PEX discovery — enabled only when the caller asked for it AND the host
	// wired its peer-exchange manager with SetPEXManager. A missing manager
	// is a config error (log + continue) rather than a crash.
	if n.config.EnablePEX {
		n.mu.RLock()
		pexMgr := n.pex
		n.mu.RUnlock()
		if pexMgr == nil {
			log.Printf("minerva: EnablePEX set but no PEX manager wired — skipping PEX discovery")
		} else {
			layers = append(layers, pexDiscoveryLayer(pexMgr, string(n.peerID)))
		}
	}

	if len(layers) > 0 {
		n.startDiscovery(runCtx, layers, discoveryInterval)
	}

	// --- Lifecycle hooks ---------------------------------------------------
	// Start hooks in registration order. On failure, stop already-started
	// hooks in reverse and unwind node state.
	started := make([]LifecycleHook, 0, len(hooks))
	for _, hook := range hooks {
		if err := hook.Start(runCtx); err != nil {
			// Reverse-stop previously started hooks.
			for i := len(started) - 1; i >= 0; i-- {
				_ = started[i].Stop()
			}
			cancel()
			n.stopDiscovery()
			n.mu.Lock()
			n.started = false
			n.cancel = nil
			n.mu.Unlock()
			return fmt.Errorf("minerva: start hook: %w", err)
		}
		started = append(started, hook)
	}
	n.mu.Lock()
	n.startedHooks = started
	n.mu.Unlock()

	log.Printf("minerva: node started (peerID=%s, app=%s, relays=%d, maxPeers=%d, discoverers=%d, hooks=%d)",
		n.peerID.Short(), n.config.AppID, len(n.config.BootstrapRelays), n.config.MaxPeers,
		len(layers), len(hooks))
	return nil
}

// Stop gracefully shuts down the node — stops hooks in reverse, cancels
// discovery, and closes persistence. The host's swarm node keeps running.
func (n *Node) Stop() error {
	n.mu.Lock()
	if !n.started {
		n.mu.Unlock()
		return ErrNotStarted
	}
	hooks := n.startedHooks
	n.startedHooks = nil
	cancel := n.cancel
	store := n.persistence
	// Drain per-session accept-loop cancels under the lock so we don't
	// race a concurrent RegisterSession.
	sessionCancels := n.sessionCancels
	n.sessionCancels = nil
	n.started = false
	n.cancel = nil
	n.mu.Unlock()

	// Cancel every per-session accept-loop so their goroutines exit
	// before we try to Wait below.
	for _, c := range sessionCancels {
		if c != nil {
			c()
		}
	}
	// Bounded wait so a handler that ignores ctx cancellation cannot
	// hang the whole shutdown path forever. We still cancel everything
	// above; this timeout just caps the join window.
	loopsDone := make(chan struct{})
	go func() {
		n.sessionLoops.Wait()
		close(loopsDone)
	}()
	select {
	case <-loopsDone:
		// clean drain
	case <-time.After(stopTimeout):
		log.Printf("minerva: Stop exceeded %s waiting for accept-loop / handler drain; continuing shutdown", stopTimeout)
	}

	var firstErr error

	// Stop hooks in reverse (e.g. gossip SyncManager before anything else).
	for i := len(hooks) - 1; i >= 0; i-- {
		if err := hooks[i].Stop(); err != nil && firstErr == nil {
			firstErr = fmt.Errorf("minerva: stop hook: %w", err)
		}
	}

	// Cancel discovery, wait for the loop to drain and stop the layers'
	// listeners.
	if cancel != nil {
		cancel()
	}
	n.stopDiscovery()

	// Flush/close persistence last so in-flight hook writes are captured.
	if store != nil {
		if err := store.Close(); err != nil && firstErr == nil {
			firstErr = fmt.Errorf("minerva: close persistence: %w", err)
		}
	}

	log.Println("minerva: node stopped")
	return firstErr
}

// Peers returns the PeerManager for inspecting connected peers.
func (n *Node) Peers() *PeerManager {
	return n.peerManager
}

// Store returns the CRDT store for reading/writing shared state.
func (n *Node) Store() *Store {
	return n.store
}

// Events returns the EventBus for subscribing to node events.
func (n *Node) Events() *EventBus {
	return n.eventBus
}

// OnPeerConnect is a convenience that delegates to the EventBus.
func (n *Node) OnPeerConnect(handler func(Peer)) {
	n.eventBus.OnPeerConnect(handler)
}

// OnPeerDisconnect is a convenience that delegates to the EventBus.
func (n *Node) OnPeerDisconnect(handler func(peerID string)) {
	n.eventBus.OnPeerDisconnect(handler)
}

// OnStateChange is a convenience that delegates to the EventBus.
func (n *Node) OnStateChange(collection string, handler func(key string, value []byte)) {
	n.eventBus.OnStateChange(collection, handler)
}

// Started reports whether the node is currently running.
func (n *Node) Started() bool {
	n.mu.RLock()
	defer n.mu.RUnlock()
	return n.started
}

// PeerID returns the node's identity-derived peer ID.
func (n *Node) PeerID() identity.PeerID {
	return n.peerID
}

// Identity returns the node's Ed25519 keypair.
func (n *Node) Identity() *identity.Keypair {
	return n.identity
}

// Broadcast sends data as a broadcast on topic through the host's swarm
// node. Requires a node to be wired.
func (n *Node) Broadcast(topic string, data []byte) error {
	n.mu.RLock()
	node := n.swarmNode
	started := n.started
	n.mu.RUnlock()
	if !started {
		return ErrNotStarted
	}
	if node == nil {
		return ErrNotStarted
	}
	return node.Broadcast(swarm.Topic(topic), data)
}

// StreamConfig configures a named application stream to a peer.
type StreamConfig struct {
	// Name is the application-level channel name (e.g. "chat", "file-transfer").
	Name string
	// StreamID is the Aether stream identifier (>= 100 for application streams).
	StreamID uint64
	// Reliability configures the delivery guarantee.
	Reliability aether.Reliability
}

// OpenStreamTo opens a named application stream to a specific peer by peer ID.
// Returns ErrPeerNotFound if no active Aether session exists for that peer.
func (n *Node) OpenStreamTo(ctx context.Context, peerID string, config StreamConfig) (*Stream, error) {
	n.mu.RLock()
	started := n.started
	session := n.sessions[peerID]
	n.mu.RUnlock()
	if !started {
		return nil, ErrNotStarted
	}
	if session == nil {
		return nil, ErrPeerNotFound
	}

	streamID := config.StreamID
	if streamID == 0 {
		streamID = 100
	}
	reliability := config.Reliability
	if reliability == 0 {
		reliability = aether.ReliableOrdered
	}

	raw, err := session.OpenStream(ctx, aether.StreamConfig{
		StreamID:    streamID,
		Reliability: reliability,
		Priority:    128,
	})
	if err != nil {
		return nil, fmt.Errorf("minerva: open stream to %s: %w", peerID, err)
	}

	return NewStream(config.Name, peerID, raw), nil
}

// SetSwarmNode wires the host's swarm node for broadcast. Called during
// setup. The host composes, starts and stops the node; the Node only sends
// and subscribes on it.
func (n *Node) SetSwarmNode(node SwarmNode) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.swarmNode = node
}

// SwarmNode returns the wired swarm node (may be nil).
func (n *Node) SwarmNode() SwarmNode {
	n.mu.RLock()
	defer n.mu.RUnlock()
	return n.swarmNode
}
