/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */

package sdk

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/bbmumford/minerva/identity"
	"github.com/bbmumford/swarm"
)

var (
	// ErrRelayClosed is returned by RelayTransport.Accept after Close.
	ErrRelayClosed = errors.New("minerva: the relay transport is closed")
	// ErrRelayFull is returned by RelayTransport.Accept when the relay already
	// holds maxRelayConns browser connections.
	ErrRelayFull = errors.New("minerva: the relay holds its most browser connections")
)

const (
	// RelayHelloTimeout bounds a browser connection's hello at both ends: the
	// relay closes a connection that has not proved its browser by then, and
	// JoinRelay gives up on a relay that has not proved itself.
	RelayHelloTimeout = 10 * time.Second
	// maxRelayConns bounds the browser connections a relay holds at once,
	// proved or still in their hello, so connections that never finish their
	// hello cannot pile up.
	maxRelayConns = 1024
)

// RelayTransport is the relay side of the browsers' WebSocket connections: the
// swarm.Transport a relay host wires its node to. It carries the host's own
// mesh transport (base) and, beside it, one ConnTransport per browser that
// connected (Accept, or ServeHTTP for a WebSocket upgrade). Each browser
// connection runs the same authenticated hello as the browser's end, keyed by
// the relay node's key, so the browser's trust check can admit the relay and
// the relay learns the browser's proved NodeID. A frame for a browser's
// NodeID goes down its connection; any other goes to base. Broadcast reaches
// base and every browser.
//
// Records a browser publishes reach the host node's own TrustCheck like any
// peer's; Authenticated reports whether a NodeID is a browser this relay
// proved, for a gate that admits them.
//
// Every accepted connection is held from Accept until it ends, before its
// hello as well as after: one that has not proved its browser within
// helloTimeout is closed, Accept refuses a connection beyond maxConns, and
// Close closes every held connection and waits for each Accept to return.
type RelayTransport struct {
	priv  ed25519.PrivateKey
	local swarm.NodeID
	base  swarm.Transport

	helloTimeout time.Duration
	maxConns     int

	mu       sync.RWMutex
	accepted map[*ConnTransport]struct{} // every connection an Accept serves
	conns    map[swarm.NodeID]*ConnTransport
	closed   bool
	serving  sync.WaitGroup // one count per Accept in progress
	onRecv   func(from swarm.NodeID, frame []byte)
	onJoin   func(id swarm.NodeID)
	onLeave  func(id swarm.NodeID)
}

// NewRelayTransport returns the relay transport for the node keyed by priv.
// base is the host's mesh transport, keyed for the same node; nil (untyped)
// relays browsers only. A typed-nil base is refused: it is a transport the
// host meant to pass and did not build.
func NewRelayTransport(priv ed25519.PrivateKey, base swarm.Transport) (*RelayTransport, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, errors.New("minerva: a relay transport needs the relay node's private key")
	}
	if base != nil && isNilInterface(base) {
		return nil, errors.New("minerva: the relay's mesh transport is a typed nil")
	}
	id, err := nodeIDOf(priv.Public().(ed25519.PublicKey))
	if err != nil {
		return nil, err
	}
	if base != nil && base.LocalID() != id {
		return nil, fmt.Errorf("minerva: the mesh transport is keyed for %s, not the relay node %s", base.LocalID(), id)
	}
	return &RelayTransport{priv: priv, local: id, base: base,
		helloTimeout: RelayHelloTimeout, maxConns: maxRelayConns,
		accepted: make(map[*ConnTransport]struct{}), conns: make(map[swarm.NodeID]*ConnTransport)}, nil
}

// Accept serves one browser connection until it ends and returns why. The
// browser is a peer of the relay's node from its authenticated hello until
// the connection ends; a newer connection from the same browser replaces an
// older one. A connection that has not proved its browser within the hello
// timeout is closed; after Close, or while the relay holds its most
// connections, the connection is closed at once (ErrRelayClosed,
// ErrRelayFull).
func (r *RelayTransport) Accept(conn net.Conn) error {
	if isNilInterface(conn) {
		return errors.New("minerva: the relay was handed no connection")
	}
	ct, err := NewConnTransport(r.priv, conn)
	if err != nil {
		_ = conn.Close()
		return err
	}
	r.mu.Lock()
	switch {
	case r.closed:
		r.mu.Unlock()
		_ = conn.Close()
		return ErrRelayClosed
	case len(r.accepted) >= r.maxConns:
		r.mu.Unlock()
		_ = conn.Close()
		return ErrRelayFull
	}
	r.accepted[ct] = struct{}{}
	r.serving.Add(1)
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		delete(r.accepted, ct)
		r.mu.Unlock()
		r.serving.Done()
	}()
	ct.OnReceive(func(from swarm.NodeID, frame []byte) {
		r.mu.RLock()
		recv := r.onRecv
		r.mu.RUnlock()
		if recv != nil {
			recv(from, frame)
		}
	})
	ct.OnPeerJoin(func(id swarm.NodeID) {
		r.mu.Lock()
		if r.closed {
			r.mu.Unlock()
			_ = ct.Close()
			return
		}
		old := r.conns[id]
		r.conns[id] = ct
		join := r.onJoin
		r.mu.Unlock()
		if old != nil {
			_ = old.Close()
		}
		if join != nil {
			join(id)
		}
	})
	ct.OnPeerLeave(func(id swarm.NodeID) {
		r.mu.Lock()
		if r.conns[id] != ct {
			r.mu.Unlock()
			return
		}
		delete(r.conns, id)
		leave := r.onLeave
		r.mu.Unlock()
		if leave != nil {
			leave(id)
		}
	})
	unproved := time.AfterFunc(r.helloTimeout, func() {
		select {
		case <-ct.Authenticated():
		default:
			_ = ct.Close()
		}
	})
	defer unproved.Stop()
	return ct.Run()
}

// Authenticated reports whether id is a browser connected to this relay whose
// hello proved it.
func (r *RelayTransport) Authenticated(id swarm.NodeID) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	_, ok := r.conns[id]
	return ok
}

// Close refuses new connections, closes every held one (still in its hello
// or proved), and returns once every Accept has returned, so no browser
// connection is served after it. The base transport is the host's and stays
// up.
func (r *RelayTransport) Close() error {
	r.mu.Lock()
	r.closed = true
	held := make([]*ConnTransport, 0, len(r.accepted))
	for c := range r.accepted {
		held = append(held, c)
	}
	r.mu.Unlock()
	for _, c := range held {
		_ = c.Close()
	}
	r.serving.Wait()
	return nil
}

// LocalID implements swarm.Transport.
func (r *RelayTransport) LocalID() swarm.NodeID { return r.local }

// Send implements swarm.Transport.
func (r *RelayTransport) Send(to swarm.NodeID, frame []byte) error {
	r.mu.RLock()
	c := r.conns[to]
	r.mu.RUnlock()
	if c != nil {
		return c.Send(to, frame)
	}
	if r.base == nil {
		return ErrNotThePeer
	}
	return r.base.Send(to, frame)
}

// Broadcast implements swarm.Transport: base and every browser.
func (r *RelayTransport) Broadcast(frame []byte) error {
	var first error
	if r.base != nil {
		first = r.base.Broadcast(frame)
	}
	r.mu.RLock()
	conns := make([]*ConnTransport, 0, len(r.conns))
	for _, c := range r.conns {
		conns = append(conns, c)
	}
	r.mu.RUnlock()
	for _, c := range conns {
		if err := c.Broadcast(frame); err != nil && first == nil {
			first = err
		}
	}
	return first
}

// Peers implements swarm.Transport: base's peers and every browser.
func (r *RelayTransport) Peers() []swarm.NodeID {
	var out []swarm.NodeID
	seen := make(map[swarm.NodeID]bool)
	if r.base != nil {
		for _, p := range r.base.Peers() {
			if !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	for id := range r.conns {
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
}

// OnReceive implements swarm.Transport for base and every browser.
func (r *RelayTransport) OnReceive(fn func(from swarm.NodeID, frame []byte)) {
	r.mu.Lock()
	r.onRecv = fn
	r.mu.Unlock()
	if r.base != nil {
		r.base.OnReceive(fn)
	}
}

// OnPeerJoin implements swarm.Transport for base and every browser.
func (r *RelayTransport) OnPeerJoin(fn func(id swarm.NodeID)) {
	r.mu.Lock()
	r.onJoin = fn
	r.mu.Unlock()
	if r.base != nil {
		r.base.OnPeerJoin(fn)
	}
}

// OnPeerLeave implements swarm.Transport for base and every browser.
func (r *RelayTransport) OnPeerLeave(fn func(id swarm.NodeID)) {
	r.mu.Lock()
	r.onLeave = fn
	r.mu.Unlock()
	if r.base != nil {
		r.base.OnPeerLeave(fn)
	}
}

var _ swarm.Transport = (*RelayTransport)(nil)

// RelaySession is a browser's place in the mesh through one relay: the
// marketplace node ComposeSwarmNode builds over the browser's connection to
// the relay, started, with the connection's Run loop going. The session ends
// as one: when the caller's context ends, when the connection ends, or on
// Close, the connection is closed and the node stopped.
type RelaySession struct {
	node      MarketNode
	transport *ConnTransport
	cancel    context.CancelFunc
	started   chan struct{} // closed when the node's Start has returned
	ran       chan struct{} // closed when the transport's Run has returned
	ended     chan struct{} // closed when the session has shut down
	runErr    error
	once      sync.Once
}

// JoinRelay composes the browser's node over conn, its connection to a
// relay, keyed by the minerva identity kp; starts the node; runs the
// connection; and returns once the hello has authenticated the relay. ctx is
// the session's life: when it ends, the session shuts down. The join itself
// waits at most RelayHelloTimeout; a hello that fails, a connection that ends
// first, ctx ending first or the timeout stops the node, closes conn and
// returns the reason.
func JoinRelay(ctx context.Context, kp *identity.Keypair, conn net.Conn) (*RelaySession, error) {
	return joinRelay(ctx, kp, conn, RelayHelloTimeout)
}

// joinRelay is JoinRelay with the hello's bound as a parameter.
func joinRelay(ctx context.Context, kp *identity.Keypair, conn net.Conn, helloTimeout time.Duration) (*RelaySession, error) {
	if kp == nil || len(kp.PrivateKey) != ed25519.PrivateKeySize {
		return nil, errors.New("minerva: joining a relay needs the minerva identity key")
	}
	t, err := NewConnTransport(kp.PrivateKey, conn)
	if err != nil {
		return nil, err
	}
	node, err := ComposeSwarmNode(kp, t)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	runCtx, cancel := context.WithCancel(ctx)
	s := &RelaySession{node: node, transport: t, cancel: cancel,
		started: make(chan struct{}), ran: make(chan struct{}), ended: make(chan struct{})}
	go func() {
		defer close(s.started)
		_ = node.Start(runCtx)
	}()
	go func() {
		defer close(s.ran)
		s.runErr = t.Run()
	}()
	go func() {
		select {
		case <-runCtx.Done():
		case <-s.ran:
		}
		s.shutdown()
	}()
	timer := time.NewTimer(helloTimeout)
	defer timer.Stop()
	select {
	case <-t.Authenticated():
		return s, nil
	case <-s.ran:
		s.shutdown()
		return nil, fmt.Errorf("minerva: the relay connection ended before its hello completed: %w", s.runErr)
	case <-ctx.Done():
		s.shutdown()
		return nil, ctx.Err()
	case <-timer.C:
		s.shutdown()
		return nil, fmt.Errorf("minerva: the relay did not prove itself within %v", helloTimeout)
	}
}

// Node returns the session's marketplace node.
func (s *RelaySession) Node() MarketNode { return s.node }

// Relay returns the relay's NodeID the hello proved, or "" once the
// connection has ended.
func (s *RelaySession) Relay() swarm.NodeID { return s.transport.Peer() }

// Done is closed when the session has shut down: the connection has ended
// and the node has stopped, whichever of the caller's context, the
// connection or Close ended it.
func (s *RelaySession) Done() <-chan struct{} { return s.ended }

// Err returns why the connection ended, once Done is closed.
func (s *RelaySession) Err() error {
	select {
	case <-s.ended:
		return s.runErr
	default:
		return nil
	}
}

// Close shuts the session down and returns once it has: it is safe to call
// more than once, and alongside the shutdown the context or the connection's
// end started.
func (s *RelaySession) Close() error {
	s.shutdown()
	return nil
}

// shutdown ends the connection, waits for its Run loop, then stops the node,
// releases the session's context and waits for the node's Start to return.
// It runs once; a concurrent caller returns when that run has finished.
func (s *RelaySession) shutdown() {
	s.once.Do(func() {
		_ = s.transport.Close()
		<-s.ran
		_ = s.node.Stop()
		s.cancel()
		<-s.started
		close(s.ended)
	})
}
