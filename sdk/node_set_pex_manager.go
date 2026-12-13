/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */
package sdk

import (
	"context"
	"fmt"
	"log"
	"net"
	"runtime/debug"
	"strconv"

	"github.com/ORBTR/aether"
	"github.com/bbmumford/minerva/identity"
	"github.com/bbmumford/minerva/persistence"
	sgossip "github.com/bbmumford/swarm/gossip"
)

// SetPEXManager wires the host's peer-exchange manager, which the PEX
// discovery layer reads when EnablePEX is set. Called before Start.
func (n *Node) SetPEXManager(m *sgossip.PEXManager) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.pex = m
}

// RegisterSession registers an active Aether session for a peer and
// starts a dedicated accept-loop goroutine that dispatches inbound
// streams to registered handlers (see OnStream). The loop runs until
// the session's AcceptStream returns an error (peer disconnect / close)
// or UnregisterSession / Stop cancels it.
//
// Registering a session twice for the same peer replaces the first and
// cancels its accept-loop.
//
// Node MUST be started (see Start) before RegisterSession is called —
// calling it pre-Start returns ErrNotStarted. This avoids a leak window
// where Start would overwrite the sessions / sessionCancels maps (losing
// the pre-Start registration) while the accept-loop goroutine keeps
// running against the orphaned state.
func (n *Node) RegisterSession(peerID string, session aether.Session) error {
	n.mu.Lock()
	if !n.started {
		n.mu.Unlock()
		return ErrNotStarted
	}
	// If we already have a loop for this peer, cancel it before replacing.
	if prev, ok := n.sessionCancels[peerID]; ok && prev != nil {
		prev()
		delete(n.sessionCancels, peerID)
	}
	if n.sessions == nil {
		n.sessions = make(map[string]aether.Session)
	}
	if n.sessionCancels == nil {
		n.sessionCancels = make(map[string]context.CancelFunc)
	}
	n.sessions[peerID] = session

	// Accept-loop ctx is a standalone cancellable derived from Background
	// — we track the cancel in sessionCancels so Stop() / UnregisterSession
	// can tear it down explicitly without depending on the node's
	// run-context lifetime.
	loopCtx, cancel := context.WithCancel(context.Background())
	n.sessionCancels[peerID] = cancel
	n.sessionLoops.Add(1)
	n.mu.Unlock()

	go n.runSessionAcceptLoop(loopCtx, peerID, session)
	return nil
}

// UnregisterSession removes a peer's Aether session and cancels its
// accept-loop (if any). Safe to call for a peer that was never registered.
func (n *Node) UnregisterSession(peerID string) {
	n.mu.Lock()
	delete(n.sessions, peerID)
	cancel, ok := n.sessionCancels[peerID]
	if ok {
		delete(n.sessionCancels, peerID)
	}
	n.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// runSessionAcceptLoop drains inbound streams from one session and
// dispatches each to the handler registered for its StreamID. Streams
// with no registered handler are closed immediately so the peer is not
// kept waiting.
//
// A panic in raw.Config(), NewStream, or any of the pre-dispatch
// bookkeeping is recovered so one bad inbound stream cannot terminate
// the whole accept loop (which would silently kill dispatch for every
// future stream on this peer's session).
func (n *Node) runSessionAcceptLoop(ctx context.Context, peerID string, session aether.Session) {
	defer n.sessionLoops.Done()
	defer func() {
		if r := recover(); r != nil {
			log.Printf("minerva: accept loop panicked for peer=%s: %v\n%s", peerID, r, debug.Stack())
		}
	}()
	for {
		if err := ctx.Err(); err != nil {
			return
		}
		if session.IsClosed() {
			return
		}
		raw, err := session.AcceptStream(ctx)
		if err != nil {
			// Peer closed the session, ctx cancelled, or a transient
			// error. The session is already marked closed in the
			// first two cases; we exit in all cases because once
			// AcceptStream has returned an error the session can no
			// longer produce new streams.
			return
		}
		streamID := raw.Config().StreamID

		n.streamMu.RLock()
		handler := n.streamHandlers[streamID]
		n.streamMu.RUnlock()

		if handler == nil {
			// No registered handler — close the stream so the peer
			// observes a prompt teardown rather than a silent hang.
			log.Printf("minerva: no handler for inbound stream id=%d peer=%s — closing", streamID, peerID)
			_ = raw.Close()
			continue
		}

		// Wrap the raw aether.Stream in minerva's *Stream for the
		// handler so we surface the same surface consumers already
		// use (plutus/blob.AetherStream, etc.).
		wrapped := NewStream(fmt.Sprintf("inbound:%d", streamID), peerID, raw)
		n.sessionLoops.Add(1)
		go func(pid string, sid uint64, s *Stream, h StreamHandler) {
			defer n.sessionLoops.Done()
			defer func() {
				if err := s.Close(); err != nil {
					log.Printf("minerva: close inbound stream peer=%s: %v", pid, err)
				}
			}()
			// A panicking handler MUST NOT take down the accept
			// loop — we log + stack trace here and let the
			// accept loop keep dispatching subsequent streams.
			defer func() {
				if r := recover(); r != nil {
					log.Printf("minerva: stream handler panicked for streamID=%d peer=%s: %v\n%s",
						sid, pid, r, debug.Stack())
				}
			}()
			if err := h.HandleStream(ctx, identity.PeerID(pid), s); err != nil {
				log.Printf("minerva: stream handler peer=%s stream=%d: %v", pid, sid, err)
			}
		}(peerID, streamID, wrapped, handler)
	}
}

// HandlerForStream returns the handler currently registered for the
// given Aether StreamID, or nil. Primarily useful for tests that want
// to drive a handler directly without going through a live session.
func (n *Node) HandlerForStream(streamID uint64) StreamHandler {
	n.streamMu.RLock()
	defer n.streamMu.RUnlock()
	return n.streamHandlers[streamID]
}

// OnStream registers a handler for inbound streams with the given Aether
// StreamID. Passing a nil handler removes the registration.
//
// Registering a handler while one already exists replaces the previous
// handler and logs a warning — in-flight stream goroutines continue to
// use the previously-captured reference until they return.
//
// Thread-safe; callable before or after Start.
func (n *Node) OnStream(streamID uint64, handler StreamHandler) {
	n.streamMu.Lock()
	defer n.streamMu.Unlock()
	if n.streamHandlers == nil {
		n.streamHandlers = make(map[uint64]StreamHandler)
	}
	if handler == nil {
		delete(n.streamHandlers, streamID)
		return
	}
	if _, exists := n.streamHandlers[streamID]; exists {
		log.Printf("minerva: OnStream replacing handler for stream id=%d", streamID)
	}
	n.streamHandlers[streamID] = handler
}

// Persistence returns the backing persistence store.
func (n *Node) Persistence() persistence.Store {
	return n.persistence
}

// --- helpers -------------------------------------------------------------

// parseListenPort extracts the port from a "host:port" listen address. Returns
// 0 if the address is empty or unparseable (mDNS will still function with
// port=0 for pure advertisement/discovery).
func parseListenPort(listen string) int {
	if listen == "" {
		return 0
	}
	_, portStr, err := net.SplitHostPort(listen)
	if err != nil {
		return 0
	}
	p, err := strconv.Atoi(portStr)
	if err != nil {
		return 0
	}
	return p
}

// mergeAddresses unions two address lists preserving order of the first.
func mergeAddresses(existing, incoming []string) []string {
	seen := make(map[string]struct{}, len(existing)+len(incoming))
	out := make([]string, 0, len(existing)+len(incoming))
	for _, a := range existing {
		if _, ok := seen[a]; ok {
			continue
		}
		seen[a] = struct{}{}
		out = append(out, a)
	}
	for _, a := range incoming {
		if _, ok := seen[a]; ok {
			continue
		}
		seen[a] = struct{}{}
		out = append(out, a)
	}
	return out
}
