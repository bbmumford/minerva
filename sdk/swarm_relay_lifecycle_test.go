/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */

package sdk

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/bbmumford/minerva/identity"
	"github.com/bbmumford/swarm"
)

// pipeRelay is a relay host with no HTTP: its node, keyed by its own key and
// admitting every verified record, wired to a RelayTransport with no mesh
// transport and started; connections reach it through Accept.
type pipeRelay struct {
	relay *RelayTransport
	node  swarm.Node
}

func newPipeRelay(t *testing.T) *pipeRelay {
	t.Helper()
	_, priv := newKey(t)
	n, err := swarm.New(swarm.Config{PrivKey: priv, TrustCheck: func(swarm.Record) error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	relay, err := NewRelayTransport(priv, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := swarm.Wire(n, relay); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	started := make(chan struct{})
	go func() { defer close(started); _ = n.Start(ctx) }()
	t.Cleanup(func() {
		_ = relay.Close()
		_ = n.Stop()
		cancel()
		<-started
	})
	return &pipeRelay{relay: relay, node: n}
}

// accept serves c on the relay and reports Accept's result on the channel.
func accept(r *RelayTransport, c net.Conn) chan error {
	done := make(chan error, 1)
	go func() { done <- r.Accept(c) }()
	return done
}

func held(r *RelayTransport) int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.accepted)
}

// expectClosed fails unless c's other end has been closed within 2 s.
func expectClosed(t *testing.T, c net.Conn) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	for {
		if _, err := c.Read(make([]byte, 512)); err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				t.Fatal("the relay did not close the connection")
			}
			return
		}
	}
}

// A connection that never proves its browser is closed when the hello
// timeout passes, and the relay no longer holds it.
func TestARelayClosesAConnectionThatNeverProvesItself(t *testing.T) {
	_, priv := newKey(t)
	r, err := NewRelayTransport(priv, nil)
	if err != nil {
		t.Fatal(err)
	}
	r.helloTimeout = 50 * time.Millisecond
	ca, cb := net.Pipe()
	defer closeChecked(t, cb)
	done := accept(r, ca)
	expectClosed(t, cb)
	if err := waitErr(t, done); err == nil {
		t.Fatal("Accept of a connection that never proved itself returned no error")
	}
	if n := held(r); n != 0 {
		t.Fatalf("the relay still holds %d connections", n)
	}
}

// The relay holds at most its bound of connections, proved or not: one more
// is closed at once with ErrRelayFull, and a connection that ends frees its
// place.
func TestARelayRefusesAConnectionBeyondItsBound(t *testing.T) {
	_, priv := newKey(t)
	r, err := NewRelayTransport(priv, nil)
	if err != nil {
		t.Fatal(err)
	}
	r.maxConns = 2
	defer closeChecked(t, r)
	a1, b1 := net.Pipe()
	a2, b2 := net.Pipe()
	defer closeChecked(t, b2)
	first := accept(r, a1)
	accept(r, a2)
	waitFor(t, func() bool { return held(r) == 2 })
	a3, b3 := net.Pipe()
	defer closeChecked(t, b3)
	if err := waitErr(t, accept(r, a3)); !errors.Is(err, ErrRelayFull) {
		t.Fatalf("Accept beyond the bound = %v, want ErrRelayFull", err)
	}
	expectClosed(t, b3)
	_ = b1.Close()
	if err := waitErr(t, first); !errors.Is(err, io.EOF) {
		t.Fatalf("Accept of a connection whose other end closed in its hello = %v, want io.EOF", err)
	}
	waitFor(t, func() bool { return held(r) == 1 })
	a4, b4 := net.Pipe()
	defer closeChecked(t, b4)
	accept(r, a4)
	waitFor(t, func() bool { return held(r) == 2 })
}

// Close closes a connection still in its hello and a proved one alike, and
// returns only once every Accept has returned; Accept after Close is refused.
func TestRelayCloseEndsPendingAndProvedConnectionsAndWaits(t *testing.T) {
	_, priv := newKey(t)
	r, err := NewRelayTransport(priv, nil)
	if err != nil {
		t.Fatal(err)
	}
	// A slow leave keeps the proved connection's Accept running after its
	// connection ends, so Close returning first would show it does not wait.
	r.OnPeerLeave(func(swarm.NodeID) { time.Sleep(100 * time.Millisecond) })
	pa, pb := net.Pipe()
	defer closeChecked(t, pb)
	pending := accept(r, pa)
	browserPub, browserPriv := newKey(t)
	ba, bb := net.Pipe()
	proved := accept(r, ba)
	browser := runEnd(t, browserPriv, bb)
	waitFor(t, func() bool { return r.Authenticated(idOf(t, browserPub)) })

	closed := make(chan error, 1)
	go func() { closed <- r.Close() }()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatalf("Close = %v, want nil", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Close did not return")
	}
	for name, done := range map[string]chan error{"pending": pending, "proved": proved} {
		select {
		case err := <-done:
			if !errors.Is(err, io.ErrClosedPipe) {
				t.Fatalf("the %s connection's Accept = %v, want io.ErrClosedPipe", name, err)
			}
		default:
			t.Fatalf("Close returned while the %s connection's Accept still ran", name)
		}
	}
	if err := waitErr(t, browser.done); !errors.Is(err, io.EOF) {
		t.Fatalf("the browser's Run = %v, want io.EOF", err)
	}
	a, b := net.Pipe()
	defer closeChecked(t, b)
	if err := r.Accept(a); !errors.Is(err, ErrRelayClosed) {
		t.Fatalf("Accept after Close = %v, want ErrRelayClosed", err)
	}
}

// joinPipe joins h's relay over a pipe with a fresh identity, the session
// living on ctx.
func joinPipe(t *testing.T, ctx context.Context, h *pipeRelay) (*RelaySession, swarm.NodeID) {
	t.Helper()
	kp, err := identity.Generate()
	if err != nil {
		t.Fatal(err)
	}
	ca, cb := net.Pipe()
	accept(h.relay, ca)
	s, err := JoinRelay(ctx, kp, cb)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s, idOf(t, kp.PublicKey)
}

// expectShutDown fails unless the session has shut down within 2 s: Done is
// closed and its node is stopped.
func expectShutDown(t *testing.T, s *RelaySession) {
	t.Helper()
	select {
	case <-s.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("the session did not shut down")
	}
	if err := s.Node().Broadcast("market.t", []byte("late")); !errors.Is(err, swarm.ErrStopped) {
		t.Fatalf("Broadcast after the session ended = %v, want swarm.ErrStopped", err)
	}
}

// The session lives on the caller's context: cancelling it ends the
// connection and stops the node.
func TestARelaySessionEndsWithItsContext(t *testing.T) {
	h := newPipeRelay(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s, browser := joinPipe(t, ctx, h)
	waitFor(t, func() bool { return h.relay.Authenticated(browser) })
	cancel()
	expectShutDown(t, s)
	waitFor(t, func() bool { return !h.relay.Authenticated(browser) })
}

// A relay that disconnects after a successful hello ends the session: the
// node stops and Err reports why the connection ended.
func TestARelaySessionEndsWhenTheRelayDisconnects(t *testing.T) {
	h := newPipeRelay(t)
	s, browser := joinPipe(t, context.Background(), h)
	waitFor(t, func() bool { return h.relay.Authenticated(browser) })
	if err := h.relay.Close(); err != nil {
		t.Fatal(err)
	}
	expectShutDown(t, s)
	if s.Err() == nil {
		t.Fatal("the session ended by a disconnection reports no reason")
	}
}

// A relay that never proves itself fails the join once the hello timeout
// passes, even with a context that never ends.
func TestJoinRelayGivesUpOnARelayThatNeverProvesItself(t *testing.T) {
	kp, err := identity.Generate()
	if err != nil {
		t.Fatal(err)
	}
	ca, cb := net.Pipe()
	defer closeChecked(t, ca)
	done := make(chan error, 1)
	go func() {
		s, err := joinRelay(context.Background(), kp, cb, 50*time.Millisecond)
		if s != nil {
			_ = s.Close()
			err = errors.New("joined a relay that never proved itself")
		}
		done <- err
	}()
	if err := waitErr(t, done); err == nil {
		t.Fatal("the join succeeded")
	}
}
