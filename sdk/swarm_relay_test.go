//go:build !js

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
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	awebsocket "github.com/ORBTR/aether/websocket"
	"github.com/bbmumford/minerva/identity"
	"github.com/bbmumford/swarm"
	"github.com/gobwas/ws"
)

// relayHost is a relay host for the tests: its own swarm node, keyed by its
// own key, admitting every proved record (the host's gate is not under test),
// wired to a RelayTransport with no mesh transport and served over HTTP.
type relayHost struct {
	id    swarm.NodeID
	node  MarketNode
	relay *RelayTransport
	srv   *httptest.Server
}

func newRelayHost(t *testing.T) *relayHost {
	t.Helper()
	pub, priv := newKey(t)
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
	h := &relayHost{id: idOf(t, pub), node: n.(MarketNode), relay: relay, srv: httptest.NewServer(relay)}
	t.Cleanup(func() {
		h.srv.Close()
		_ = relay.Close()
		_ = n.Stop()
		cancel()
		<-started
	})
	return h
}

// bufConn reads first what the WebSocket handshake had already buffered.
type bufConn struct {
	net.Conn
	r io.Reader
}

func (c bufConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// dialBrowser opens a WebSocket to the relay with the client framing a
// browser uses (masked binary messages) and returns it as a byte stream.
func dialBrowser(t *testing.T, h *relayHost) net.Conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	raw, br, _, err := ws.Dial(ctx, "ws"+strings.TrimPrefix(h.srv.URL, "http"))
	if err != nil {
		t.Fatal(err)
	}
	c := raw
	if br != nil {
		c = bufConn{Conn: raw, r: io.MultiReader(br, raw)}
	}
	return awebsocket.NewWSConn(c, false, "", 0)
}

// collector gathers the records a subscriber is handed.
type collector struct {
	mu   sync.Mutex
	recs []swarm.Record
}

func (c *collector) sub(r swarm.Record) error {
	c.mu.Lock()
	c.recs = append(c.recs, r)
	c.mu.Unlock()
	return nil
}

func (c *collector) bodies() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]string, 0, len(c.recs))
	for _, r := range c.recs {
		out = append(out, string(r.NodeID)+":"+string(r.Body))
	}
	return out
}

func (c *collector) has(id swarm.NodeID, body string) bool {
	for _, b := range c.bodies() {
		if b == string(id)+":"+body {
			return true
		}
	}
	return false
}

// A browser joins the mesh through a relay over a WebSocket: the hello proves
// each to the other, the relay's broadcast reaches the browser's node and the
// browser's reaches the relay's, a record another browser signed reaches the
// first browser through the relay (its signature verifies, whoever signed
// it), and Close stops the node and ends the relay's connection.
func TestABrowserJoinsTheMeshThroughARelay(t *testing.T) {
	h := newRelayHost(t)
	kp, err := identity.Generate()
	if err != nil {
		t.Fatal(err)
	}
	browserID := idOf(t, kp.PublicKey)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	s, err := JoinRelay(ctx, kp, dialBrowser(t, h))
	if err != nil {
		t.Fatal(err)
	}
	defer closeChecked(t, s)
	if s.Relay() != h.id {
		t.Fatalf("the session proved %q, want the relay %q", s.Relay(), h.id)
	}
	waitFor(t, func() bool { return h.relay.Authenticated(browserID) })

	var atBrowser, atHost collector
	if _, err := s.Node().Subscribe("market.t", atBrowser.sub); err != nil {
		t.Fatal(err)
	}
	if _, err := h.node.Subscribe("market.t", atHost.sub); err != nil {
		t.Fatal(err)
	}
	if err := h.node.Broadcast("market.t", []byte("from-relay")); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return atBrowser.has(h.id, "from-relay") })
	if err := s.Node().Broadcast("market.t", []byte("from-browser")); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return atHost.has(browserID, "from-browser") })

	// A second browser's broadcast reaches the relay, which forwards it on
	// its tree to the first browser, whose trust check admits it.
	kp2, err := identity.Generate()
	if err != nil {
		t.Fatal(err)
	}
	s2, err := JoinRelay(ctx, kp2, dialBrowser(t, h))
	if err != nil {
		t.Fatal(err)
	}
	defer closeChecked(t, s2)
	second := idOf(t, kp2.PublicKey)
	if err := s2.Node().Broadcast("market.t", []byte("from-second")); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return atHost.has(second, "from-second") })
	waitFor(t, func() bool { return atBrowser.has(second, "from-second") })

	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-s.Done():
	default:
		t.Fatal("Close returned before the connection ended")
	}
	waitFor(t, func() bool { return !h.relay.Authenticated(browserID) })
	if err := s.Node().Broadcast("market.t", []byte("after-close")); !errors.Is(err, swarm.ErrStopped) {
		t.Fatalf("Broadcast after Close = %v, want swarm.ErrStopped", err)
	}
}

// A connection that ends before the hello completes fails the join, and the
// node it composed is stopped.
func TestJoinRelayFailsWhenTheConnectionEndsFirst(t *testing.T) {
	kp, err := identity.Generate()
	if err != nil {
		t.Fatal(err)
	}
	ca, cb := net.Pipe()
	_ = cb.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if s, err := JoinRelay(ctx, kp, ca); err == nil || s != nil {
		t.Fatalf("JoinRelay = %v, %v; want a failure", s, err)
	}
}

// The relay's transport needs the relay's key; its mesh transport may be
// absent (untyped nil) but not a typed nil, and must be keyed for the same
// node.
func TestNewRelayTransportChecksItsMeshTransport(t *testing.T) {
	defer func() {
		if p := recover(); p != nil {
			t.Fatalf("a missing dependency panicked: %v", p)
		}
	}()
	_, priv := newKey(t)
	if _, err := NewRelayTransport(nil, nil); err == nil {
		t.Fatal("a relay transport was built with no key")
	}
	if _, err := NewRelayTransport(priv, nil); err != nil {
		t.Fatalf("a browsers-only relay transport was refused: %v", err)
	}
	var typed *RelayTransport
	if _, err := NewRelayTransport(priv, typed); err == nil {
		t.Fatal("a typed-nil mesh transport was accepted")
	}
	_, otherPriv := newKey(t)
	other, err := NewRelayTransport(otherPriv, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewRelayTransport(priv, other); err == nil {
		t.Fatal("a mesh transport keyed for another node was accepted")
	}
	same, err := NewRelayTransport(priv, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewRelayTransport(priv, same); err != nil {
		t.Fatalf("a mesh transport keyed for the relay node was refused: %v", err)
	}
}
