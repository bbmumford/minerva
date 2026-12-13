//go:build !js

/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */

package sdk

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/bbmumford/minerva/identity"
	"github.com/gobwas/ws"
)

// TestANativeProcessJoinsTheMeshThroughARelay: DialRelay's WebSocket carries
// the hello, so the relay authenticates the process and broadcasts cross in
// both directions, as for a browser.
func TestANativeProcessJoinsTheMeshThroughARelay(t *testing.T) {
	h := newRelayHost(t)
	kp, err := identity.Generate()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	conn, err := DialRelay(ctx, "ws"+strings.TrimPrefix(h.srv.URL, "http"))
	if err != nil {
		t.Fatal(err)
	}
	s, err := JoinRelay(ctx, kp, conn)
	if err != nil {
		t.Fatal(err)
	}
	defer closeChecked(t, s)
	self := idOf(t, kp.PublicKey)
	waitFor(t, func() bool { return h.relay.Authenticated(self) })
	var atNode, atHost collector
	if _, err := s.Node().Subscribe("market.t", atNode.sub); err != nil {
		t.Fatal(err)
	}
	if _, err := h.node.Subscribe("market.t", atHost.sub); err != nil {
		t.Fatal(err)
	}
	if err := h.node.Broadcast("market.t", []byte("from-relay")); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return atNode.has(h.id, "from-relay") })
	if err := s.Node().Broadcast("market.t", []byte("from-native")); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return atHost.has(self, "from-native") })
}

// TestDialRelayRefusesWhatIsNotARelaysWebSocket: a URL that is not a
// WebSocket URL, and a server that does not upgrade, give an error and no
// connection.
func TestDialRelayRefusesWhatIsNotARelaysWebSocket(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	plain := httptest.NewServer(http.NotFoundHandler())
	defer plain.Close()
	for _, url := range []string{plain.URL, "ws" + strings.TrimPrefix(plain.URL, "http")} {
		if c, err := DialRelay(ctx, url); err == nil || c != nil {
			t.Fatalf("DialRelay(%s) = %v, %v; want an error", url, c, err)
		}
	}
}

// TestDialRelayMasksWhatItSends: a relay is a WebSocket server, which must
// refuse an unmasked frame from a client, so every frame DialRelay's
// connection sends carries the client's mask.
func TestDialRelayMasksWhatItSends(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	masked := make(chan bool, 1)
	closed := make(chan error, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, _, _, err := ws.UpgradeHTTP(r, w)
		if err != nil {
			return
		}
		defer func() { closed <- conn.Close() }()
		h, err := ws.ReadHeader(conn)
		if err != nil {
			return
		}
		masked <- h.Masked
	}))
	defer srv.Close()
	c, err := DialRelay(ctx, "ws"+strings.TrimPrefix(srv.URL, "http"))
	if err != nil {
		t.Fatal(err)
	}
	defer closeChecked(t, c)
	if _, err := c.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	select {
	case m := <-masked:
		if !m {
			t.Fatal("DialRelay's connection sent an unmasked frame")
		}
	case <-ctx.Done():
		t.Fatal("the relay received no frame")
	}
	select {
	case err := <-closed:
		if err != nil {
			t.Fatalf("closing the relay's end = %v, want nil", err)
		}
	case <-ctx.Done():
		t.Fatal("the relay's end was never closed")
	}
}
