//go:build !js

/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */

package sdk

import (
	"io"
	"net"
	"net/http"
	"time"

	awebsocket "github.com/ORBTR/aether/websocket"
	"github.com/gobwas/ws"
)

// relayPingInterval is how often the relay pings a browser's WebSocket; a
// browser that answers none and sends nothing for the keepalive's silence has
// its connection closed (aether's WSConn pong deadline).
const relayPingInterval = 30 * time.Second

// ServeHTTP accepts a browser's WebSocket on the relay: it upgrades the
// request, carries the frames as a byte stream over the WebSocket's binary
// messages (aether's WSConn, the server side), and serves the connection as
// Accept does until it ends. A request that is not a WebSocket upgrade gets
// the upgrade's error response.
func (r *RelayTransport) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	raw, rw, _, err := ws.UpgradeHTTP(req, w)
	if err != nil {
		return
	}
	var conn net.Conn = raw
	if rw != nil && rw.Reader.Buffered() > 0 {
		conn = bufferedConn{Conn: raw, r: io.MultiReader(rw.Reader, raw)}
	}
	_ = r.Accept(awebsocket.NewWSConn(conn, true, "", relayPingInterval))
}

// bufferedConn reads first what the HTTP server had buffered past the
// upgrade request, then the connection.
type bufferedConn struct {
	net.Conn
	r io.Reader
}

func (c bufferedConn) Read(p []byte) (int, error) { return c.r.Read(p) }
