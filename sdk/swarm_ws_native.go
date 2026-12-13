//go:build !js

/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */

package sdk

import (
	"context"
	"fmt"
	"io"
	"net"

	awebsocket "github.com/ORBTR/aether/websocket"
	"github.com/gobwas/ws"
)

// DialRelay opens a WebSocket to a relay host at url (ws:// or wss://) from a
// native process, such as mercury-node or the desktop app, and returns it as
// a byte stream over the WebSocket's binary messages: the client side of the
// relay's ServeHTTP, pinging as the relay does. JoinRelay then proves the
// hello and composes the node over it, as a browser's DialRelay and
// JoinRelay do.
func DialRelay(ctx context.Context, url string) (net.Conn, error) {
	raw, br, _, err := ws.Dial(ctx, url)
	if err != nil {
		return nil, fmt.Errorf("sdk: dial relay %s: %w", url, err)
	}
	var conn net.Conn = raw
	if br != nil {
		conn = bufferedConn{Conn: raw, r: io.MultiReader(br, raw)}
	}
	return awebsocket.NewWSConn(conn, false, "", relayPingInterval), nil
}
