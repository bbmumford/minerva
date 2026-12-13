//go:build js && wasm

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
	"sync"
	"syscall/js"
	"time"
)

// errWSNotBinary ends a browser's relay connection whose relay sent a text
// message: the frames travel only as binary messages, and a text message's
// data has no byteLength to measure before copying it.
var errWSNotBinary = errors.New("minerva: the relay sent a text WebSocket message")

// DialRelay opens the browser's WebSocket to a relay at url (ws:// or wss://)
// and returns it as a net.Conn whose bytes travel as binary WebSocket
// messages, the form the relay's ServeHTTP reads. It returns once the socket
// is open, or with the reason it failed or ctx ended first.
func DialRelay(ctx context.Context, url string) (net.Conn, error) {
	ws := js.Global().Get("WebSocket").New(url)
	ws.Set("binaryType", "arraybuffer")
	c := &jsWSConn{ws: ws, url: url, opened: make(chan struct{}), in: newWSInbox()}
	c.handlers = []js.Func{
		js.FuncOf(func(js.Value, []js.Value) any { c.open(); return nil }),
		js.FuncOf(func(_ js.Value, args []js.Value) any {
			if len(args) > 0 {
				c.push(args[0].Get("data"))
			}
			return nil
		}),
		js.FuncOf(func(js.Value, []js.Value) any { c.in.end(io.EOF); return nil }),
		js.FuncOf(func(js.Value, []js.Value) any {
			c.in.end(errors.New("minerva: the relay WebSocket failed"))
			return nil
		}),
	}
	ws.Set("onopen", c.handlers[0])
	ws.Set("onmessage", c.handlers[1])
	ws.Set("onclose", c.handlers[2])
	ws.Set("onerror", c.handlers[3])
	select {
	case <-c.opened:
		return c, nil
	case <-c.in.ended():
		c.release()
		return nil, c.in.endErr()
	case <-ctx.Done():
		_ = c.Close()
		return nil, ctx.Err()
	}
}

// jsWSConn is a browser WebSocket as a net.Conn. The JavaScript event
// handlers run on the browser's event loop and must not block, so each
// message goes into the bounded inbox (in), which never waits for a reader,
// and Read takes it from there; deadlines are not supported (SetDeadline and
// its kin return an error).
type jsWSConn struct {
	ws          js.Value
	url         string
	handlers    []js.Func
	releaseOnce sync.Once

	openOnce sync.Once
	opened   chan struct{}

	in *wsInbox
}

func (c *jsWSConn) open() { c.openOnce.Do(func() { close(c.opened) }) }

// push measures one message event's data and queues it. A text message, an
// oversized message or a backlog beyond the inbox's bounds ends the inbox;
// the socket is then closed, which returns at once (the browser finishes the
// close asynchronously), so the handler never waits.
func (c *jsWSConn) push(data js.Value) {
	if !data.InstanceOf(js.Global().Get("ArrayBuffer")) {
		c.in.end(errWSNotBinary)
		c.ws.Call("close")
		return
	}
	err := c.in.push(data.Get("byteLength").Int(), func(b []byte) {
		js.CopyBytesToGo(b, js.Global().Get("Uint8Array").New(data))
	})
	if err != nil {
		c.ws.Call("close")
	}
}

// Read implements net.Conn: the queued messages' bytes, in order.
func (c *jsWSConn) Read(p []byte) (int, error) { return c.in.read(p) }

// Write implements net.Conn: p goes as one binary message.
func (c *jsWSConn) Write(p []byte) (int, error) {
	if err := c.in.endErr(); err != nil {
		return 0, err
	}
	if c.ws.Get("readyState").Int() != 1 {
		return 0, errors.New("minerva: the relay WebSocket is not open")
	}
	arr := js.Global().Get("Uint8Array").New(len(p))
	js.CopyBytesToJS(arr, p)
	c.ws.Call("send", arr)
	return len(p), nil
}

// Close implements net.Conn.
func (c *jsWSConn) Close() error {
	c.ws.Call("close")
	c.in.end(net.ErrClosed)
	c.release()
	return nil
}

// release detaches the event handlers from the socket, so an event the
// browser fires later calls none of them, then frees them.
func (c *jsWSConn) release() {
	c.releaseOnce.Do(func() {
		for _, ev := range []string{"onopen", "onmessage", "onclose", "onerror"} {
			c.ws.Set(ev, js.Null())
		}
		for _, f := range c.handlers {
			f.Release()
		}
	})
}

type jsAddr string

func (a jsAddr) Network() string { return "websocket" }
func (a jsAddr) String() string  { return string(a) }

// LocalAddr implements net.Conn.
func (c *jsWSConn) LocalAddr() net.Addr { return jsAddr("browser") }

// RemoteAddr implements net.Conn.
func (c *jsWSConn) RemoteAddr() net.Addr { return jsAddr(c.url) }

// SetDeadline implements net.Conn; the browser WebSocket has no deadlines.
func (c *jsWSConn) SetDeadline(time.Time) error { return errors.ErrUnsupported }

// SetReadDeadline implements net.Conn; see SetDeadline.
func (c *jsWSConn) SetReadDeadline(time.Time) error { return errors.ErrUnsupported }

// SetWriteDeadline implements net.Conn; see SetDeadline.
func (c *jsWSConn) SetWriteDeadline(time.Time) error { return errors.ErrUnsupported }
