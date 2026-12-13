/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */

package sdk

import (
	"errors"
	"io"
	"sync"
)

// The bounds of a browser's relay connection inbox. The relay writes each
// frame as one WebSocket message (ConnTransport.write), so a message longer
// than a frame's 4-byte length and its largest body (maxConnFrame) is no frame
// this connection reads; the unread bytes are bounded at two such messages, so
// a reader one message behind still has room for the next; and the unread
// message count is bounded, since each queued message costs its slice header
// as well as its bytes.
const (
	maxWSMessage        = 4 + maxConnFrame
	maxWSQueued         = 2 * maxWSMessage
	maxWSQueuedMessages = 4096
)

var (
	// errWSMessageTooLarge ends a browser's relay connection whose relay sent a
	// message longer than maxWSMessage.
	errWSMessageTooLarge = errors.New("minerva: a relay WebSocket message exceeds the frame bound")
	// errWSQueueFull ends a browser's relay connection whose unread messages
	// would pass maxWSQueued bytes or maxWSQueuedMessages messages.
	errWSQueueFull = errors.New("minerva: the relay WebSocket queued more than its bound unread")
)

// wsInbox holds the messages a browser's WebSocket delivered until Read takes
// them, and the connection's end. push and end are called from JavaScript
// event handlers, which must not block: they take only the inbox's own lock
// and never wait for a reader. A message is measured before it is allocated,
// so a message or a backlog beyond the bounds ends the connection without its
// bytes ever being copied.
type wsInbox struct {
	mu     sync.Mutex
	queue  [][]byte
	buf    []byte
	queued int // bytes in queue and buf not yet read
	err    error
	done   chan struct{}
	notify chan struct{}
}

func newWSInbox() *wsInbox {
	return &wsInbox{done: make(chan struct{}), notify: make(chan struct{}, 1)}
}

// push queues a message of n bytes, fill copying them into the slice push
// allocates for it. A message longer than maxWSMessage, or one that would
// take the unread bytes past maxWSQueued or the unread messages past
// maxWSQueuedMessages, is refused before anything is allocated: the inbox
// ends with the reason and push returns it, so the caller closes the socket.
// After the inbox has ended, push drops the message and returns the end's
// reason.
func (b *wsInbox) push(n int, fill func([]byte)) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.err != nil {
		return b.err
	}
	switch {
	case n < 0 || n > maxWSMessage:
		b.endLocked(errWSMessageTooLarge)
		return errWSMessageTooLarge
	case b.queued+n > maxWSQueued || len(b.queue) >= maxWSQueuedMessages:
		b.endLocked(errWSQueueFull)
		return errWSQueueFull
	case n == 0:
		return nil
	}
	m := make([]byte, n)
	fill(m)
	b.queue = append(b.queue, m)
	b.queued += n
	b.signal()
	return nil
}

// read copies the oldest unread bytes into p, waiting while nothing is queued
// and the inbox has not ended; once every queued byte is read it returns the
// end's reason.
func (b *wsInbox) read(p []byte) (int, error) {
	for {
		b.mu.Lock()
		if len(b.buf) == 0 && len(b.queue) > 0 {
			b.buf = b.queue[0]
			b.queue[0] = nil
			b.queue = b.queue[1:]
		}
		if len(b.buf) > 0 {
			n := copy(p, b.buf)
			b.buf = b.buf[n:]
			b.queued -= n
			b.mu.Unlock()
			return n, nil
		}
		err := b.err
		b.mu.Unlock()
		if err != nil {
			return 0, err
		}
		<-b.notify
	}
}

// end ends the inbox with err; the first reason stands and a later end
// changes nothing. An end of stream (io.EOF: the relay closed the socket,
// after every message it sent was delivered) leaves the queued bytes to be
// read first; any other reason drops them, so a refused backlog or a closed
// connection frees its memory at once.
func (b *wsInbox) end(err error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.endLocked(err)
}

func (b *wsInbox) endLocked(err error) {
	if b.err != nil {
		return
	}
	b.err = err
	if !errors.Is(err, io.EOF) {
		b.queue, b.buf, b.queued = nil, nil, 0
	}
	close(b.done)
	b.signal()
}

// ended is closed when the inbox has ended.
func (b *wsInbox) ended() <-chan struct{} { return b.done }

// endErr returns why the inbox ended, or nil while it has not.
func (b *wsInbox) endErr() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.err
}

func (b *wsInbox) signal() {
	select {
	case b.notify <- struct{}{}:
	default:
	}
}
