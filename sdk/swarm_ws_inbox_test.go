/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */

package sdk

import (
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

// fillWith returns a fill that writes b and records that it ran.
func fillWith(b byte, ran *bool) func([]byte) {
	return func(m []byte) {
		*ran = true
		for i := range m {
			m[i] = b
		}
	}
}

// readAll reads from the inbox with a one-byte buffer until it returns an
// error, within 2 s.
func readAll(t *testing.T, b *wsInbox) ([]byte, error) {
	t.Helper()
	type result struct {
		got []byte
		err error
	}
	done := make(chan result, 1)
	go func() {
		var got []byte
		p := make([]byte, 1)
		for {
			n, err := b.read(p)
			got = append(got, p[:n]...)
			if err != nil {
				done <- result{got, err}
				return
			}
		}
	}()
	select {
	case r := <-done:
		return r.got, r.err
	case <-time.After(2 * time.Second):
		t.Fatal("read did not return")
		return nil, nil
	}
}

// A message longer than a frame is refused before its bytes are allocated or
// copied, and the inbox ends with the refusal.
func TestWSInboxRefusesAnOversizedMessageBeforeAllocating(t *testing.T) {
	b := newWSInbox()
	ran := false
	if err := b.push(maxWSMessage+1, fillWith('x', &ran)); !errors.Is(err, errWSMessageTooLarge) {
		t.Fatalf("push = %v, want errWSMessageTooLarge", err)
	}
	if ran {
		t.Fatal("the oversized message was copied")
	}
	select {
	case <-b.ended():
	default:
		t.Fatal("the inbox did not end on an oversized message")
	}
	if _, err := readAll(t, b); !errors.Is(err, errWSMessageTooLarge) {
		t.Fatalf("read = %v, want errWSMessageTooLarge", err)
	}
	ran = false
	if err := b.push(1, fillWith('y', &ran)); err == nil || ran {
		t.Fatalf("push after the end = %v (copied %v), want the end's reason and no copy", err, ran)
	}
}

// The unread bytes are bounded: a message that would pass the bound is
// refused uncopied and ends the inbox, dropping what it held; reading frees
// room for the next message.
func TestWSInboxBoundsTheUnreadBytes(t *testing.T) {
	b := newWSInbox()
	var ran bool
	for i := 0; i < maxWSQueued/maxWSMessage; i++ {
		if err := b.push(maxWSMessage, fillWith('a', &ran)); err != nil {
			t.Fatalf("message %d within the bound refused: %v", i, err)
		}
	}
	p := make([]byte, maxWSMessage)
	n, err := b.read(p)
	if err != nil || n != maxWSMessage {
		t.Fatalf("read = %d, %v; want one whole message", n, err)
	}
	if err := b.push(maxWSMessage, fillWith('b', &ran)); err != nil {
		t.Fatalf("a message after a read freed its room was refused: %v", err)
	}
	ran = false
	if err := b.push(1, fillWith('c', &ran)); !errors.Is(err, errWSQueueFull) {
		t.Fatalf("push past the bound = %v, want errWSQueueFull", err)
	}
	if ran {
		t.Fatal("the message past the bound was copied")
	}
	if got, err := readAll(t, b); len(got) != 0 || !errors.Is(err, errWSQueueFull) {
		t.Fatalf("read after the overflow = %d bytes, %v; want none and errWSQueueFull", len(got), err)
	}
}

// push never waits for a reader, and the unread message count is bounded.
func TestWSInboxPushNeverWaitsAndBoundsTheMessageCount(t *testing.T) {
	b := newWSInbox()
	done := make(chan error, 1)
	go func() {
		var ran bool
		for i := 0; i < maxWSQueuedMessages; i++ {
			if err := b.push(1, fillWith('m', &ran)); err != nil {
				done <- err
				return
			}
		}
		done <- b.push(1, fillWith('m', &ran))
	}()
	select {
	case err := <-done:
		if !errors.Is(err, errWSQueueFull) {
			t.Fatalf("message %d = %v, want errWSQueueFull", maxWSQueuedMessages+1, err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("push waited for a reader")
	}
}

// Messages are read in order; the relay's close lets the queued bytes be read
// before io.EOF; ended is closed once, and a later end changes nothing.
func TestWSInboxDeliversInOrderThenTheEnd(t *testing.T) {
	defer func() {
		if p := recover(); p != nil {
			t.Fatalf("ending the inbox twice panicked: %v", p)
		}
	}()
	b := newWSInbox()
	for _, m := range []string{"ab", "cd"} {
		if err := b.push(len(m), func(p []byte) { copy(p, m) }); err != nil {
			t.Fatal(err)
		}
	}
	b.end(io.EOF)
	b.end(net.ErrClosed)
	select {
	case <-b.ended():
	default:
		t.Fatal("ended is not closed after end")
	}
	got, err := readAll(t, b)
	if string(got) != "abcd" || !errors.Is(err, io.EOF) {
		t.Fatalf("read = %q, %v; want \"abcd\" then io.EOF", got, err)
	}
	if !errors.Is(b.endErr(), io.EOF) {
		t.Fatalf("endErr = %v, want the first reason io.EOF", b.endErr())
	}
}

// A local close drops the unread bytes, and a waiting read wakes for a
// message and for the end.
func TestWSInboxCloseDropsUnreadAndWakesTheReader(t *testing.T) {
	b := newWSInbox()
	got := make(chan string, 1)
	go func() {
		p := make([]byte, 8)
		n, _ := b.read(p)
		got <- string(p[:n])
	}()
	time.Sleep(20 * time.Millisecond)
	if err := b.push(2, func(p []byte) { copy(p, "hi") }); err != nil {
		t.Fatal(err)
	}
	select {
	case s := <-got:
		if s != "hi" {
			t.Fatalf("the waiting read returned %q, want \"hi\"", s)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("a waiting read did not wake for a message")
	}
	if err := b.push(3, func(p []byte) { copy(p, "old") }); err != nil {
		t.Fatal(err)
	}
	b.end(net.ErrClosed)
	if got, err := readAll(t, b); len(got) != 0 || !errors.Is(err, net.ErrClosed) {
		t.Fatalf("read after Close = %q, %v; want nothing and net.ErrClosed", got, err)
	}
}
