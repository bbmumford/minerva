/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */

package sdk

import (
	"errors"
	"testing"

	"github.com/bbmumford/minerva/internal/swarmtopic"
	"github.com/bbmumford/minerva/messaging"
	"github.com/bbmumford/swarm"
)

// A messaging channel is a broadcast topic on the host node: Publish
// broadcasts it, and a subscriber is handed its own copy of each payload.
func TestSwarmTransportBroadcastsAndDeliversCopies(t *testing.T) {
	n := swarmtopic.NewLoopback("self")
	tr := NewSwarmTransport(n)
	var got [][]byte
	unsub := tr.Subscribe("chan.1", func(p []byte) { got = append(got, p) })
	if err := tr.Publish("chan.1", []byte("hello")); err != nil {
		t.Fatal(err)
	}
	if s := n.Sent(); len(s) != 1 || !s[0].Broadcast || s[0].Topic != "chan.1" {
		t.Fatalf("sent %+v, want one broadcast on chan.1", s)
	}
	n.Deliver(swarm.Record{Topic: "chan.1", NodeID: "peer-1", Tombstone: true})
	if len(got) != 1 || string(got[0]) != "hello" {
		t.Fatalf("delivered %q, want [hello] (no tombstone)", got)
	}
	got[0][0] = 'X'
	n.Deliver(swarm.Record{Topic: "chan.1", NodeID: "peer-1", Body: []byte("again")})
	unsub()
	unsub()
	n.Deliver(swarm.Record{Topic: "chan.1", NodeID: "peer-1", Body: []byte("late")})
	if len(got) != 2 || string(got[1]) != "again" {
		t.Fatalf("delivered %q, want [Xello again]", got)
	}
}

// A transport with no node is closed.
func TestSwarmTransportWithNoNodeIsClosed(t *testing.T) {
	if err := NewSwarmTransport(nil).Publish("c", nil); !errors.Is(err, messaging.ErrTransportClosed) {
		t.Fatalf("Publish = %v, want ErrTransportClosed", err)
	}
}

// capturingNode keeps the subscriber the transport handed it, so a test can
// run a delivery the node had already dispatched when the unsubscribe ran.
type capturingNode struct {
	*swarmtopic.Loopback
	sub swarm.Subscriber
}

func (c *capturingNode) Subscribe(topic swarm.Topic, sub swarm.Subscriber) (swarm.Unsubscribe, error) {
	c.sub = sub
	return func() {}, nil
}

// A payload the node was delivering when the unsubscribe ran reaches nothing,
// and a typed-nil node is a closed transport.
func TestSwarmTransportDropsADeliveryAfterUnsubscribe(t *testing.T) {
	defer func() {
		if p := recover(); p != nil {
			t.Fatalf("a typed-nil node was used: %v", p)
		}
	}()
	n := &capturingNode{Loopback: swarmtopic.NewLoopback("self")}
	tr := NewSwarmTransport(n)
	var got [][]byte
	unsub := tr.Subscribe("chan.1", func(p []byte) { got = append(got, p) })
	unsub()
	_ = n.sub(swarm.Record{Topic: "chan.1", NodeID: "peer-1", Body: []byte("late")})
	if len(got) != 0 {
		t.Fatalf("after unsubscribe the callback got %q", got)
	}
	var typed *swarmtopic.Loopback
	if err := NewSwarmTransport(typed).Publish("c", nil); !errors.Is(err, messaging.ErrTransportClosed) {
		t.Fatalf("Publish over a typed-nil node = %v, want ErrTransportClosed", err)
	}
}
