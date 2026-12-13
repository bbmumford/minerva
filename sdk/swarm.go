/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */

package sdk

import (
	"sync"
	"sync/atomic"

	"github.com/bbmumford/minerva/messaging"
	"github.com/bbmumford/swarm"
)

// SwarmNode is the part of the host's swarm node minerva sends and listens
// on: broadcasts for Node.Broadcast and the messaging channels, subscriptions
// for what peers send. The node swarm.New returns implements it; the host
// composes it (on an ORBTR host over loom's meshswarm transport, in a browser
// over a WebSocket transport) and shares it with plutus and mercury.
type SwarmNode interface {
	swarm.Broadcaster
	Subscribe(topic swarm.Topic, sub swarm.Subscriber) (swarm.Unsubscribe, error)
}

var _ messaging.Transport = (*SwarmTransport)(nil)

// SwarmTransport carries minerva's messaging channels on the host's swarm
// node: each channel topic is a broadcast topic, delivered once to every
// subscriber the broadcast reaches, this node's own included. It implements
// messaging.Transport.
type SwarmTransport struct {
	node SwarmNode
}

// NewSwarmTransport returns the messaging transport over node. A typed-nil
// node is no node, as nil is: the transport is closed.
func NewSwarmTransport(node SwarmNode) *SwarmTransport {
	if isNilInterface(node) {
		node = nil
	}
	return &SwarmTransport{node: node}
}

// Publish broadcasts payload on topic. A transport with no node reports
// messaging.ErrTransportClosed.
func (t *SwarmTransport) Publish(topic string, payload []byte) error {
	if t == nil || t.node == nil {
		return messaging.ErrTransportClosed
	}
	return t.node.Broadcast(swarm.Topic(topic), payload)
}

// Subscribe hands cb a copy of every payload broadcast on topic, the sender's
// own included, until the returned function runs. A tombstone carries no
// payload and is not delivered. The node copies its subscriber list before it
// delivers, so the returned function also shuts cb's gate: a payload the node
// was already delivering when it ran does not reach cb. It is idempotent; a
// subscription the node refused returns a function that does nothing.
func (t *SwarmTransport) Subscribe(topic string, cb func(payload []byte)) func() {
	if t == nil || t.node == nil {
		return func() {}
	}
	var shut atomic.Bool
	unsub, err := t.node.Subscribe(swarm.Topic(topic), func(r swarm.Record) error {
		if r.Tombstone || shut.Load() {
			return nil
		}
		cb(append([]byte(nil), r.Body...))
		return nil
	})
	if err != nil || unsub == nil {
		return func() {}
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			shut.Store(true)
			unsub()
		})
	}
}
