/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */

package registry

import (
	"context"
	"testing"

	"github.com/bbmumford/minerva/internal/swarmtopic"
	"github.com/bbmumford/swarm"
)

// A manifest is broadcast on the app-registry topic, never stored, and a
// registry with no node refuses to publish.
func TestPublishBroadcastsTheManifest(t *testing.T) {
	n := swarmtopic.NewLoopback("self")
	r := NewAppRegistry(n)
	if err := r.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := r.Publish(&AppManifest{}); err != nil {
		t.Fatalf("Publish: %v", err)
	}
	s := n.Sent()
	if len(s) != 1 || !s[0].Broadcast || s[0].Topic != swarm.Topic(appRegistryTopic) {
		t.Fatalf("sent %+v, want one broadcast on %s", s, appRegistryTopic)
	}
	if err := NewAppRegistry(nil).Publish(&AppManifest{}); err == nil {
		t.Fatal("a registry with no node published")
	}
}

// Stop releases the manifest subscription: the node keeps no subscriber, and
// a registry started again on the same node is the topic's only subscriber.
func TestStopReleasesTheManifestSubscription(t *testing.T) {
	n := swarmtopic.NewLoopback("self")
	r := NewAppRegistry(n)
	if err := r.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	r.Stop()
	if subs := n.Subscribers(appRegistryTopic); subs != 0 {
		t.Fatalf("the manifest topic has %d subscribers after Stop, want 0", subs)
	}
	again := NewAppRegistry(n)
	if err := again.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer again.Stop()
	if subs := n.Subscribers(appRegistryTopic); subs != 1 {
		t.Fatalf("the manifest topic has %d subscribers after a restart, want 1", subs)
	}
}
