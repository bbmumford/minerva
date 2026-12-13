/*
 * Copyright (c) 2026 Brandon Miller-Mumford.
 * Licensed under the MIT License; see LICENSE.
 */
package sdk

import (
	"context"
	"crypto/ed25519"
	"log"
	"net"
	"strconv"
	"sync"
	"time"

	rdisc "github.com/bbmumford/reach/discovery"
	sgossip "github.com/bbmumford/swarm/gossip"
)

// discoveryInterval is how often a started node asks its discovery layers for
// peers; Node.Start passes it to startDiscovery, whose first ask runs at once.
const discoveryInterval = 10 * time.Second

// mdnsServiceType is the mDNS service a native node announces itself under and
// browses for (discovery_native.go), so minerva nodes on a LAN see only each
// other and not other meshes sharing it.
const mdnsServiceType = "_minerva._tcp.local."

// dnsCacheTTL is how long hostPortLayer keeps a lookup's answer: the time
// reach's DNSSRVDiscoverer caches SRV records for, so the browser's DNS layer
// queries no more often than the native one.
const dnsCacheTTL = 5 * time.Minute

// discoveryLayer is one source of candidate peers a node polls: a reach
// discoverer under the name its failures are logged with, and, for a layer
// that announces the node or runs its own listener (mDNS), the start that
// startDiscovery calls and the stop that stopDiscovery calls.
type discoveryLayer struct {
	name  string
	d     rdisc.Discoverer
	start func(context.Context) error
	stop  func()
}

// startDiscovery starts each layer that has a start, then polls every layer
// through one reach MultiDiscoverer from a goroutine, at once and then every
// interval until ctx ends, recording each candidate (ingestDiscoveredPeer).
// Node.Start calls it; stopDiscovery, after the caller has cancelled ctx,
// waits for the loop and stops the layers.
func (n *Node) startDiscovery(ctx context.Context, layers []discoveryLayer, interval time.Duration) {
	opts := make([]rdisc.DiscovererOption, 0, len(layers))
	var stops []func()
	for _, l := range layers {
		if l.start != nil {
			if err := l.start(ctx); err != nil {
				log.Printf("minerva: discovery %s: %v", l.name, err)
			}
		}
		if l.stop != nil {
			stops = append(stops, l.stop)
		}
		opts = append(opts, rdisc.WithLayer(l.name, l.d))
	}
	done := make(chan struct{})
	n.mu.Lock()
	n.discoveryDone, n.discoveryStops = done, stops
	n.mu.Unlock()
	go n.runDiscoveryLoop(ctx, rdisc.NewMultiDiscoverer(opts...), interval, done)
}

// runDiscoveryLoop asks disc for candidates at once and then every interval,
// records each, and closes done when ctx ends. A MultiDiscoverer logs a failing
// layer and answers the others, so an ask never stops the loop.
func (n *Node) runDiscoveryLoop(ctx context.Context, disc rdisc.Discoverer, interval time.Duration, done chan<- struct{}) {
	defer close(done)
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		peers, err := disc.Discover(ctx)
		if err != nil {
			log.Printf("minerva: discovery: %v", err)
		}
		for _, pa := range peers {
			n.ingestDiscoveredPeer(pa)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// stopDiscovery waits for the discovery loop startDiscovery began to return,
// then stops the layers that run their own listener. The caller cancels the
// loop's context first (Node.Stop, and Node.Start when a hook fails); with no
// discovery started it does nothing.
func (n *Node) stopDiscovery() {
	n.mu.Lock()
	done, stops := n.discoveryDone, n.discoveryStops
	n.discoveryDone, n.discoveryStops = nil, nil
	n.mu.Unlock()
	if done != nil {
		<-done
	}
	for _, stop := range stops {
		stop()
	}
}

// ingestDiscoveredPeer records a discovered candidate in the PeerManager under
// its node ID, in the Discovered state, or adds its address to the peer already
// recorded. A candidate with no node ID (a DNS SRV record names only a host)
// or with this node's own is skipped, because the PeerManager keys every peer
// by its ID; one with no host names its peer without an address.
func (n *Node) ingestDiscoveredPeer(pa rdisc.PeerAddress) {
	if pa.NodeID == "" || pa.NodeID == string(n.peerID) {
		return
	}
	var addrs []string
	if pa.Host != "" {
		addrs = []string{pa.String()}
	}
	if existing := n.peerManager.Get(pa.NodeID); existing != nil {
		existing.Addresses = mergeAddresses(existing.Addresses, addrs)
		return
	}
	n.peerManager.Add(&Peer{
		ID:        pa.NodeID,
		State:     PeerStateDiscovered,
		Addresses: addrs,
	})
}

// peerPublicKey is the key lookup the mDNS layer verifies a peer's signed
// announcement with: the Ed25519 key the PeerManager holds for nodeID, or nil
// when it holds none, which reach's MDNSDiscoverer takes as trust on first use.
func (n *Node) peerPublicKey(nodeID string) ed25519.PublicKey {
	p := n.peerManager.Get(nodeID)
	if p == nil || p.PublicKey == ([32]byte{}) {
		return nil
	}
	key := p.PublicKey
	return ed25519.PublicKey(key[:])
}

// candidate is the reach peer address of a "host:port" string from source, or
// false when the string has no host and port or its port is not 1 to 65535,
// since such a string names nothing a node can dial.
func candidate(addr, nodeID, source string) (rdisc.PeerAddress, bool) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || host == "" {
		return rdisc.PeerAddress{}, false
	}
	p, err := strconv.ParseUint(port, 10, 16)
	if err != nil || p == 0 {
		return rdisc.PeerAddress{}, false
	}
	return rdisc.PeerAddress{Host: host, Port: uint16(p), NodeID: nodeID, Source: source}, true
}

// hostPortLayer adapts a discoverer that answers "host:port" strings to reach's
// Discoverer: reach's BrowserDNSDiscoverer, the js/wasm build's DNS layer
// (discovery_js.go), answers strings where the native DNSSRVDiscoverer answers
// peer addresses. Each dialable string becomes a candidate from source. An
// answer holding candidates is kept for ttl; an empty answer or a failed lookup
// is not kept, so the next poll asks again.
type hostPortLayer struct {
	source string
	find   func(context.Context) ([]string, error)
	ttl    time.Duration
	now    func() time.Time

	mu      sync.Mutex
	cached  []rdisc.PeerAddress
	expires time.Time
}

// newHostPortLayer is a hostPortLayer over find keeping each answer for
// dnsCacheTTL.
func newHostPortLayer(source string, find func(context.Context) ([]string, error)) *hostPortLayer {
	return &hostPortLayer{source: source, find: find, ttl: dnsCacheTTL, now: time.Now}
}

// Discover answers the kept candidates while they are younger than ttl, and
// otherwise asks find, keeping an answer that holds candidates.
func (l *hostPortLayer) Discover(ctx context.Context) ([]rdisc.PeerAddress, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.cached != nil && l.now().Before(l.expires) {
		return append([]rdisc.PeerAddress(nil), l.cached...), nil
	}
	addrs, err := l.find(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]rdisc.PeerAddress, 0, len(addrs))
	for _, a := range addrs {
		if pa, ok := candidate(a, "", l.source); ok {
			out = append(out, pa)
		}
	}
	if len(out) > 0 {
		l.cached, l.expires = out, l.now().Add(l.ttl)
	}
	return append([]rdisc.PeerAddress(nil), out...), nil
}

// pexLayer answers the peers the host's peer exchange has learned (known is the
// PEX manager's KnownPeers): a candidate for each dialable address an entry
// advertises, keyed by the entry's node ID, and one with no host for an entry
// that advertises none, so the peer is still recorded.
type pexLayer struct {
	known func() []sgossip.PEXEntry
}

// Discover reads the known entries; it never fails.
func (l pexLayer) Discover(context.Context) ([]rdisc.PeerAddress, error) {
	var out []rdisc.PeerAddress
	for _, e := range l.known() {
		n := len(out)
		for _, a := range e.Addresses {
			if pa, ok := candidate(a, e.NodeID, "pex"); ok {
				out = append(out, pa)
			}
		}
		if len(out) == n {
			out = append(out, rdisc.PeerAddress{NodeID: e.NodeID, Source: "pex"})
		}
	}
	return out, nil
}

// pexDiscoveryLayer is the PEX layer over m, whose start refreshes this node's
// own entry (selfID, no addresses) so peers learn of it in their exchanges.
// Node.Start adds it when EnablePEX is set and the host wired its PEX
// manager (SetPEXManager).
func pexDiscoveryLayer(m *sgossip.PEXManager, selfID string) discoveryLayer {
	return discoveryLayer{
		name: "pex",
		d:    pexLayer{known: m.KnownPeers},
		start: func(context.Context) error {
			m.RefreshLocalEntry(selfID, nil, "")
			return nil
		},
	}
}
