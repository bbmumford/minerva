//go:build !js

package sdk

import (
	"crypto/ed25519"

	rdisc "github.com/bbmumford/reach/discovery"
)

// platformDiscoverers answers the discovery layers a native node starts from
// its config, before PEX: mDNS on the local network when EnableMDNS is set, and
// DNS SRV lookups of DNSBootstrapDomain when one is named. The mDNS layer is
// reach's MDNSDiscoverer over its IPv4 multicast transport: it announces selfID
// under mdnsServiceType at the listen address's port, signed with priv, and
// takes a peer's address from where its answer came; keyOf gives the key a
// peer's announcement must verify under, nil keeping the peer on first use.
// Node.Start calls it; the browser build has its own (discovery_js.go),
// because multicast and the native resolver do not exist under js/wasm.
func platformDiscoverers(cfg NodeConfig, selfID string, priv ed25519.PrivateKey, keyOf func(string) ed25519.PublicKey) []discoveryLayer {
	var out []discoveryLayer
	if cfg.EnableMDNS {
		m := rdisc.NewMDNSDiscoverer(selfID, nil, parseListenPort(cfg.ListenAddress), priv, keyOf,
			rdisc.WithMDNSTransport(rdisc.NewUDPMDNSTransport(selfID)),
			rdisc.WithMDNSServiceType(mdnsServiceType))
		out = append(out, discoveryLayer{name: "mdns", d: m, start: m.Start, stop: m.Stop})
	}
	if cfg.DNSBootstrapDomain != "" {
		out = append(out, discoveryLayer{name: "dns", d: rdisc.NewDNSSRVDiscoverer(cfg.DNSBootstrapDomain)})
	}
	return out
}
