//go:build js && wasm

package sdk

import (
	"crypto/ed25519"
	"log"

	rdisc "github.com/bbmumford/reach/discovery"
)

// platformDiscoverers answers the discovery layers a browser node starts from
// its config, before PEX. A browser can neither send multicast nor reach a DNS
// resolver, so EnableMDNS is reported and skipped, and DNSBootstrapDomain's SRV
// records are looked up over DNS over HTTPS by reach's BrowserDNSDiscoverer,
// whose host:port answers hostPortLayer turns into candidates. Node.Start
// calls it; the native build has its own (discovery_native.go).
func platformDiscoverers(cfg NodeConfig, _ string, _ ed25519.PrivateKey, _ func(string) ed25519.PublicKey) []discoveryLayer {
	var out []discoveryLayer
	if cfg.EnableMDNS {
		log.Printf("minerva/sdk: EnableMDNS has no effect in a browser node: mDNS needs multicast")
	}
	if cfg.DNSBootstrapDomain != "" {
		dns := rdisc.NewBrowserDNSDiscoverer(cfg.DNSBootstrapDomain)
		out = append(out, discoveryLayer{name: "dns", d: newHostPortLayer("dns", dns.Discover)})
	}
	return out
}
