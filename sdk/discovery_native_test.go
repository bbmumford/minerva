//go:build !js

package sdk

import (
	"testing"

	rdisc "github.com/bbmumford/reach/discovery"
)

// A native node starts reach's mDNS layer, with the start and stop its node
// drives, when asked, and reach's DNS SRV lookups of a named bootstrap domain,
// and neither when not asked.
func TestPlatformDiscoverersNative(t *testing.T) {
	got := platformDiscoverers(NodeConfig{EnableMDNS: true, DNSBootstrapDomain: "example.com", ListenAddress: ":4001"}, "peer", nil, nil)
	if len(got) != 2 {
		t.Fatalf("got %d discovery layers, want mDNS and DNS", len(got))
	}
	if _, ok := got[0].d.(*rdisc.MDNSDiscoverer); !ok || got[0].name != "mdns" || got[0].start == nil || got[0].stop == nil {
		t.Fatalf("first layer is %q %T (start set %v, stop set %v), want mdns, *discovery.MDNSDiscoverer with both",
			got[0].name, got[0].d, got[0].start != nil, got[0].stop != nil)
	}
	if _, ok := got[1].d.(*rdisc.DNSSRVDiscoverer); !ok || got[1].name != "dns" {
		t.Fatalf("second layer is %q %T, want dns, *discovery.DNSSRVDiscoverer", got[1].name, got[1].d)
	}
	if none := platformDiscoverers(NodeConfig{}, "peer", nil, nil); len(none) != 0 {
		t.Fatalf("got %d discovery layers for a config asking for none", len(none))
	}
}
