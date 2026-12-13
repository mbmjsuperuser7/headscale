package mapper

import (
	"testing"

	"github.com/juanfont/headscale/hscontrol/types"
	"tailscale.com/tailcfg"
	"tailscale.com/types/dnstype"
)

func horizonCaps(attrs ...string) tailcfg.NodeCapMap {
	m := tailcfg.NodeCapMap{}
	for _, a := range attrs {
		m[tailcfg.NodeCapability(a)] = nil
	}

	return m
}

func addrs(rs []*dnstype.Resolver) []string {
	out := make([]string, 0, len(rs))
	for _, r := range rs {
		out = append(out, r.Addr)
	}

	return out
}

func TestHorizonPerDeviceDNS(t *testing.T) {
	global := &types.Config{TailcfgDNSConfig: &tailcfg.DNSConfig{
		Resolvers: []*dnstype.Resolver{{Addr: "9.9.9.9"}},
		Routes:    map[string][]*dnstype.Resolver{"global.example": {{Addr: "10.0.0.53"}}},
		Domains:   []string{"overlay.invalid"},
	}}
	node := (&types.Node{ID: 1, Hostname: "n1", IPv4: iap("100.64.0.17"), Hostinfo: &tailcfg.Hostinfo{OS: "linux"}}).View()

	// central: Horizon resolvers for every name, private names routed to Horizon, global DNS ignored
	got := generateDNSConfig(global, node, horizonCaps("horizon-dns", "horizon-dns-resolver:100.64.0.1",
		"horizon-dns-resolver:fd7a:115c:a1e0::1", "horizon-dns-route:Acme.vpn.internal@100.64.0.1"))
	if a := addrs(got.Resolvers); len(a) != 2 || a[0] != "100.64.0.1" || a[1] != "fd7a:115c:a1e0::1" {
		t.Fatalf("central resolvers = %v", a)
	}

	if a := addrs(got.Routes["acme.vpn.internal"]); len(a) != 1 || a[0] != "100.64.0.1" {
		t.Fatalf("central route = %v (routes %v)", a, got.Routes)
	}

	for _, r := range append(got.Resolvers, got.Routes["acme.vpn.internal"]...) {
		if !r.UseWithExitNode {
			t.Fatalf("resolver %s not kept for exit-node users", r.Addr)
		}
	}

	if _, leaked := got.Routes["global.example"]; leaked {
		t.Fatalf("global split route leaked into a Horizon-managed node")
	}

	if len(got.Domains) != 1 || got.Domains[0] != "overlay.invalid" {
		t.Fatalf("search domains changed: %v", got.Domains)
	}

	// 2026-12-14: the workspace domain as search domain, so a device answers to its bare name
	got = generateDNSConfig(global, node, horizonCaps("horizon-dns", "horizon-dns-route:acme.vpn.internal@100.64.0.1",
		"horizon-dns-search:Acme.vpn.internal.", "horizon-dns-search:bad_label", "horizon-dns-search:"))
	if len(got.Domains) != 1 || got.Domains[0] != "acme.vpn.internal" {
		t.Fatalf("search domains = %v", got.Domains)
	}

	if got := generateDNSConfig(global, node, horizonCaps("horizon-dns-search:acme.vpn.internal")); len(got.Domains) != 1 || got.Domains[0] != "overlay.invalid" {
		t.Fatalf("search domain applied to a node Horizon does not manage: %v", got.Domains)
	}

	// local allowed: only private names go to Horizon, the device keeps its own DNS for the rest
	got = generateDNSConfig(global, node, horizonCaps("horizon-dns", "horizon-dns-route:acme.vpn.internal@100.64.0.1",
		"horizon-dns-route:plant.corp.example@100.64.0.1"))
	if len(got.Resolvers) != 0 || len(got.FallbackResolvers) != 0 || len(got.Routes) != 2 {
		t.Fatalf("local mode = resolvers %v routes %v", addrs(got.Resolvers), got.Routes)
	}

	// malformed entries are skipped, the rest still applies
	got = generateDNSConfig(global, node, horizonCaps("horizon-dns", "horizon-dns-resolver:not-an-ip",
		"horizon-dns-resolver:0.0.0.0", "horizon-dns-route:bad_label@100.64.0.1", "horizon-dns-route:ok.example@nope",
		"horizon-dns-route:ok.example@100.64.0.1"))
	if len(got.Resolvers) != 0 || len(got.Routes) != 1 {
		t.Fatalf("malformed = resolvers %v routes %v", addrs(got.Resolvers), got.Routes)
	}

	// not managed by Horizon: upstream behaviour, global DNS unchanged
	got = generateDNSConfig(global, node, nil)
	if a := addrs(got.Resolvers); len(a) != 1 || a[0] != "9.9.9.9" {
		t.Fatalf("unmanaged resolvers = %v", a)
	}

	// no global DNS configured (staging today) and Horizon manages the node: a config is still sent
	if got = generateDNSConfig(&types.Config{}, node, horizonCaps("horizon-dns", "horizon-dns-resolver:100.64.0.1")); got == nil || len(got.Resolvers) != 1 {
		t.Fatalf("managed node without global DNS got %v", got)
	}

	if got = generateDNSConfig(&types.Config{}, node, nil); got != nil {
		t.Fatalf("unmanaged node without global DNS must stay nil, got %v", got)
	}
}
