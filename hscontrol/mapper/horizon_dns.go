package mapper

import (
	"net/netip"
	"slices"
	"strings"

	"tailscale.com/tailcfg"
	"tailscale.com/types/dnstype"
)

// Horizon per-device DNS (2026-12-13). Headscale upstream sends one DNS setup to every node, from the
// config file. Horizon decides DNS per device (workspace, site, device scopes; "central" or "local
// allowed") and hands its decision to Headscale as node attributes in the policy, the same way
// NextDNS profiles arrive. Headscale stays the one that builds and pushes the DNS config.
//
//	horizon-dns                           Horizon manages this node: its DNS comes only from the
//	                                      attributes below, never from the global config.
//	horizon-dns-resolver:<ip>             resolver for every name (central DNS); repeatable.
//	horizon-dns-route:<suffix>@<ip>       resolver for names under suffix only (split DNS); repeatable.
//	horizon-dns-search:<domain>           search domain (2026-12-14): the workspace domain, so a device
//	                                      answers to its bare name (swift-otter), as Tailscale MagicDNS
//	                                      names do; repeatable. Without it the global search domains stay.
//
// A managed node with routes but no resolvers keeps its own DNS for other names; if it uses an
// exit node, the Tailscale client sends them to the DNS of the exit (native behaviour).
// Whether the device takes this DNS at all stays the choice of the device (Tailscale accept-dns).
//
// Every Horizon resolver is marked UseWithExitNode (2026-12-13, staging hcc-c2): a Tailscale client that
// uses an exit node otherwise drops every route and resolver without that mark and sends all names to the
// exit, so VPN and split-DNS names failed (NXDOMAIN from the exit). Names Horizon does not route still go
// to the exit natively.
const (
	horizonDNSAttr         = "horizon-dns"
	horizonDNSResolverAttr = "horizon-dns-resolver:"
	horizonDNSRouteAttr    = "horizon-dns-route:"
	horizonDNSSearchAttr   = "horizon-dns-search:"
	horizonDNSMaxEntries   = 64
)

// horizonDNS returns the node DNS that Horizon set through node attributes, and whether Horizon
// manages this node DNS at all. Malformed entries are skipped.
func horizonDNS(capMap tailcfg.NodeCapMap) ([]*dnstype.Resolver, map[string][]*dnstype.Resolver, bool) {
	if _, managed := capMap[horizonDNSAttr]; !managed {
		return nil, nil, false
	}

	keys := make([]string, 0, len(capMap))
	for k := range capMap {
		keys = append(keys, string(k))
	}

	slices.Sort(keys) // map order is random; the DNS config must be stable across reloads

	var resolvers []*dnstype.Resolver

	routes := map[string][]*dnstype.Resolver{}

	for _, key := range keys {
		switch {
		case strings.HasPrefix(key, horizonDNSResolverAttr):
			addr, err := netip.ParseAddr(strings.TrimPrefix(key, horizonDNSResolverAttr))
			if err != nil || addr.IsUnspecified() || addr.IsMulticast() || len(resolvers) >= horizonDNSMaxEntries {
				continue
			}

			resolvers = append(resolvers, &dnstype.Resolver{Addr: addr.String(), UseWithExitNode: true})
		case strings.HasPrefix(key, horizonDNSRouteAttr):
			suffix, ip, found := strings.Cut(strings.TrimPrefix(key, horizonDNSRouteAttr), "@")
			if !found || !validDNSSuffix(suffix) {
				continue
			}

			addr, err := netip.ParseAddr(ip)
			if err != nil || addr.IsUnspecified() || addr.IsMulticast() {
				continue
			}

			suffix = strings.ToLower(strings.TrimSuffix(suffix, "."))
			if _, known := routes[suffix]; !known && len(routes) >= horizonDNSMaxEntries {
				continue
			}

			routes[suffix] = append(routes[suffix], &dnstype.Resolver{Addr: addr.String(), UseWithExitNode: true})
		}
	}

	return resolvers, routes, true
}

// horizonDNSSearch returns the search domains Horizon set for a node it manages (sorted, lower case,
// malformed entries skipped); nil when Horizon set none or does not manage the node.
func horizonDNSSearch(capMap tailcfg.NodeCapMap) []string {
	if _, managed := capMap[horizonDNSAttr]; !managed {
		return nil
	}

	var out []string

	for k := range capMap {
		key := string(k)
		if !strings.HasPrefix(key, horizonDNSSearchAttr) {
			continue
		}

		domain := strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(key, horizonDNSSearchAttr), "."))
		if validDNSSuffix(domain) && !slices.Contains(out, domain) && len(out) < horizonDNSMaxEntries {
			out = append(out, domain)
		}
	}

	slices.Sort(out) // map order is random; the DNS config must be stable across reloads

	return out
}

func validDNSSuffix(suffix string) bool {
	suffix = strings.TrimSuffix(suffix, ".")
	if suffix == "" || len(suffix) > 253 {
		return false
	}

	for _, label := range strings.Split(suffix, ".") {
		if label == "" || len(label) > 63 || label[0] == 0x2d || label[len(label)-1] == 0x2d {
			return false
		}

		for _, c := range label {
			if !(c >= 0x61 && c <= 0x7a || c >= 0x41 && c <= 0x5a || c >= 0x30 && c <= 0x39 || c == 0x2d) {
				return false
			}
		}
	}

	return true
}
