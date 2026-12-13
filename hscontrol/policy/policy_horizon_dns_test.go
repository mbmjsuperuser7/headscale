package policy

import (
	"net/netip"
	"testing"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	"tailscale.com/tailcfg"
)

// Horizon (2026-12-13): the per-device DNS attributes Horizon writes pass policy validation and land
// only on the targeted device.
func TestHorizonDNSNodeAttrsReachOnlyTheirDevice(t *testing.T) {
	users := types.Users{{Model: gorm.Model{ID: 1}, Name: "u1"}, {Model: gorm.Model{ID: 2}, Name: "u2"}}
	ip := func(s string) *netip.Addr { a := netip.MustParseAddr(s); return &a }
	a := &types.Node{ID: 1, IPv4: ip("100.64.0.17"), Hostname: "a", User: &users[0], UserID: &users[0].ID}
	b := &types.Node{ID: 2, IPv4: ip("100.64.0.19"), Hostname: "b", User: &users[1], UserID: &users[1].ID}
	nodes := types.Nodes{a, b}
	pol := `{"acls":[{"action":"accept","src":["100.64.0.17"],"dst":["100.64.0.19:*"]}],
	  "nodeAttrs":[{"target":["100.64.0.17"],"attr":["horizon-dns","horizon-dns-resolver:100.64.0.1","horizon-dns-route:acme.vpn.internal@100.64.0.1"]}]}`
	pm, err := PolicyManagerFuncsForTest([]byte(pol))[0](users, nodes.ViewSlice())
	require.NoError(t, err)

	caps := pm.NodeCapMap(a.ID)
	for _, want := range []string{"horizon-dns", "horizon-dns-resolver:100.64.0.1", "horizon-dns-route:acme.vpn.internal@100.64.0.1"} {
		_, ok := caps[tailcfg.NodeCapability(want)]
		require.True(t, ok, "missing %s in %v", want, caps)
	}

	_, other := pm.NodeCapMap(b.ID)["horizon-dns"]
	require.False(t, other, "another device got the attributes")
}
