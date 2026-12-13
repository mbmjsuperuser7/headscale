package policy

import (
	"net/netip"
	"testing"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	"tailscale.com/tailcfg"
	"tailscale.com/types/views"
)

// Horizon (2026-12-13, staging scenario S01): a branch gateway serves LAN 192.168.50.0/24 and uses an exit node.
// The policy lets that LAN reach the internet. The exit node must see the LAN as the gateway route, or WireGuard on
// the exit drops every packet whose source is a LAN host.
func TestExitNodeGetsSubnetRouteOfItsInternetClients(t *testing.T) {
	lan := netip.MustParsePrefix("192.168.50.0/24")
	exitV4, exitV6 := netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")
	users := types.Users{{Model: gorm.Model{ID: 1}, Name: "u1"}, {Model: gorm.Model{ID: 2}, Name: "u2"}, {Model: gorm.Model{ID: 3}, Name: "u3"}}
	ip := func(s string) *netip.Addr { a := netip.MustParseAddr(s); return &a }
	gateway := &types.Node{ID: 1, IPv4: ip("100.64.0.17"), Hostname: "branch", User: &users[0], UserID: &users[0].ID,
		Hostinfo: &tailcfg.Hostinfo{RoutableIPs: []netip.Prefix{lan}}, ApprovedRoutes: []netip.Prefix{lan}}
	exit := &types.Node{ID: 2, IPv4: ip("100.64.0.21"), Hostname: "exit", User: &users[1], UserID: &users[1].ID,
		Hostinfo: &tailcfg.Hostinfo{RoutableIPs: []netip.Prefix{exitV4, exitV6}}, ApprovedRoutes: []netip.Prefix{exitV4, exitV6}}
	other := &types.Node{ID: 3, IPv4: ip("100.64.0.19"), Hostname: "other", User: &users[2], UserID: &users[2].ID}
	nodes := types.Nodes{gateway, exit, other}

	run := func(pol string) (forExit, forOther []netip.Prefix) {
		pmf := PolicyManagerFuncsForTest([]byte(pol))[0]
		pm, err := pmf(users, nodes.ViewSlice())
		require.NoError(t, err)
		_, matchers := pm.Filter()
		return ReduceRoutes(exit.View(), []netip.Prefix{lan}, matchers), ReduceRoutes(other.View(), []netip.Prefix{lan}, matchers)
	}
	_ = views.Slice[types.NodeView]{}

	forExit, forOther := run(`{"acls":[{"action":"accept","src":["192.168.50.0/24"],"dst":["autogroup:internet:*"]},
		{"action":"accept","src":["100.64.0.17"],"dst":["100.64.0.21:*"]}]}`)
	require.Equal(t, []netip.Prefix{lan}, forExit, "the exit must see the LAN it carries to the internet")
	require.Empty(t, forOther, "a node that is not an exit gets nothing from an internet rule")

	forExit, _ = run(`{"acls":[{"action":"accept","src":["100.64.0.17"],"dst":["100.64.0.21:*"]}]}`)
	require.Empty(t, forExit, "without a rule letting the LAN reach the internet, the exit does not see it")
}
