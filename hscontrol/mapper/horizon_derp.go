// Copyright (c) PRVIS. Horizon control relay: per-node DERP map, 2026-12-10.

package mapper

import (
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/rs/zerolog/log"
	"tailscale.com/tailcfg"
)

// horizonDERPMap returns the DERP map for one node.
//
// Horizon's own VPN endpoint gets the full map, but only the control relay region may be its home: it is
// always reached over the control relay's TLS tunnel, and every other region is marked NoMeasureNoHome for
// it. The other regions stay in its map because a client only replies through a relay region it knows: a
// device homed on an HDR relay reaches the endpoint through the control relay, and the endpoint answers on
// that same connection (Tailscale's reverse route), which needs the device's home region in the map
// (found on staging 2026-12-10: with only the control region, every reply was dropped). The HDR relays
// refuse traffic to and from the endpoint, so nothing of it can go through HDR.
//
// Every other node gets the full map with the control region marked NoMeasureNoHome: devices still connect
// to it to reach the endpoint (whose home it is), but never choose it as their own home, so device-to-device
// relaying never lands on it.
//
// dm must be a private copy (it is modified). With the feature off, or the control region missing from
// the map, dm is returned unchanged and the problem is logged.
func horizonDERPMap(dm *tailcfg.DERPMap, cfg types.DERPConfig, isEndpoint bool) *tailcfg.DERPMap {
	if dm == nil || cfg.HorizonControlRegionID == 0 {
		return dm
	}
	region, ok := dm.Regions[cfg.HorizonControlRegionID]
	if !ok || region == nil || len(region.Nodes) == 0 {
		log.Error().
			Int("region_id", cfg.HorizonControlRegionID).
			Msg("horizon: control relay region missing from the DERP map; serving the map unchanged")

		return dm
	}
	out := *dm
	out.Regions = make(map[int]*tailcfg.DERPRegion, len(dm.Regions))
	for id, r := range dm.Regions {
		if r == nil {
			continue
		}
		c := *r
		if isEndpoint {
			c.NoMeasureNoHome = id != cfg.HorizonControlRegionID
		} else if id == cfg.HorizonControlRegionID {
			c.NoMeasureNoHome = true
		}
		out.Regions[id] = &c
	}
	if isEndpoint {
		out.HomeParams = nil
	}

	return &out
}

// isHorizonEndpoint reports whether the node is Horizon's own VPN endpoint: a node of the configured
// endpoint user. That user is created by Horizon and holds exactly one node; a node cannot choose its user.
func isHorizonEndpoint(nv types.NodeView, cfg types.DERPConfig) bool {
	if cfg.HorizonEndpointUser == "" || !nv.Valid() || nv.IsTagged() {
		return false
	}
	u := nv.User()

	return u.Valid() && u.Name() == cfg.HorizonEndpointUser
}
