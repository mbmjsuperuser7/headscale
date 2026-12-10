// Copyright (c) PRVIS. Horizon control relay: per-node DERP map, 2026-12-10.

package mapper

import (
	"maps"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/rs/zerolog/log"
	"tailscale.com/tailcfg"
)

// horizonDERPMap returns the DERP map for one node.
//
// Horizon's own VPN endpoint gets only the control relay region: it never connects to an HDR relay, so
// control traffic never goes through HDR. Its peers are all shown homed on the control relay (see
// horizonPeerHome), because a client only writes to relay regions in its map; devices keep a connection to
// the control relay while they talk to Horizon (HCC and Oziroh do so all the time).
// (2026-12-10, staging: with every region in the endpoint's map, the endpoint opened a connection to the HDR
// relay and sent its replies there, where the HDR relay refused them.)
//
// Every other node gets the full map with the control region marked NoMeasureNoHome: devices connect to it
// to reach the endpoint (whose home it is), but never choose it as their own home, so device-to-device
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
	if isEndpoint {
		only := *region
		only.NoMeasureNoHome = false
		out.HomeParams = nil
		out.Regions = map[int]*tailcfg.DERPRegion{cfg.HorizonControlRegionID: &only}

		return &out
	}
	marked := *region
	marked.NoMeasureNoHome = true
	out.Regions = maps.Clone(dm.Regions)
	out.Regions[cfg.HorizonControlRegionID] = &marked

	return &out
}

// horizonPeerHome shows a peer as homed on the control relay in the endpoint's map, so the endpoint reaches
// every device through the control relay only. Other nodes see peers unchanged.
func horizonPeerHome(tn *tailcfg.Node, cfg types.DERPConfig, isEndpoint bool) {
	if !isEndpoint || cfg.HorizonControlRegionID == 0 || tn == nil {
		return
	}
	tn.HomeDERP = cfg.HorizonControlRegionID
}

// horizonPatches does the same for peer-change patches sent to the endpoint (a device changing its home
// relay). Patches can be shared between recipients, so changed ones are copied.
func horizonPatches(patches []*tailcfg.PeerChange, cfg types.DERPConfig, isEndpoint bool) []*tailcfg.PeerChange {
	if !isEndpoint || cfg.HorizonControlRegionID == 0 {
		return patches
	}
	out := make([]*tailcfg.PeerChange, 0, len(patches))
	for _, p := range patches {
		if p != nil && p.DERPRegion != 0 && p.DERPRegion != cfg.HorizonControlRegionID {
			c := *p
			c.DERPRegion = cfg.HorizonControlRegionID
			p = &c
		}
		out = append(out, p)
	}

	return out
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
