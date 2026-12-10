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
// Horizon's own VPN endpoint gets only the control relay region, so it is always reached over the
// control relay's TLS tunnel and never through HDR. Every other node gets the full map with the control
// region marked NoMeasureNoHome: devices still connect to it to reach the endpoint (whose home it is),
// but never choose it as their own home, so device-to-device relaying never lands on it.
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
	if isEndpoint {
		only := *region
		only.NoMeasureNoHome = false
		out := *dm
		out.HomeParams = nil
		out.Regions = map[int]*tailcfg.DERPRegion{cfg.HorizonControlRegionID: &only}

		return &out
	}
	marked := *region
	marked.NoMeasureNoHome = true
	out := *dm
	out.Regions = maps.Clone(dm.Regions)
	out.Regions[cfg.HorizonControlRegionID] = &marked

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
