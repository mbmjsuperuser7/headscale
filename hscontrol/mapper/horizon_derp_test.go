// Copyright (c) PRVIS. Tests for the Horizon control relay per-node DERP map, 2026-12-10.

package mapper

import (
	"testing"

	"github.com/juanfont/headscale/hscontrol/types"
	"tailscale.com/tailcfg"
)

func testMap() *tailcfg.DERPMap {
	return &tailcfg.DERPMap{
		HomeParams: &tailcfg.DERPHomeParams{RegionScore: map[int]float64{901: 1}},
		Regions: map[int]*tailcfg.DERPRegion{
			901: {RegionID: 901, RegionCode: "hdr-primary", Nodes: []*tailcfg.DERPNode{{Name: "hdr1", RegionID: 901}}},
			950: {RegionID: 950, RegionCode: "horizon-control", Nodes: []*tailcfg.DERPNode{{Name: "ctl1", RegionID: 950}}},
		},
	}
}

func TestHorizonDERPMap(t *testing.T) {
	cfg := types.DERPConfig{HorizonControlRegionID: 950, HorizonEndpointUser: "horizon-ingest"}

	src := testMap()
	dev := horizonDERPMap(src, cfg, false)
	if len(dev.Regions) != 2 || !dev.Regions[950].NoMeasureNoHome || dev.Regions[901].NoMeasureNoHome {
		t.Fatalf("device map: control region must be no-home, HDR region unchanged: %+v", dev.Regions)
	}
	if src.Regions[950].NoMeasureNoHome {
		t.Error("the shared map was modified")
	}

	ep := horizonDERPMap(testMap(), cfg, true)
	if len(ep.Regions) != 1 || ep.Regions[950] == nil || ep.Regions[950].NoMeasureNoHome || ep.HomeParams != nil {
		t.Fatalf("endpoint map must hold only the control region, as its home: %+v", ep.Regions)
	}

	off := horizonDERPMap(testMap(), types.DERPConfig{}, true)
	if len(off.Regions) != 2 || off.Regions[950].NoMeasureNoHome {
		t.Error("feature off: map must be unchanged")
	}

	missing := testMap()
	delete(missing.Regions, 950)
	if got := horizonDERPMap(missing, cfg, true); len(got.Regions) != 1 || got.Regions[901] == nil || got.Regions[901].NoMeasureNoHome {
		t.Error("control region missing: map must be served unchanged")
	}
}

func TestIsHorizonEndpoint(t *testing.T) {
	cfg := types.DERPConfig{HorizonControlRegionID: 950, HorizonEndpointUser: "horizon-ingest"}
	ingest := (&types.Node{User: &types.User{Name: "horizon-ingest"}}).View()
	device := (&types.Node{User: &types.User{Name: "alice"}}).View()
	if !isHorizonEndpoint(ingest, cfg) {
		t.Error("endpoint user's node not recognised")
	}
	if isHorizonEndpoint(device, cfg) {
		t.Error("an ordinary device was treated as the endpoint")
	}
	if isHorizonEndpoint(ingest, types.DERPConfig{}) {
		t.Error("feature off: no node is the endpoint")
	}
	if isHorizonEndpoint(types.NodeView{}, cfg) {
		t.Error("invalid node treated as the endpoint")
	}
}

func TestHorizonPeerHomeAndPatches(t *testing.T) {
	cfg := types.DERPConfig{HorizonControlRegionID: 950, HorizonEndpointUser: "horizon-ingest"}

	peer := &tailcfg.Node{HomeDERP: 901}
	horizonPeerHome(peer, cfg, false)
	if peer.HomeDERP != 901 {
		t.Error("a device must see its peers' real home relay")
	}
	horizonPeerHome(peer, cfg, true)
	if peer.HomeDERP != 950 {
		t.Error("the endpoint must see every peer on the control relay")
	}

	shared := &tailcfg.PeerChange{NodeID: 7, DERPRegion: 901}
	other := &tailcfg.PeerChange{NodeID: 8, Online: new(bool)}
	got := horizonPatches([]*tailcfg.PeerChange{shared, other}, cfg, true)
	if got[0].DERPRegion != 950 || shared.DERPRegion != 901 {
		t.Errorf("endpoint patch not rewritten on a copy: got %d, shared %d", got[0].DERPRegion, shared.DERPRegion)
	}
	if got[1] != other {
		t.Error("a patch without a relay change must pass unchanged")
	}
	if dev := horizonPatches([]*tailcfg.PeerChange{shared}, cfg, false); dev[0].DERPRegion != 901 {
		t.Error("device patches must not change")
	}
	if off := horizonPatches([]*tailcfg.PeerChange{shared}, types.DERPConfig{}, true); off[0].DERPRegion != 901 {
		t.Error("feature off: patches unchanged")
	}
}
