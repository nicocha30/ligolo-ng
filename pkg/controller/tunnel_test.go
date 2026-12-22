package controller

import (
	"fmt"
	"reflect"
	"testing"
)

func TestTunnelProfileCopiesRouteOwnershipState(t *testing.T) {
	agent := &LigoloAgent{}
	routes := []string{"10.20.20.0/24"}
	agent.SetTunnelProfile(&TunnelProfile{RequestedInterface: "utun", AutomaticInterface: true, Routes: routes})
	routes[0] = "203.0.113.0/24"
	profile, ok := agent.GetTunnelProfile()
	if !ok || profile.Routes[0] != "10.20.20.0/24" {
		t.Fatalf("profile=%+v found=%v", profile, ok)
	}
	profile.Routes[0] = "198.51.100.0/24"
	copy, _ := agent.GetTunnelProfile()
	if copy.Routes[0] != "10.20.20.0/24" {
		t.Fatalf("caller mutation changed profile: %v", copy.Routes)
	}
}

func TestTunnelGenerationSnapshotTracksInterfaceRoutesAndUniqueID(t *testing.T) {
	agents := []*LigoloAgent{{Name: "Pivot-A"}, {Name: "Pivot-B"}}
	var ids []uint64
	for i, agent := range agents {
		g := agent.ReserveTunnel()
		if g == nil {
			t.Fatal("failed to reserve tunnel")
		}
		agent.ConfigureTunnel(g, "utun", "", []string{fmt.Sprintf("10.%d.20.0/24", 20+i)}, []string{fmt.Sprintf("10.%d.20.0/24", 20+i)}, true)
		actual := fmt.Sprintf("utun%d", 7+i)
		route := fmt.Sprintf("10.%d.20.0/24", 20+i)
		agent.ActivateTunnel(g, actual)
		details := agent.TunnelDetails()
		ids = append(ids, details.GenerationID)
		if details.Interface != actual || !reflect.DeepEqual(details.Routes, []string{route}) || !details.OwnsInterface {
			t.Fatalf("unexpected tunnel snapshot: %+v", details)
		}
		agent.CompleteTunnel(g)
	}
	if ids[0] == 0 || ids[1] == 0 || ids[0] == ids[1] {
		t.Fatalf("generation IDs are not unique: %v", ids)
	}
}

func TestRecoveryStopRetainsTunnelProfile(t *testing.T) {
	agent := &LigoloAgent{}
	agent.SetTunnelProfile(&TunnelProfile{RequestedInterface: "utun", AutomaticInterface: true, Routes: []string{"10.20.20.0/24"}})
	g := agent.ReserveTunnel()
	if got := agent.RequestTunnelRecovery(); got != g {
		t.Fatal("recovery did not request the current generation")
	}
	if !agent.ShouldPreserveTunnelProfile(g) {
		t.Fatal("recovery stop did not preserve the profile")
	}
	if _, ok := agent.GetTunnelProfile(); !ok {
		t.Fatal("tunnel profile was cleared during recovery")
	}
	agent.CompleteTunnel(g)
}
