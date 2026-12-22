package app

import (
	"errors"
	"reflect"
	"testing"
)

type fakeTunnelRouteTable struct {
	owners   map[string][]string
	added    []string
	deleted  []string
	failAdd  string
	failFind string
}

func (f *fakeTunnelRouteTable) ops() tunnelRouteOperations {
	return tunnelRouteOperations{
		owners: func(route string) ([]string, error) {
			if route == f.failFind {
				return nil, errors.New("route lookup denied")
			}
			return append([]string(nil), f.owners[route]...), nil
		},
		add: func(iface, route string) error {
			if route == f.failAdd {
				return errors.New("permission denied")
			}
			f.added = append(f.added, route)
			f.owners[route] = []string{iface}
			return nil
		},
		del: func(iface, route string) error {
			f.deleted = append(f.deleted, route)
			delete(f.owners, route)
			return nil
		},
	}
}

func TestInstallTunnelRoutesAddsMultipleCanonicalCIDRs(t *testing.T) {
	table := &fakeTunnelRouteTable{owners: map[string][]string{}}
	normalized, owned, err := installTunnelRoutes("utun4", []string{"10.20.20.9/24", "192.0.2.0/25"}, table.ops())
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"10.20.20.0/24", "192.0.2.0/25"}
	if !reflect.DeepEqual(normalized, want) || !reflect.DeepEqual(owned, want) {
		t.Fatalf("normalized=%v owned=%v, want %v", normalized, owned, want)
	}
}

func TestInstallTunnelRoutesRejectsDuplicateAndDefaultCIDRs(t *testing.T) {
	for name, routes := range map[string][]string{
		"duplicate subnet": {"10.20.20.9/24", "10.20.20.0/24"},
		"IPv4 default":     {"0.0.0.0/0"},
		"IPv6 default":     {"::/0"},
	} {
		t.Run(name, func(t *testing.T) {
			table := &fakeTunnelRouteTable{owners: map[string][]string{}}
			if _, _, err := installTunnelRoutes("utun4", routes, table.ops()); err == nil {
				t.Fatal("expected route validation error")
			}
			if len(table.added) != 0 {
				t.Fatalf("route was added before validation: %v", table.added)
			}
		})
	}
}

func TestInstallTunnelRoutesRejectsConflictingInterface(t *testing.T) {
	table := &fakeTunnelRouteTable{owners: map[string][]string{"10.20.20.0/24": {"utun9"}}}
	_, _, err := installTunnelRoutes("utun10", []string{"10.20.20.0/24"}, table.ops())
	if err == nil {
		t.Fatal("expected route ownership conflict")
	}
	if len(table.added) != 0 || len(table.deleted) != 0 {
		t.Fatalf("conflict changed route table: added=%v deleted=%v", table.added, table.deleted)
	}
}

func TestInstallTunnelRoutesPreservesManualRouteOnTargetInterface(t *testing.T) {
	table := &fakeTunnelRouteTable{owners: map[string][]string{"10.20.20.0/24": {"utun4"}}}
	_, owned, err := installTunnelRoutes("utun4", []string{"10.20.20.0/24"}, table.ops())
	if err != nil {
		t.Fatal(err)
	}
	if len(owned) != 0 || len(table.added) != 0 {
		t.Fatalf("existing route became Ligolo-owned: owned=%v added=%v", owned, table.added)
	}
	if err := removeOwnedTunnelRoutes("utun4", owned, table.ops()); err != nil {
		t.Fatal(err)
	}
	if len(table.deleted) != 0 {
		t.Fatalf("manual route was deleted: %v", table.deleted)
	}
}

func TestInstallTunnelRoutesRollsBackAfterPermissionFailure(t *testing.T) {
	table := &fakeTunnelRouteTable{owners: map[string][]string{}, failAdd: "192.0.2.0/24"}
	_, _, err := installTunnelRoutes("utun4", []string{"10.20.20.0/24", "192.0.2.0/24"}, table.ops())
	if err == nil {
		t.Fatal("expected simulated privilege failure")
	}
	if !reflect.DeepEqual(table.added, []string{"10.20.20.0/24"}) || !reflect.DeepEqual(table.deleted, []string{"10.20.20.0/24"}) {
		t.Fatalf("partial route transaction not rolled back: added=%v deleted=%v", table.added, table.deleted)
	}
}

func TestRemoveOwnedRoutesLeavesRouteMovedToAnotherInterface(t *testing.T) {
	table := &fakeTunnelRouteTable{owners: map[string][]string{"10.20.20.0/24": {"utun9"}}}
	if err := removeOwnedTunnelRoutes("utun4", []string{"10.20.20.0/24"}, table.ops()); err == nil {
		t.Fatal("expected ownership change to be reported")
	}
	if len(table.deleted) != 0 {
		t.Fatalf("route on another interface was deleted: %v", table.deleted)
	}
}

func TestInstallTunnelRoutesRollsBackAfterLookupFailure(t *testing.T) {
	table := &fakeTunnelRouteTable{owners: map[string][]string{}, failFind: "192.0.2.0/24"}
	_, _, err := installTunnelRoutes("utun4", []string{"10.20.20.0/24", "192.0.2.0/24"}, table.ops())
	if err == nil {
		t.Fatal("expected simulated route lookup failure")
	}
	if !reflect.DeepEqual(table.deleted, []string{"10.20.20.0/24"}) {
		t.Fatalf("prior route was not rolled back: %v", table.deleted)
	}
}
