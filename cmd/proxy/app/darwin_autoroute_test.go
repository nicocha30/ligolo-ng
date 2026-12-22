package app

import (
	"context"
	"errors"
	"reflect"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/yamux"
	"github.com/nicocha30/ligolo-ng/cmd/proxy/config"
	"github.com/nicocha30/ligolo-ng/pkg/controller"
	"github.com/nicocha30/ligolo-ng/pkg/proxy/netinfo"
	"github.com/nicocha30/ligolo-ng/pkg/proxy/netstack"
)

type autoRouteTunnel struct {
	name   string
	closed chan struct{}
	once   sync.Once
}

func (t *autoRouteTunnel) Name() (string, error) { return t.name, nil }
func (t *autoRouteTunnel) HandleSession(_ *yamux.Session, ctx context.Context) error {
	<-ctx.Done()
	t.once.Do(func() { close(t.closed) })
	return nil
}
func (t *autoRouteTunnel) Close() { t.once.Do(func() { close(t.closed) }) }

func TestDarwinAutomaticTunnelUsesKernelNameAndCleansOwnedRoutes(t *testing.T) {
	session, _ := localApplicationSession(t)
	agent := &controller.LigoloAgent{Name: "Pivot-B", Session: session}
	agent.SetTunnelProfile(&controller.TunnelProfile{
		RequestedInterface: "utun", AutomaticInterface: true,
		Routes: []string{"10.20.20.5/24", "10.30.0.0/16"},
	})
	routeTable := &fakeTunnelRouteTable{owners: map[string][]string{}}
	interfaces := map[string]bool{}
	activated := ""
	pointToPointConfigured := false
	destroyed := ""
	createdWith := ""
	tunnel := &autoRouteTunnel{name: "utun37", closed: make(chan struct{})}
	deps := tunnelStartDeps{
		goos: "darwin", autoInterfaceName: "utun", canCreate: false,
		configState:     func() (map[string]config.InterfaceInfo, error) { return map[string]config.InterfaceInfo{}, nil },
		interfaceExists: func(name string) bool { return interfaces[name] },
		activateAutomatic: func(name string) error {
			activated = name
			pointToPointConfigured = true
			return nil
		},
		destroy: func(name string) error {
			destroyed = name
			delete(interfaces, name)
			return nil
		},
		routes: func() tunnelRouteOperations {
			ops := routeTable.ops()
			return tunnelRouteOperations{
				owners: ops.owners,
				add: func(name, route string) error {
					if !pointToPointConfigured {
						return errors.New("network is unreachable")
					}
					return ops.add(name, route)
				},
				del: ops.del,
			}
		}(),
		newTunnel: func(settings netstack.StackSettings) (tunnelRunner, error) {
			createdWith = settings.TunName
			interfaces[tunnel.name] = true
			return tunnel, nil
		},
		watchdog: func(run func()) { run() },
	}
	if err := startTunnel(agent, "utun", deps); err != nil {
		t.Fatal(err)
	}
	details := agent.TunnelDetails()
	if createdWith != "utun" || activated != "utun37" || details.Interface != "utun37" {
		t.Fatalf("requested=%q activated=%q details=%+v", createdWith, activated, details)
	}
	if !details.OwnsInterface || details.GenerationID == 0 {
		t.Fatalf("automatic generation ownership missing: %+v", details)
	}
	wantRoutes := []string{"10.20.20.0/24", "10.30.0.0/16"}
	if !reflect.DeepEqual(details.Routes, wantRoutes) || !reflect.DeepEqual(details.OwnedRoutes, wantRoutes) {
		t.Fatalf("tunnel route mapping=%+v, want %v", details, wantRoutes)
	}
	if !reflect.DeepEqual(routeTable.added, wantRoutes) {
		t.Fatalf("routes added=%v, want %v", routeTable.added, wantRoutes)
	}
	g := agent.RequestTunnelStop()
	if g == nil {
		t.Fatal("missing generation stop token")
	}
	select {
	case <-g.Done():
	case <-time.After(time.Second):
		t.Fatal("tunnel cleanup did not complete")
	}
	wantDeleted := []string{"10.30.0.0/16", "10.20.20.0/24"}
	if !reflect.DeepEqual(routeTable.deleted, wantDeleted) || destroyed != "utun37" {
		t.Fatalf("cleanup deleted=%v destroyed=%q", routeTable.deleted, destroyed)
	}
	if _, ok := agent.GetTunnelProfile(); ok || agent.TunnelInterface() != "" {
		t.Fatal("explicit stop retained stale automatic tunnel state")
	}
}

func TestDarwinAutomaticTunnelActivationFailureClosesAllocation(t *testing.T) {
	session, _ := localApplicationSession(t)
	agent := &controller.LigoloAgent{Name: "Pivot-A", Session: session}
	agent.SetTunnelProfile(&controller.TunnelProfile{RequestedInterface: "utun", AutomaticInterface: true})
	interfaces := map[string]bool{}
	tunnel := &autoRouteTunnel{name: "utun41", closed: make(chan struct{})}
	destroyed := ""
	want := errors.New("operation not permitted")
	deps := tunnelStartDeps{
		goos: "darwin", autoInterfaceName: "utun", configState: func() (map[string]config.InterfaceInfo, error) { return nil, nil },
		interfaceExists:   func(name string) bool { return interfaces[name] },
		activateAutomatic: func(string) error { return want },
		destroy:           func(name string) error { destroyed = name; delete(interfaces, name); return nil },
		newTunnel: func(settings netstack.StackSettings) (tunnelRunner, error) {
			interfaces[tunnel.name] = true
			return tunnel, nil
		},
	}
	if err := startTunnel(agent, "utun", deps); err == nil || !errors.Is(err, want) {
		t.Fatalf("start error=%v", err)
	}
	select {
	case <-tunnel.closed:
	default:
		t.Fatal("failed activation did not close the tunnel device")
	}
	if destroyed != "utun41" || len(interfaces) != 0 {
		t.Fatalf("partial interface not rolled back: destroyed=%q interfaces=%v", destroyed, interfaces)
	}
}

func TestDarwinAutomaticTunnelRouteFailureRollsBackRoutesAndDevice(t *testing.T) {
	session, _ := localApplicationSession(t)
	agent := &controller.LigoloAgent{Name: "Pivot-Partial", Session: session}
	agent.SetTunnelProfile(&controller.TunnelProfile{RequestedInterface: "utun", AutomaticInterface: true, Routes: []string{"10.91.0.0/16", "10.92.0.0/16"}})
	routeTable := &fakeTunnelRouteTable{owners: map[string][]string{}, failAdd: "10.92.0.0/16"}
	interfaces := map[string]bool{}
	tunnel := &autoRouteTunnel{name: "utun94", closed: make(chan struct{})}
	destroyed := ""
	deps := tunnelStartDeps{
		goos: "darwin", autoInterfaceName: "utun",
		configState:       func() (map[string]config.InterfaceInfo, error) { return nil, nil },
		interfaceExists:   func(name string) bool { return interfaces[name] },
		activateAutomatic: func(string) error { return nil },
		destroy: func(name string) error {
			destroyed = name
			delete(interfaces, name)
			return nil
		},
		routes: routeTable.ops(),
		newTunnel: func(netstack.StackSettings) (tunnelRunner, error) {
			interfaces[tunnel.name] = true
			return tunnel, nil
		},
	}
	if err := startTunnel(agent, "utun", deps); err == nil {
		t.Fatal("expected second route installation to fail")
	}
	if !reflect.DeepEqual(routeTable.added, []string{"10.91.0.0/16"}) || !reflect.DeepEqual(routeTable.deleted, []string{"10.91.0.0/16"}) {
		t.Fatalf("route rollback did not restore initial state: added=%v deleted=%v", routeTable.added, routeTable.deleted)
	}
	select {
	case <-tunnel.closed:
	default:
		t.Fatal("route failure did not close allocated tunnel")
	}
	if destroyed != "utun94" || len(interfaces) != 0 {
		t.Fatalf("interface rollback failed: destroyed=%q interfaces=%v", destroyed, interfaces)
	}
}

func TestDarwinAutomaticTunnelsTrackMultipleAgentsIndependently(t *testing.T) {
	interfaces := map[string]bool{}
	var interfaceMu sync.Mutex
	type started struct {
		agent *controller.LigoloAgent
		name  string
		deps  tunnelStartDeps
	}
	startedAgents := make([]started, 2)
	for i, spec := range []struct {
		name, iface, route string
	}{{"Pivot-A", "utun51", "10.51.0.0/16"}, {"Pivot-B", "utun73", "10.73.0.0/16"}} {
		session, _ := localApplicationSession(t)
		agent := &controller.LigoloAgent{Name: spec.name, Session: session}
		agent.SetTunnelProfile(&controller.TunnelProfile{RequestedInterface: "utun", AutomaticInterface: true, Routes: []string{spec.route}})
		routeTable := &fakeTunnelRouteTable{owners: map[string][]string{}}
		tunnel := &autoRouteTunnel{name: spec.iface, closed: make(chan struct{})}
		deps := tunnelStartDeps{
			goos:              "darwin",
			autoInterfaceName: "utun",
			configState:       func() (map[string]config.InterfaceInfo, error) { return map[string]config.InterfaceInfo{}, nil },
			interfaceExists:   func(name string) bool { interfaceMu.Lock(); defer interfaceMu.Unlock(); return interfaces[name] },
			activateAutomatic: func(string) error { return nil },
			destroy: func(name string) error {
				interfaceMu.Lock()
				defer interfaceMu.Unlock()
				delete(interfaces, name)
				return nil
			},
			routes: routeTable.ops(),
			newTunnel: func(netstack.StackSettings) (tunnelRunner, error) {
				interfaceMu.Lock()
				interfaces[tunnel.name] = true
				interfaceMu.Unlock()
				return tunnel, nil
			},
			watchdog: func(run func()) { run() },
		}
		startedAgents[i] = started{agent: agent, name: spec.iface, deps: deps}
	}
	results := make(chan error, len(startedAgents))
	var starts sync.WaitGroup
	for _, entry := range startedAgents {
		starts.Add(1)
		go func(entry started) {
			defer starts.Done()
			results <- startTunnel(entry.agent, "utun", entry.deps)
		}(entry)
	}
	starts.Wait()
	close(results)
	for err := range results {
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, entry := range startedAgents {
		details := entry.agent.TunnelDetails()
		if details.Interface != entry.name || len(details.Routes) != 1 || details.GenerationID == 0 {
			t.Fatalf("agent %s has incorrect tunnel mapping: %+v", entry.agent.Name, details)
		}
	}
	if startedAgents[0].name == startedAgents[1].name {
		t.Fatal("separate agents received the same actual interface")
	}
	for _, entry := range startedAgents {
		g := entry.agent.RequestTunnelStop()
		select {
		case <-g.Done():
		case <-time.After(time.Second):
			t.Fatalf("cleanup timed out for agent %s", entry.agent.Name)
		}
	}
}

func TestDarwinAutomaticRecoveryAllocatesFreshInterfaceAndRestoresRoutes(t *testing.T) {
	oldSession, _ := localApplicationSession(t)
	newSession, _ := localApplicationSession(t)
	agent := &controller.LigoloAgent{Name: "Pivot-Recovery", Session: oldSession}
	agent.SetTunnelProfile(&controller.TunnelProfile{RequestedInterface: "utun", AutomaticInterface: true, Routes: []string{"10.90.0.0/16"}})
	routeTable := &fakeTunnelRouteTable{owners: map[string][]string{}}
	interfaces := map[string]bool{}
	var interfaceMu sync.Mutex
	allocations := 0
	deps := func(name string) tunnelStartDeps {
		tunnel := &autoRouteTunnel{name: name, closed: make(chan struct{})}
		return tunnelStartDeps{
			goos:              "darwin",
			autoInterfaceName: "utun",
			configState:       func() (map[string]config.InterfaceInfo, error) { return map[string]config.InterfaceInfo{}, nil },
			interfaceExists:   func(iface string) bool { interfaceMu.Lock(); defer interfaceMu.Unlock(); return interfaces[iface] },
			activateAutomatic: func(string) error { return nil },
			destroy: func(iface string) error {
				interfaceMu.Lock()
				defer interfaceMu.Unlock()
				delete(interfaces, iface)
				return nil
			},
			routes: routeTable.ops(),
			newTunnel: func(settings netstack.StackSettings) (tunnelRunner, error) {
				if settings.TunName != "utun" {
					t.Fatalf("recovery used stale interface name %q", settings.TunName)
				}
				interfaceMu.Lock()
				interfaces[name] = true
				interfaceMu.Unlock()
				allocations++
				return tunnel, nil
			},
			watchdog: func(run func()) { run() },
		}
	}
	if err := startTunnel(agent, "utun", deps("utun41")); err != nil {
		t.Fatal(err)
	}
	previous := agent.TunnelInterface()
	if previous != "utun41" {
		t.Fatalf("initial interface=%s", previous)
	}
	if err := replaceTunnelSession(agent, newSession, func(saved string) error {
		if saved != previous {
			t.Fatalf("saved interface=%s, want %s", saved, previous)
		}
		profile, ok := agent.GetTunnelProfile()
		if !ok || !profile.AutomaticInterface {
			t.Fatal("automatic profile was not retained during replacement")
		}
		return startTunnelLocked(agent, profile.RequestedInterface, deps("utun88"))
	}); err != nil {
		t.Fatal(err)
	}
	details := agent.TunnelDetails()
	if details.Interface != "utun88" || !reflect.DeepEqual(details.Routes, []string{"10.90.0.0/16"}) || allocations != 2 {
		t.Fatalf("recovered mapping=%+v allocations=%d", details, allocations)
	}
	g := agent.RequestTunnelStop()
	select {
	case <-g.Done():
	case <-time.After(time.Second):
		t.Fatal("recovered tunnel cleanup timed out")
	}
}

func TestAutomaticTunNameDoesNotAssumeUnitNumber(t *testing.T) {
	want := ""
	if runtime.GOOS == "darwin" {
		want = "utun"
	}
	if got := netinfo.AutomaticTunName(); got != want {
		t.Fatalf("automatic request=%q, want %q for %s", got, want, runtime.GOOS)
	}
}
