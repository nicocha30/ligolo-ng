package app

import (
	"context"
	"runtime"

	"github.com/hashicorp/yamux"
	"github.com/nicocha30/ligolo-ng/cmd/proxy/config"
	"github.com/nicocha30/ligolo-ng/pkg/proxy"
	"github.com/nicocha30/ligolo-ng/pkg/proxy/netinfo"
	"github.com/nicocha30/ligolo-ng/pkg/proxy/netstack"
)

// tunnelRunner separates application lifecycle tests from host networking.
type tunnelRunner interface {
	Name() (string, error)
	HandleSession(*yamux.Session, context.Context) error
}

type hostTunnel struct{ *proxy.LigoloTunnel }

func (t hostTunnel) Name() (string, error) {
	return t.GetStack().Interface().Name()
}

// Dependencies are per invocation; tests never replace mutable package globals.
// watchdog runs inside the application's watchdog goroutine and allows tests to
// observe its lifetime independently of the session worker's lifetime.
type tunnelStartDeps struct {
	configState     func() (map[string]config.InterfaceInfo, error)
	interfaceExists func(string) bool
	create          func(string) error
	newTunnel       func(netstack.StackSettings) (tunnelRunner, error)
	watchdog        func(func())
	goos            string
	canCreate       bool
}

func hostTunnelStartDeps() tunnelStartDeps {
	return tunnelStartDeps{
		configState:     config.GetInterfaceConfigState,
		interfaceExists: netinfo.InterfaceExist,
		create:          netinfo.CreateTUN,
		newTunnel: func(settings netstack.StackSettings) (tunnelRunner, error) {
			t, err := proxy.NewLigoloTunnel(settings)
			if err != nil {
				return nil, err
			}
			return hostTunnel{t}, nil
		},
		watchdog:  func(run func()) { run() },
		goos:      runtime.GOOS,
		canCreate: netinfo.CanCreateTUNs(),
	}
}
