package app

import (
	"github.com/hashicorp/yamux"
	"github.com/nicocha30/ligolo-ng/pkg/controller"
)

// Session replacement, stale-interface cleanup, and the next reservation form
// one transition. Completion never takes this lock, so waiting cannot block
// the old generation's exit.
func replaceTunnelSession(agent *controller.LigoloAgent, session *yamux.Session, restore func(string) error) error {
	return agent.WithTunnelTransition(func() error {
		if previous := agent.GetSession(); previous != nil && previous != session {
			previous.Close()
		}
		if previous := agent.RequestTunnelRecovery(); previous != nil {
			<-previous.Done()
		}
		agent.SetSession(session)
		return restore(agent.TunnelInterface())
	})
}

// restoreTunnel prepares a platform interface before restarting its tunnel.
// The callbacks keep this ordering testable without changing host interfaces.
func restoreTunnel(name string, canCreate bool, create, start func(string) error) error {
	if canCreate {
		if err := create(name); err != nil {
			return err
		}
	}
	return start(name)
}
