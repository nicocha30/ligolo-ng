package controller

import (
	"context"
	"sync"
	"sync/atomic"

	"github.com/hashicorp/yamux"
)

var nextTunnelGenerationID atomic.Uint64

// TunnelProfile describes how to recreate an agent tunnel after reconnect.
// Routes are copied at the API boundary so callers cannot mutate live state.
type TunnelProfile struct {
	RequestedInterface string
	AutomaticInterface bool
	Routes             []string
}

// TunnelDetails is a read-only snapshot for status output and recovery logs.
type TunnelDetails struct {
	GenerationID       uint64
	RequestedInterface string
	Interface          string
	Routes             []string
	OwnedRoutes        []string
	OwnsInterface      bool
}

// TunnelGeneration is an ownership token. Session and StopRequests are captured
// when reserved and must not be changed. Only its owner completes the token,
// after joining every task it launched.
type TunnelGeneration struct {
	ID                 uint64
	RequestedInterface string
	Interface          string
	Routes             []string
	OwnedRoutes        []string
	OwnsInterface      bool
	preserveProfile    bool
	Session            *yamux.Session
	StopRequests       <-chan bool
	Context            context.Context
	cancel             context.CancelFunc
	done               chan struct{}
	stop               chan struct{}
	stopOnce           sync.Once
}

func (g *TunnelGeneration) Cancel()                        { g.cancel() }
func (g *TunnelGeneration) Done() <-chan struct{}          { return g.done }
func (g *TunnelGeneration) Stop()                          { g.stopOnce.Do(func() { close(g.stop) }) }
func (g *TunnelGeneration) StopRequested() <-chan struct{} { return g.stop }
func (g *TunnelGeneration) Stopping() bool {
	select {
	case <-g.stop:
		return true
	default:
		return g.Context.Err() != nil
	}
}

// WithTunnelTransition serializes construction and session replacement. Never
// acquire it in a generation's worker/watchdog/completion path: replacement may
// hold it while waiting for those tasks. State access uses a separate mutex.
func (la *LigoloAgent) WithTunnelTransition(fn func() error) error {
	la.tunnelTransition.Lock()
	defer la.tunnelTransition.Unlock()
	return fn()
}

func (la *LigoloAgent) CurrentTunnel() *TunnelGeneration {
	la.stateMu.RLock()
	defer la.stateMu.RUnlock()
	return la.tunnel
}

// ReserveTunnel is called within WithTunnelTransition after the old token has
// completed. It reserves ownership before configuration or device construction.
func (la *LigoloAgent) ReserveTunnel() *TunnelGeneration {
	la.stateMu.Lock()
	defer la.stateMu.Unlock()
	if la.tunnel != nil {
		return nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	g := &TunnelGeneration{
		ID:      nextTunnelGenerationID.Add(1),
		Session: la.Session, StopRequests: la.CloseChan,
		Context: ctx, cancel: cancel, done: make(chan struct{}), stop: make(chan struct{}),
	}
	la.tunnel = g
	return g
}

func (la *LigoloAgent) ConfigureTunnel(g *TunnelGeneration, requested, iface string, routes, ownedRoutes []string, ownsInterface bool) {
	la.stateMu.Lock()
	defer la.stateMu.Unlock()
	if la.tunnel != g {
		return
	}
	g.RequestedInterface = requested
	g.Interface = iface
	g.Routes = append([]string(nil), routes...)
	g.OwnedRoutes = append([]string(nil), ownedRoutes...)
	g.OwnsInterface = ownsInterface
}

func (la *LigoloAgent) SetTunnelProfile(profile *TunnelProfile) {
	la.stateMu.Lock()
	defer la.stateMu.Unlock()
	if profile == nil {
		la.tunnelProfile = nil
		return
	}
	copyProfile := *profile
	copyProfile.Routes = append([]string(nil), profile.Routes...)
	la.tunnelProfile = &copyProfile
}

func (la *LigoloAgent) GetTunnelProfile() (TunnelProfile, bool) {
	la.stateMu.RLock()
	defer la.stateMu.RUnlock()
	if la.tunnelProfile == nil {
		return TunnelProfile{}, false
	}
	profile := *la.tunnelProfile
	profile.Routes = append([]string(nil), profile.Routes...)
	return profile, true
}

func (la *LigoloAgent) ClearTunnelInterface(g *TunnelGeneration) {
	la.stateMu.Lock()
	defer la.stateMu.Unlock()
	if la.tunnel == g {
		la.Interface = ""
		la.tunnelProfile = nil
	}
}

// RequestTunnelRecovery stops a generation while retaining its creation
// profile for the replacement session.
func (la *LigoloAgent) RequestTunnelRecovery() *TunnelGeneration {
	la.stateMu.Lock()
	g := la.tunnel
	if g != nil {
		g.preserveProfile = true
		g.Stop()
	}
	la.stateMu.Unlock()
	return g
}

func (la *LigoloAgent) ShouldPreserveTunnelProfile(g *TunnelGeneration) bool {
	la.stateMu.RLock()
	defer la.stateMu.RUnlock()
	return la.tunnel == g && g.preserveProfile
}

func (la *LigoloAgent) TunnelDetails() TunnelDetails {
	la.stateMu.RLock()
	defer la.stateMu.RUnlock()
	if g := la.tunnel; g != nil {
		return TunnelDetails{
			GenerationID:       g.ID,
			RequestedInterface: g.RequestedInterface,
			Interface:          g.Interface,
			Routes:             append([]string(nil), g.Routes...),
			OwnedRoutes:        append([]string(nil), g.OwnedRoutes...),
			OwnsInterface:      g.OwnsInterface,
		}
	}
	if la.tunnelProfile != nil {
		return TunnelDetails{
			RequestedInterface: la.tunnelProfile.RequestedInterface,
			Interface:          la.Interface,
			Routes:             append([]string(nil), la.tunnelProfile.Routes...),
		}
	}
	return TunnelDetails{Interface: la.Interface}
}

func (la *LigoloAgent) ActivateTunnel(g *TunnelGeneration, name string) {
	la.stateMu.Lock()
	defer la.stateMu.Unlock()
	if la.tunnel == g {
		g.Interface = name
		la.Interface = name
		la.Running = true
	}
}

func (la *LigoloAgent) MarkTunnelStopping(g *TunnelGeneration) {
	la.stateMu.Lock()
	defer la.stateMu.Unlock()
	if la.tunnel == g {
		la.Running = false
	}
}

func (la *LigoloAgent) CompleteTunnel(g *TunnelGeneration) {
	la.stateMu.Lock()
	defer la.stateMu.Unlock()
	if la.tunnel == g {
		g.Cancel()
		la.tunnel = nil
		close(g.done)
	}
}

// RequestTunnelStop captures one generation; a later start cannot receive this
// stop request. The caller can wait on Done without holding the state mutex.
func (la *LigoloAgent) RequestTunnelStop() *TunnelGeneration {
	la.stateMu.RLock()
	g := la.tunnel
	la.stateMu.RUnlock()
	if g != nil {
		g.Stop()
	}
	return g
}

func (la *LigoloAgent) GetSession() *yamux.Session {
	la.stateMu.RLock()
	defer la.stateMu.RUnlock()
	return la.Session
}

// SetSession is called under WithTunnelTransition after joining the previous
// generation. Generation callbacks always use their captured Session.
func (la *LigoloAgent) SetSession(session *yamux.Session) {
	la.stateMu.Lock()
	defer la.stateMu.Unlock()
	la.Session = session
}

func (la *LigoloAgent) TunnelRunning() bool {
	la.stateMu.RLock()
	defer la.stateMu.RUnlock()
	return la.Running
}

func (la *LigoloAgent) TunnelInterface() string {
	la.stateMu.RLock()
	defer la.stateMu.RUnlock()
	return la.Interface
}
