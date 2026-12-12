package controller

import (
	"context"
	"sync"

	"github.com/hashicorp/yamux"
)

// TunnelGeneration is an ownership token. Session and StopRequests are captured
// when reserved and must not be changed. Only its owner completes the token,
// after joining every task it launched.
type TunnelGeneration struct {
	Session      *yamux.Session
	StopRequests <-chan bool
	Context      context.Context
	cancel       context.CancelFunc
	done         chan struct{}
	stop         chan struct{}
	stopOnce     sync.Once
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
		Session: la.Session, StopRequests: la.CloseChan,
		Context: ctx, cancel: cancel, done: make(chan struct{}), stop: make(chan struct{}),
	}
	la.tunnel = g
	return g
}

func (la *LigoloAgent) ActivateTunnel(g *TunnelGeneration, name string) {
	la.stateMu.Lock()
	defer la.stateMu.Unlock()
	if la.tunnel == g {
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
