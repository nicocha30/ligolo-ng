package app

import (
	"context"
	"encoding/json"
	"errors"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/yamux"
	"github.com/nicocha30/ligolo-ng/cmd/proxy/config"
	"github.com/nicocha30/ligolo-ng/pkg/controller"
	"github.com/nicocha30/ligolo-ng/pkg/proxy/netstack"
)

func TestGenerationWaitsForWatchdogCleanup(t *testing.T) {
	session, _ := localApplicationSession(t)
	agent := &controller.LigoloAgent{Session: session}
	counts := &generationCounts{}
	old := newFakeGeneration(t, counts)
	old.allowReturn()
	old.allowWatchdog()
	entered, release := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(unblock)
	var lookups atomic.Int32
	deps := old.deps()
	deps.interfaceExists = func(name string) bool {
		if lookups.Add(1) > 1 {
			if name != "isolated" {
				t.Errorf("cleanup used wrong generation interface %q", name)
			}
			close(entered)
			<-release
		}
		return false // Never enter host route operations.
	}
	if err := startTunnel(agent, "isolated", deps); err != nil {
		t.Fatal(err)
	}
	waitGeneration(t, old.started)
	token := agent.RequestTunnelStop()
	waitGeneration(t, entered)
	waitGeneration(t, old.returned)
	select {
	case <-token.Done():
		t.Fatal("ownership released before watchdog cleanup finished")
	default:
	}
	next := newFakeGeneration(t, counts)
	next.allowReturn()
	next.allowWatchdog()
	constructed := make(chan struct{})
	nextDeps := next.deps()
	nextDeps.newTunnel = func(netstack.StackSettings) (tunnelRunner, error) {
		close(constructed)
		return next, nil
	}
	result := make(chan error, 1)
	go func() { result <- startTunnel(agent, "isolated", nextDeps) }()
	select {
	case <-constructed:
		t.Error("new constructor ran before old watchdog cleanup completed")
	case <-time.After(100 * time.Millisecond):
	}
	unblock()
	select {
	case err := <-result:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("start remained blocked after watchdog cleanup")
	}
	waitGeneration(t, token.Done())
	waitGeneration(t, next.started)
	waitGeneration(t, agent.RequestTunnelStop().Done())
	t.Log("new constructor waited for old watchdog callback; all owners terminated")
}

func TestGenerationStaleTokensCannotAffectReplacement(t *testing.T) {
	session, _ := localApplicationSession(t)
	agent := &controller.LigoloAgent{Session: session}
	counts := &generationCounts{}
	start := func() *controller.TunnelGeneration {
		g := newFakeGeneration(t, counts)
		g.allowReturn()
		g.allowWatchdog()
		if err := startTunnel(agent, "isolated", g.deps()); err != nil {
			t.Fatal(err)
		}
		waitGeneration(t, g.started)
		return agent.CurrentTunnel()
	}
	old := start()
	old.Stop()
	waitGeneration(t, old.Done())
	current := start()
	old.Stop()
	old.Cancel()
	agent.MarkTunnelStopping(old)
	agent.ActivateTunnel(old, "stale-interface")
	agent.CompleteTunnel(old)
	if agent.CurrentTunnel() != current || !agent.TunnelRunning() || agent.TunnelInterface() != "isolated" {
		t.Fatal("stale ownership token mutated the replacement")
	}
	if current.Context.Err() != nil {
		t.Fatal("stale cancellation reached replacement context")
	}
	select {
	case <-current.Done():
		t.Fatal("stale completion released the new owner")
	default:
	}
	current.Stop()
	waitGeneration(t, current.Done())
	if agent.CurrentTunnel() != nil {
		t.Fatal("terminated generation still referenced by agent")
	}
}

func TestGenerationStartupFailureReleasesOwnership(t *testing.T) {
	for _, stage := range []string{"config", "create", "constructor"} {
		t.Run(stage, func(t *testing.T) {
			session, _ := localApplicationSession(t)
			agent := &controller.LigoloAgent{Session: session}
			g := newFakeGeneration(t, &generationCounts{})
			g.allowReturn()
			g.allowWatchdog()
			deps := g.deps()
			want := errors.New("startup failure")
			switch stage {
			case "config":
				deps.configState = func() (map[string]config.InterfaceInfo, error) { return nil, want }
			case "create":
				deps.goos, deps.canCreate = "linux", true
				deps.create = func(string) error { return want }
			case "constructor":
				deps.newTunnel = func(netstack.StackSettings) (tunnelRunner, error) { return nil, want }
			}
			if err := startTunnel(agent, "isolated", deps); !errors.Is(err, want) {
				t.Fatalf("startup error=%v want=%v", err, want)
			}
			if agent.CurrentTunnel() != nil || agent.TunnelRunning() {
				t.Fatal("failed startup retained ownership")
			}
			if err := startTunnel(agent, "isolated", g.deps()); err != nil {
				t.Fatalf("retry after failed startup: %v", err)
			}
			waitGeneration(t, g.started)
			waitGeneration(t, agent.RequestTunnelStop().Done())
		})
	}
}

type immediatelyReturningTunnel struct{ tunnelRunner }

func (immediatelyReturningTunnel) HandleSession(*yamux.Session, context.Context) error {
	return nil
}

func TestGenerationNormalWorkerReturnStopsWatchdog(t *testing.T) {
	session, _ := localApplicationSession(t)
	agent := &controller.LigoloAgent{Session: session}
	g := newFakeGeneration(t, &generationCounts{})
	g.allowWatchdog()
	deps := g.deps()
	deps.newTunnel = func(netstack.StackSettings) (tunnelRunner, error) {
		return immediatelyReturningTunnel{g}, nil
	}
	if err := startTunnel(agent, "isolated", deps); err != nil {
		t.Fatal(err)
	}
	waitGeneration(t, g.watchDone)
	if token := agent.CurrentTunnel(); token != nil {
		waitGeneration(t, token.Done())
	}
	if agent.TunnelRunning() || agent.CurrentTunnel() != nil {
		t.Fatal("normal worker return left a watchdog/owner active")
	}
}

func TestGenerationStopDuringConstruction(t *testing.T) {
	session, _ := localApplicationSession(t)
	agent := &controller.LigoloAgent{Session: session}
	g := newFakeGeneration(t, &generationCounts{})
	g.allowReturn()
	g.allowWatchdog()
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	t.Cleanup(unblock)
	deps := g.deps()
	deps.newTunnel = func(netstack.StackSettings) (tunnelRunner, error) {
		close(entered)
		<-release
		return g, nil
	}
	result := make(chan error, 1)
	go func() { result <- startTunnel(agent, "isolated", deps) }()
	waitGeneration(t, entered)
	token := agent.RequestTunnelStop()
	if token == nil || agent.RequestTunnelStop() != token {
		t.Fatal("startup did not reserve an idempotently stoppable generation")
	}
	unblock()
	select {
	case err := <-result:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("constructor did not return")
	}
	waitGeneration(t, token.Done())
	if agent.CurrentTunnel() != nil || agent.TunnelRunning() {
		t.Fatal("stop during construction retained ownership")
	}
}

func TestGenerationReplacementJoinsBeforeSessionUpdate(t *testing.T) {
	session, _ := localApplicationSession(t)
	replacement, _ := localApplicationSession(t)
	agent := &controller.LigoloAgent{Session: session}
	counts := &generationCounts{}
	old := newFakeGeneration(t, counts)
	old.allowWatchdog() // Deliberately keep worker cleanup blocked.
	if err := startTunnel(agent, "isolated", old.deps()); err != nil {
		t.Fatal(err)
	}
	waitGeneration(t, old.started)
	token := agent.CurrentTunnel()
	next := newFakeGeneration(t, counts)
	next.allowReturn()
	next.allowWatchdog()
	callback := make(chan struct{})
	result := make(chan error, 1)
	go func() {
		result <- replaceTunnelSession(agent, replacement, func(name string) error {
			close(callback)
			return startTunnelLocked(agent, name, next.deps())
		})
	}()
	waitGeneration(t, old.cancelled)
	waitGeneration(t, old.watchDone)
	if agent.GetSession() != session {
		t.Error("session replaced before old worker cleanup completed")
	}
	select {
	case <-callback:
		t.Error("restore callback ran before old worker cleanup completed")
	default:
	}
	old.allowReturn()
	select {
	case err := <-result:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("replacement deadlocked after old worker cleanup")
	}
	waitGeneration(t, token.Done())
	waitGeneration(t, next.started)
	if agent.GetSession() != replacement {
		t.Error("replacement session was not published")
	}
	waitGeneration(t, agent.RequestTunnelStop().Done())
}

func TestGenerationRepeatedSessionReplacement(t *testing.T) {
	before := runtime.NumGoroutine()
	session, closePair := localApplicationSession(t)
	agent := &controller.LigoloAgent{Session: session}
	counts := &generationCounts{}
	newWorker := func() *fakeTunnelGeneration {
		g := newFakeGeneration(t, counts)
		g.allowReturn()
		g.allowWatchdog()
		return g
	}
	first := newWorker()
	if err := startTunnel(agent, "isolated", first.deps()); err != nil {
		t.Fatal(err)
	}
	waitGeneration(t, first.started)
	stopReads, readsDone := make(chan struct{}), make(chan struct{})
	var snapshots atomic.Int32
	go func() {
		defer close(readsDone)
		for {
			select {
			case <-stopReads:
				return
			default:
				agent.GetSession()
				agent.TunnelInterface()
				agent.TunnelRunning()
				if _, err := json.Marshal(agent); err != nil {
					t.Error(err)
					return
				}
				snapshots.Add(1)
				runtime.Gosched()
			}
		}
	}()
	var stopOnce sync.Once
	stopReader := func() { stopOnce.Do(func() { close(stopReads) }); waitGeneration(t, readsDone) }
	t.Cleanup(stopReader)
	for i := 0; i < 100; i++ {
		previous := agent.CurrentTunnel()
		nextSession, closeNext := localApplicationSession(t)
		next := newWorker()
		err := replaceTunnelSession(agent, nextSession, func(name string) error {
			select {
			case <-previous.Done():
			default:
				t.Error("replacement callback began before previous completion")
			}
			return startTunnelLocked(agent, name, next.deps())
		})
		if err != nil {
			t.Fatal(err)
		}
		closePair()
		closePair = closeNext
		waitGeneration(t, next.started)
		if agent.CurrentTunnel().Session != nextSession {
			t.Fatal("generation captured a stale session")
		}
	}
	stopReader()
	waitGeneration(t, agent.RequestTunnelStop().Done())
	closePair()
	deadline := time.Now().Add(time.Second)
	for runtime.NumGoroutine() > before && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	after := runtime.NumGoroutine()
	t.Logf("replacements=100 generations=%d returned=%d active workers=%d watchdogs=%d peaks=%d/%d goroutines=%d->%d concurrent snapshots=%d",
		counts.started.Load(), counts.returned.Load(), counts.workers.Load(), counts.watchdogs.Load(),
		counts.maxWorkers.Load(), counts.maxWatchdogs.Load(), before, after, snapshots.Load())
	if counts.started.Load() != 101 || counts.returned.Load() != 101 || counts.workers.Load() != 0 ||
		counts.watchdogs.Load() != 0 || counts.maxWorkers.Load() != 1 || counts.maxWatchdogs.Load() != 1 ||
		agent.CurrentTunnel() != nil || agent.TunnelRunning() || after > before {
		t.Fatal("generation replacement leaked resources, retained ownership, or overlapped tasks")
	}
}
