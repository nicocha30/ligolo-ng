package app

import (
	"context"
	"errors"
	"net"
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

type generationCounts struct {
	workers, watchdogs, maxWorkers, maxWatchdogs atomic.Int32
	started, returned                            atomic.Int32
}

func recordPeak(peak *atomic.Int32, value int32) {
	for old := peak.Load(); value > old; old = peak.Load() {
		if peak.CompareAndSwap(old, value) {
			return
		}
	}
}

func waitGeneration(t *testing.T, ch <-chan struct{}) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(time.Second):
		t.Fatal("application generation did not reach synchronization point")
	}
}

// All blocking boundaries are explicit. No kernel devices, routes, addresses,
// TCP listeners, or mutable global dependency replacements are used.
type fakeTunnelGeneration struct {
	counts                                      *generationCounts
	started, cancelled, release, returned, fail chan struct{}
	watchEntered, watchRelease, watchDone       chan struct{}
	releaseOnce, failOnce, watchOnce            sync.Once
}

func newFakeGeneration(t *testing.T, counts *generationCounts) *fakeTunnelGeneration {
	t.Helper()
	g := &fakeTunnelGeneration{
		counts: counts, started: make(chan struct{}), cancelled: make(chan struct{}),
		release: make(chan struct{}), returned: make(chan struct{}), fail: make(chan struct{}),
		watchEntered: make(chan struct{}), watchRelease: make(chan struct{}), watchDone: make(chan struct{}),
	}
	t.Cleanup(func() {
		g.allowWatchdog()
		g.allowReturn()
		g.readFailure()
		// Only join workers that were started; rejected starts own no worker.
		select {
		case <-g.started:
			waitGeneration(t, g.returned)
			waitGeneration(t, g.watchDone)
		default:
		}
	})
	return g
}

func (g *fakeTunnelGeneration) Name() (string, error) { return "isolated", nil }
func (g *fakeTunnelGeneration) allowReturn() {
	g.releaseOnce.Do(func() { close(g.release) })
}
func (g *fakeTunnelGeneration) readFailure() {
	g.failOnce.Do(func() { close(g.fail) })
}
func (g *fakeTunnelGeneration) allowWatchdog() {
	g.watchOnce.Do(func() { close(g.watchRelease) })
}
func (g *fakeTunnelGeneration) HandleSession(_ *yamux.Session, ctx context.Context) error {
	recordPeak(&g.counts.maxWorkers, g.counts.workers.Add(1))
	g.counts.started.Add(1)
	defer func() {
		g.counts.workers.Add(-1)
		g.counts.returned.Add(1)
		close(g.returned)
	}()
	close(g.started)
	select {
	case <-ctx.Done():
		close(g.cancelled)
		<-g.release // Model device/stack cleanup that has not finished yet.
		return nil
	case <-g.fail:
		<-g.release
		return errors.New("isolated read failure")
	}
}

func (g *fakeTunnelGeneration) deps() tunnelStartDeps {
	return tunnelStartDeps{
		goos: "darwin", canCreate: false,
		configState: func() (map[string]config.InterfaceInfo, error) {
			return map[string]config.InterfaceInfo{"isolated": {}}, nil
		},
		interfaceExists: func(string) bool { return false },
		create:          func(string) error { return errors.New("unexpected standalone creation") },
		newTunnel:       func(netstack.StackSettings) (tunnelRunner, error) { return g, nil },
		watchdog: func(run func()) {
			recordPeak(&g.counts.maxWatchdogs, g.counts.watchdogs.Add(1))
			close(g.watchEntered)
			<-g.watchRelease
			run()
			g.counts.watchdogs.Add(-1)
			close(g.watchDone)
		},
	}
}

func localApplicationSession(t *testing.T) (*yamux.Session, func()) {
	t.Helper()
	a, b := net.Pipe()
	cfg := yamux.DefaultConfig()
	cfg.EnableKeepAlive = false
	client, err := yamux.Client(a, cfg)
	if err != nil {
		a.Close()
		b.Close()
		t.Fatal(err)
	}
	server, err := yamux.Server(b, cfg)
	if err != nil {
		client.Close()
		b.Close()
		t.Fatal(err)
	}
	closePair := func() { client.Close(); server.Close() }
	t.Cleanup(closePair)
	return client, closePair
}

func TestApplicationWatchdogCancellation(t *testing.T) {
	for _, cause := range []string{"stop", "session-close", "read-error"} {
		t.Run(cause, func(t *testing.T) {
			session, closePair := localApplicationSession(t)
			agent := &controller.LigoloAgent{Session: session, CloseChan: make(chan bool)}
			counts := &generationCounts{}
			g := newFakeGeneration(t, counts)
			g.allowWatchdog()
			g.allowReturn()
			if err := startTunnel(agent, "isolated", g.deps()); err != nil {
				t.Fatal(err)
			}
			waitGeneration(t, g.started)
			waitGeneration(t, g.watchEntered)
			switch cause {
			case "stop":
				select {
				case agent.CloseChan <- true:
				case <-time.After(time.Second):
					t.Fatal("watchdog did not accept stop")
				}
			case "session-close":
				closePair()
			case "read-error":
				g.readFailure()
			}
			waitGeneration(t, g.returned)
			waitGeneration(t, g.watchDone)
			if agent.Running || counts.workers.Load() != 0 || counts.watchdogs.Load() != 0 {
				t.Fatal("generation remained active after cancellation")
			}
		})
	}
}

func TestApplicationRepeatedGenerations(t *testing.T) {
	session, _ := localApplicationSession(t)
	agent := &controller.LigoloAgent{Session: session, CloseChan: make(chan bool)}
	counts := &generationCounts{}
	before := runtime.NumGoroutine()
	for i := 0; i < 100; i++ {
		g := newFakeGeneration(t, counts)
		g.allowWatchdog()
		g.allowReturn()
		if err := startTunnel(agent, "isolated", g.deps()); err != nil {
			t.Fatal(err)
		}
		waitGeneration(t, g.started)
		waitGeneration(t, g.watchEntered)
		g.readFailure()
		waitGeneration(t, g.returned)
		waitGeneration(t, g.watchDone)
	}
	deadline := time.Now().Add(time.Second)
	for runtime.NumGoroutine() > before && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	after := runtime.NumGoroutine()
	t.Logf("generations=100 workers started=%d returned=%d active=%d watchdogs active=%d peaks workers=%d watchdogs=%d goroutines=%d->%d",
		counts.started.Load(), counts.returned.Load(), counts.workers.Load(), counts.watchdogs.Load(),
		counts.maxWorkers.Load(), counts.maxWatchdogs.Load(), before, after)
	if counts.started.Load() != 100 || counts.returned.Load() != 100 ||
		counts.workers.Load() != 0 || counts.watchdogs.Load() != 0 ||
		counts.maxWorkers.Load() != 1 || counts.maxWatchdogs.Load() != 1 || after > before {
		t.Fatal("serialized application generations did not return to baseline")
	}
}

// These assertions expose unresolved ownership defects. Keep failures visible;
// the Darwin creation correction does not claim to serialize generations.
func TestApplicationGenerationShutdownOrdering(t *testing.T) {
	session, _ := localApplicationSession(t)
	agent := &controller.LigoloAgent{Session: session, CloseChan: make(chan bool)}
	counts := &generationCounts{}
	old := newFakeGeneration(t, counts)
	old.allowWatchdog()
	if err := startTunnel(agent, "isolated", old.deps()); err != nil {
		t.Fatal(err)
	}
	waitGeneration(t, old.started)
	select {
	case agent.CloseChan <- true:
	case <-time.After(time.Second):
		t.Fatal("old watchdog did not accept stop")
	}
	waitGeneration(t, old.cancelled)
	waitGeneration(t, old.watchDone)
	if agent.Running {
		t.Fatal("stop did not clear Running")
	}
	next := newFakeGeneration(t, counts)
	next.allowWatchdog()
	next.allowReturn()
	result := make(chan error, 1)
	go func() { result <- startTunnel(agent, "isolated", next.deps()) }()
	var err error
	completed := false
	select {
	case err = <-result:
		completed = true
		if err == nil {
			waitGeneration(t, next.started)
			t.Logf("old cleanup deliberately blocked; new start accepted; active workers=%d", counts.workers.Load())
			t.Error("replacement started before previous session worker terminated")
		}
	case <-time.After(100 * time.Millisecond):
		// A correct owner may wait for old cleanup instead of rejecting start.
		select {
		case <-next.started:
			t.Error("replacement worker started while previous cleanup was blocked")
		default:
		}
	}
	old.allowReturn()
	waitGeneration(t, old.returned)
	if !completed {
		select {
		case err = <-result:
		case <-time.After(time.Second):
			t.Fatal("replacement start did not finish after old cleanup")
		}
	}
	if err == nil {
		waitGeneration(t, next.started)
		waitGeneration(t, next.watchEntered)
	} else if !errors.Is(err, ErrAlreadyRunning) {
		t.Fatalf("unexpected replacement error: %v", err)
	}
}

func TestApplicationWatchdogSessionOwnership(t *testing.T) {
	oldSession, closeOld := localApplicationSession(t)
	newSession, closeNew := localApplicationSession(t)
	agent := &controller.LigoloAgent{Session: oldSession, CloseChan: make(chan bool)}
	g := newFakeGeneration(t, &generationCounts{})
	g.allowReturn()
	if err := startTunnel(agent, "isolated", g.deps()); err != nil {
		t.Fatal(err)
	}
	waitGeneration(t, g.started)
	waitGeneration(t, g.watchEntered)
	// Delay only watchdog scheduling. Session replacement happens before its
	// first select, reproducing the ordering allowed by RegisterAgent.
	agent.Session = newSession
	closeOld()
	g.allowWatchdog()
	select {
	case <-g.watchDone:
	case <-time.After(100 * time.Millisecond):
		t.Error("old watchdog ignored old session close after agent.Session replacement")
	}
	closeNew() // Positive control: the incorrectly observed session releases it.
	waitGeneration(t, g.watchDone)
	waitGeneration(t, g.returned)
}

func TestApplicationConcurrentGenerationOwnership(t *testing.T) {
	session, _ := localApplicationSession(t)
	agent := &controller.LigoloAgent{Session: session, CloseChan: make(chan bool)}
	counts := &generationCounts{}
	first, second := newFakeGeneration(t, counts), newFakeGeneration(t, counts)
	begin := make(chan struct{})
	type startResult struct {
		g   *fakeTunnelGeneration
		err error
	}
	results := make(chan startResult, 2)
	for _, g := range []*fakeTunnelGeneration{first, second} {
		go func() {
			<-begin
			results <- startResult{g, startTunnel(agent, "isolated", g.deps())}
		}()
	}
	close(begin)
	var accepted []*fakeTunnelGeneration
	for i := 0; i < 2; i++ {
		select {
		case result := <-results:
			if result.err == nil {
				accepted = append(accepted, result.g)
			} else if !errors.Is(result.err, ErrAlreadyRunning) {
				t.Errorf("unexpected concurrent start error: %v", result.err)
			}
		case <-time.After(time.Second):
			t.Fatal("concurrent start did not return")
		}
	}
	for _, g := range accepted {
		waitGeneration(t, g.started)
		waitGeneration(t, g.watchEntered)
	}
	t.Logf("same-agent concurrent starts: workers=%d watchdogs=%d", counts.workers.Load(), counts.watchdogs.Load())
	if len(accepted) != 1 || counts.workers.Load() != 1 || counts.watchdogs.Load() != 1 {
		t.Error("same agent has overlapping tunnel workers/watchdogs")
	}
	// Clean up one at a time so shutdown races do not obscure startup races.
	for _, g := range accepted {
		g.allowWatchdog()
		g.allowReturn()
		g.readFailure()
		waitGeneration(t, g.returned)
		waitGeneration(t, g.watchDone)
	}
}
