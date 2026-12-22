//go:build !linux

package tun

import (
	"errors"
	"net"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/yamux"
	"github.com/nicocha30/gvisor-ligolo/pkg/tcpip"
	"github.com/nicocha30/gvisor-ligolo/pkg/tcpip/stack"
	wgtun "golang.zx2c4.com/wireguard/tun"
)

type fakeDevice struct {
	entered chan struct{}
	result  chan error
	packets chan []byte
	closed  chan struct{}
	release chan struct{}
	once    sync.Once
	reads   atomic.Int32
	active  atomic.Int32
	closes  atomic.Int32
}

func newFakeDevice() *fakeDevice {
	return &fakeDevice{entered: make(chan struct{}, 8), result: make(chan error, 1), packets: make(chan []byte, 1), closed: make(chan struct{}), release: make(chan struct{})}
}
func (d *fakeDevice) Read(buf []byte, offset int) (int, error) {
	d.reads.Add(1)
	d.active.Add(1)
	defer d.active.Add(-1)
	d.entered <- struct{}{}
	select {
	case packet := <-d.packets:
		return copy(buf[offset:], packet), nil
	case err := <-d.result:
		return 0, err
	case <-d.closed:
		<-d.release
		return 0, net.ErrClosed
	}
}
func (d *fakeDevice) Close() error {
	d.once.Do(func() { d.closes.Add(1); close(d.closed) })
	return nil
}
func (*fakeDevice) Write(b []byte, o int) (int, error) { return len(b) - o, nil }
func (*fakeDevice) File() *os.File                     { return nil }
func (*fakeDevice) Flush() error                       { return nil }
func (*fakeDevice) MTU() (int, error)                  { return 1500, nil }
func (*fakeDevice) Name() (string, error)              { return "fake", nil }
func (*fakeDevice) Events() chan wgtun.Event           { return nil }

type fakeDispatcher struct{ delivered atomic.Int32 }

func (d *fakeDispatcher) DeliverNetworkPacket(tcpip.NetworkProtocolNumber, stack.PacketBufferPtr) {
	d.delivered.Add(1)
}
func (*fakeDispatcher) DeliverLinkPacket(tcpip.NetworkProtocolNumber, stack.PacketBufferPtr) {}
func await(t *testing.T, c <-chan struct{}) {
	t.Helper()
	select {
	case <-c:
	case <-time.After(time.Second):
		t.Fatal("worker did not reach synchronization point")
	}
}
func TestAttachNilDoesNotStartReader(t *testing.T) {
	d := newFakeDevice()
	defer d.Close()
	defer close(d.release)
	ep := NewRWEndpoint(d, 1500)
	ep.Attach(nil)
	select {
	case <-d.entered:
		t.Fatal("Attach(nil) started a device reader")
	case <-time.After(30 * time.Millisecond):
	}
}
func TestWaitJoinsReader(t *testing.T) {
	d := newFakeDevice()
	ep := NewRWEndpoint(d, 1500)
	ep.Attach(&fakeDispatcher{})
	await(t, d.entered)
	defer ep.Wait()
	defer close(d.release)
	defer d.Close()
	done := make(chan struct{})
	go func() { ep.Wait(); close(done) }()
	select {
	case <-done:
		t.Fatal("Wait returned while device Read is still blocked")
	case <-time.After(30 * time.Millisecond):
	}
	d.Close()
	select {
	case <-done:
		t.Fatal("Wait returned before Read completed")
	case <-time.After(30 * time.Millisecond):
	}
}
func TestReadErrorPropagation(t *testing.T) {
	d := newFakeDevice()
	defer d.Close()
	defer close(d.release)
	ep := NewRWEndpoint(d, 1500)
	source, ok := any(ep).(interface{ Errors() <-chan error })
	if !ok {
		t.Fatal("endpoint has no read-error notification")
	}
	ep.Attach(&fakeDispatcher{})
	await(t, d.entered)
	want := errors.New("simulated TUN read failure")
	d.result <- want
	select {
	case got := <-source.Errors():
		if !errors.Is(got, want) {
			t.Fatalf("error = %v", got)
		}
	case <-time.After(time.Second):
		t.Fatal("read failure was not propagated")
	}
	ep.Wait()
}

func TestDetachStopsPacketDelivery(t *testing.T) {
	d := newFakeDevice()
	ep := NewRWEndpoint(d, 1500)
	dispatcher := &fakeDispatcher{}
	defer ep.Wait()
	defer close(d.release)
	defer d.Close()
	ep.Attach(dispatcher)
	await(t, d.entered)
	packet := make([]byte, 20)
	packet[0] = 0x45
	d.packets <- packet
	await(t, d.entered)
	if got := dispatcher.delivered.Load(); got != 1 {
		t.Fatalf("attached deliveries=%d", got)
	}
	ep.Attach(nil)
	d.packets <- packet
	await(t, d.entered)
	if got := dispatcher.delivered.Load(); got != 1 {
		t.Fatalf("detached endpoint delivered packet: %d", got)
	}
}
func TestRepeatedFakeTunnelRecovery(t *testing.T) {
	before := runtime.NumGoroutine()
	var reads, closes, active int32
	for i := 0; i < 100; i++ {
		a, b := net.Pipe()
		cfg := yamux.DefaultConfig()
		cfg.EnableKeepAlive = false
		client, err := yamux.Client(a, cfg)
		if err != nil {
			t.Fatal(err)
		}
		server, err := yamux.Server(b, cfg)
		if err != nil {
			t.Fatal(err)
		}
		d := newFakeDevice()
		ep := NewRWEndpoint(d, 1500)
		ns := stack.New(stack.Options{})
		if err := ns.CreateNIC(1, ep); err != nil {
			t.Fatal(err)
		}
		await(t, d.entered)
		// Transport loss followed by disposal and a fresh device next cycle.
		client.Close()
		server.Close()
		d.Close()
		close(d.release)
		ns.Destroy()
		ep.Wait()
		deadline := time.Now().Add(time.Second)
		for d.active.Load() != 0 && time.Now().Before(deadline) {
			runtime.Gosched()
		}
		reads += d.reads.Load()
		closes += d.closes.Load()
		active += d.active.Load()
	}
	deadline := time.Now().Add(time.Second)
	for runtime.NumGoroutine() > before && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	after := runtime.NumGoroutine()
	t.Logf("cycles=100 goroutines before=%d after=%d fake devices created=100 closed=%d reader starts=%d active readers=%d", before, after, closes, reads, active)
	if after > before || active != 0 {
		t.Fatalf("workers did not return to baseline")
	}
	if closes != 100 || reads != 100 {
		t.Fatalf("expected one reader and one close per device: reads=%d closes=%d", reads, closes)
	}
}
