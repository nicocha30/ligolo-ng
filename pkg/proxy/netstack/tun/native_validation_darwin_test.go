package tun

import (
	"bytes"
	"errors"
	"net"
	"os"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nicocha30/gvisor-ligolo/pkg/buffer"
	"github.com/nicocha30/gvisor-ligolo/pkg/tcpip"
	"github.com/nicocha30/gvisor-ligolo/pkg/tcpip/stack"
	"golang.org/x/sys/unix"
	wgtun "golang.zx2c4.com/wireguard/tun"
)

type observedDevice struct {
	wgtun.Device
	entered chan struct{}
	active  atomic.Int32
}

func (d *observedDevice) Read(b []byte, o int) (int, error) {
	d.active.Add(1)
	defer d.active.Add(-1)
	select {
	case d.entered <- struct{}{}:
	default:
	}
	return d.Device.Read(b, o)
}
func fdCount(t *testing.T) int {
	t.Helper()
	entries, err := os.ReadDir("/dev/fd")
	if err != nil {
		t.Fatal(err)
	}
	return len(entries)
}
func settle(t *testing.T, g, f int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if runtime.NumGoroutine() <= g && fdCount(t) <= f {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Errorf("resources not reclaimed: goroutines=%d baseline=%d fds=%d baseline=%d", runtime.NumGoroutine(), g, fdCount(t), f)
}

// Opt-in: creates only a fresh kernel-selected utun, never assigns addresses
// or routes, and closes only the descriptor it owns. Run only with approval.
func TestNativeUTunLifecycle(t *testing.T) {
	if os.Getenv("LIGOLO_NATIVE_UTUN_VALIDATION") != "1" {
		t.Skip("requires explicit approval for temporary utun creation")
	}
	if os.Geteuid() != 0 {
		t.Fatal("native utun lifecycle requires root")
	}
	t.Setenv("WG_TUN_NAME_FILE", "")
	existing, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	protected := map[string]bool{}
	for _, iface := range existing {
		protected[iface.Name] = true
	}
	// Warm up Go's poller/timers before resource accounting.
	a, b, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	a.SetReadDeadline(time.Now())
	a.Read(make([]byte, 1))
	a.Close()
	b.Close()
	g, f := runtime.NumGoroutine(), fdCount(t)
	created, closed := 0, 0
	for i := 0; i < 100; i++ {
		raw, err := wgtun.CreateTUN("utun", 1500)
		if err != nil {
			t.Fatalf("generation %d create: %v", i, err)
		}
		created++
		name, err := raw.Name()
		if err != nil {
			raw.Close()
			t.Fatal(err)
		}
		if protected[name] {
			raw.Close()
			t.Fatalf("allocated protected interface %s", name)
		}
		d := &observedDevice{Device: raw, entered: make(chan struct{}, 1)}
		ep := NewRWEndpoint(d, 1500)
		ep.Attach(&fakeDispatcher{})
		await(t, d.entered)
		t.Logf("generation=%d event=created name=%s goroutines=%d fds=%d", i, name, runtime.NumGoroutine(), fdCount(t))
		ep.Attach(nil)
		start := time.Now()
		if err := raw.Close(); err != nil {
			t.Fatal(err)
		}
		closed++
		done := make(chan struct{})
		go func() { ep.Wait(); close(done) }()
		await(t, done)
		select {
		case err := <-ep.Errors():
			if err == nil {
				t.Error("nil read termination error")
			}
			t.Logf("generation=%d event=reader-exited error=%v elapsed=%s", i, err, time.Since(start))
		default:
			t.Error("missing read termination error")
		}
		if d.active.Load() != 0 {
			t.Fatal("previous reader remains active")
		}
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if _, err := net.InterfaceByName(name); err != nil {
				break
			}
			time.Sleep(time.Millisecond)
		}
		if _, err := net.InterfaceByName(name); err == nil {
			t.Fatalf("owned interface %s remains after close; no next generation started", name)
		}
		settle(t, g, f)
		if t.Failed() {
			break
		}
		t.Logf("generation=%d event=terminated-before-next goroutines=%d fds=%d", i, runtime.NumGoroutine(), fdCount(t))
	}
	t.Logf("native generations created=%d closed=%d goroutines=%d->%d fds=%d->%d", created, closed, g, runtime.NumGoroutine(), f, fdCount(t))
	if created != 100 || closed != 100 {
		t.Error("100 generations not completed")
	}
	for name := range protected {
		if _, err := net.InterfaceByName(name); err != nil {
			t.Errorf("pre-existing interface %s disappeared: %v", name, err)
		}
	}
}

type socketDevice struct {
	*fakeDevice
	file *os.File
}

func (d *socketDevice) Read(b []byte, o int) (int, error) {
	n, err := d.file.Read(b[o-4:])
	if n < 4 {
		return 0, err
	}
	return n - 4, err
}
func (d *socketDevice) Write(b []byte, o int) (int, error) { return d.file.Write(b[o-4:]) }
func (d *socketDevice) Close() error                       { return d.file.Close() }
func (d *socketDevice) File() *os.File                     { return d.file }

type captureDispatcher struct{ packets chan []byte }

func (d *captureDispatcher) DeliverNetworkPacket(_ tcpip.NetworkProtocolNumber, p stack.PacketBufferPtr) {
	v, _ := p.Data().PullUp(20)
	d.packets <- append([]byte(nil), v...)
}
func (*captureDispatcher) DeliverLinkPacket(tcpip.NetworkProtocolNumber, stack.PacketBufferPtr) {}

func TestNativeSocketPairForwardingAndClose(t *testing.T) {
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, fd := range pair {
		if err := unix.SetNonblock(fd, true); err != nil {
			unix.Close(pair[0])
			unix.Close(pair[1])
			t.Fatal(err)
		}
	}
	file, peer := os.NewFile(uintptr(pair[0]), "device"), os.NewFile(uintptr(pair[1]), "peer")
	defer file.Close()
	defer peer.Close()
	peer.SetDeadline(time.Now().Add(time.Second))
	raw := &socketDevice{fakeDevice: newFakeDevice(), file: file}
	d := &observedDevice{Device: raw, entered: make(chan struct{}, 1)}
	ep := NewRWEndpoint(d, 1500)
	dispatcher := &captureDispatcher{packets: make(chan []byte, 1)}
	ep.Attach(dispatcher)
	await(t, d.entered)
	packet := make([]byte, 20)
	packet[0] = 0x45
	if _, err := peer.Write(append(make([]byte, 4), packet...)); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-dispatcher.packets:
		if !bytes.Equal(got, packet) {
			t.Fatal("inbound mismatch")
		}
	case <-time.After(time.Second):
		t.Fatal("inbound forwarding blocked")
	}
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(packet)})
	defer pkt.DecRef()
	if err := ep.WritePacket(pkt); err != nil {
		t.Fatal(err)
	}
	out := make([]byte, 24)
	n, err := peer.Read(out)
	if err != nil || n != 24 || !bytes.Equal(out[4:], packet) {
		t.Fatalf("outbound n=%d err=%v bytes=%x", n, err, out)
	}
	ep.Attach(nil)
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { ep.Wait(); close(done) }()
	await(t, done)
	if err := <-ep.Errors(); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("termination error %v", err)
	}
	if d.active.Load() != 0 {
		t.Fatal("native reader remains active")
	}
	t.Log("native AF_UNIX datagrams forwarded both directions; Close unblocked Read; Wait joined reader")
}
