package relay

import (
	"net"
	"sync"
	"testing"
	"time"
)

// Model a packet Read that observes Close but has not finished unwinding yet.
// Embedded net.Conn is unused: this test opens no sockets or network interfaces.
type delayedPacketRead struct {
	net.Conn
	entered, closed, release, exited chan struct{}
	once                             sync.Once
}

func (c *delayedPacketRead) Read([]byte) (int, error) {
	close(c.entered)
	<-c.closed
	<-c.release
	close(c.exited)
	return 0, net.ErrClosed
}
func (c *delayedPacketRead) Write(b []byte) (int, error) { return len(b), nil }
func (c *delayedPacketRead) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}

func TestFramedPacketRelayJoinsBothDirections(t *testing.T) {
	tunnel, peer := net.Pipe()
	defer tunnel.Close()
	defer peer.Close()
	packet := &delayedPacketRead{
		entered: make(chan struct{}), closed: make(chan struct{}),
		release: make(chan struct{}), exited: make(chan struct{}),
	}
	done := make(chan error, 1)
	go func() { done <- StartFramedPacketRelay(tunnel, packet, nil, nil) }()
	wait := func(ch <-chan struct{}) {
		t.Helper()
		select {
		case <-ch:
		case <-time.After(time.Second):
			t.Fatal("relay did not reach synchronization point")
		}
	}
	var release sync.Once
	unblock := func() { release.Do(func() { close(packet.release) }) }
	defer unblock()
	defer packet.Close()
	wait(packet.entered)
	peer.Close() // Tunnel reader exits; the packet reader remains in cleanup.
	wait(packet.closed)
	returned := false
	select {
	case <-done:
		returned = true
		t.Error("relay returned while packet reader was still active")
	case <-time.After(30 * time.Millisecond):
	}
	unblock()
	wait(packet.exited)
	if !returned {
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("relay did not finish after both readers exited")
		}
	}
}
