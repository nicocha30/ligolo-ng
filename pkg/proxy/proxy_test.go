package proxy

import (
	"context"
	"errors"
	"github.com/nicocha30/ligolo-ng/pkg/proxy/netstack"
	"testing"
	"time"
)

func TestSessionReturnsReadError(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pool := netstack.NewConnPool(1)
	defer pool.Close()
	failures := make(chan error, 1)
	want := errors.New("fake TUN read failure")
	failures <- want
	done := make(chan error, 1)
	go func() {
		done <- handleSession(ctx, &pool, failures, func(netstack.TunConn) { t.Error("unexpected packet") })
	}()
	select {
	case got := <-done:
		if !errors.Is(got, want) {
			t.Fatalf("got %v", got)
		}
	case <-time.After(100 * time.Millisecond):
		cancel()
		<-done
		t.Fatal("session ignored TUN read failure")
	}
}
