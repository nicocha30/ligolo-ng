package app

import (
	"errors"
	"testing"
)

func TestRestoreTunnelPlatformLifecycle(t *testing.T) {
	for _, canCreate := range []bool{false, true} {
		created, started := 0, 0
		for i := 0; i < 100; i++ {
			err := restoreTunnel("fake", canCreate, func(string) error {
				created++
				if !canCreate {
					return errors.New("tun should be created when starting tunnel")
				}
				return nil
			}, func(string) error { started++; return nil })
			if err != nil {
				t.Fatalf("canCreate=%v cycle=%d: %v", canCreate, i, err)
			}
		}
		want := 0
		if canCreate {
			want = 100
		}
		if created != want || started != 100 {
			t.Fatalf("created=%d started=%d", created, started)
		}
		t.Logf("canCreate=%v cycles=100 create calls=%d start calls=%d", canCreate, created, started)
	}
}

func TestRestoreTunnelPreservesErrors(t *testing.T) {
	want := errors.New("device failure")
	started := false
	if err := restoreTunnel("fake", true, func(string) error { return want }, func(string) error { started = true; return nil }); !errors.Is(err, want) || started {
		t.Fatal("create error was not preserved")
	}
	if err := restoreTunnel("fake", true, func(string) error { return nil }, func(string) error { return want }); !errors.Is(err, want) {
		t.Fatal("start error was not preserved")
	}
}
