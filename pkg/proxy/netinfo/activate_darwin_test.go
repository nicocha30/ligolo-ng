//go:build darwin

package netinfo

import (
	"errors"
	"net"
	"reflect"
	"testing"
)

func TestActivateInterfaceConfiguresPointToPointBeforeVerifyingUp(t *testing.T) {
	lookups := 0
	var command []string
	err := activateInterface("utun37", true, func(args ...string) ([]byte, error) {
		command = append([]string(nil), args...)
		return nil, nil
	}, func(name string) (*net.Interface, error) {
		lookups++
		if name != "utun37" {
			t.Fatalf("lookup name=%q", name)
		}
		flags := net.Flags(0)
		if lookups == 2 {
			flags = net.FlagUp
		}
		return &net.Interface{Name: name, Flags: flags}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(command, []string{"utun37", "inet", darwinTunPointToPointAddress, darwinTunPointToPointAddress, "up"}) {
		t.Fatalf("ifconfig arguments=%v", command)
	}
	if lookups != 2 {
		t.Fatalf("interface state checked %d times, want before and after activation", lookups)
	}
}

func TestActivateInterfaceReportsPrivilegeFailure(t *testing.T) {
	want := errors.New("operation not permitted")
	err := activateInterface("utun37", true, func(...string) ([]byte, error) {
		return []byte("permission denied"), want
	}, func(name string) (*net.Interface, error) {
		return &net.Interface{Name: name}, nil
	})
	if err == nil || !errors.Is(err, want) {
		t.Fatalf("activation error=%v, want wrapped privilege failure", err)
	}
}

func TestActivateInterfaceRejectsInterfaceThatRemainsDown(t *testing.T) {
	err := activateInterface("utun37", true, func(...string) ([]byte, error) { return nil, nil }, func(name string) (*net.Interface, error) {
		return &net.Interface{Name: name}, nil
	})
	if err == nil {
		t.Fatal("expected down-state verification failure")
	}
}

func TestManualInterfaceActivationDoesNotReplaceAddressConfiguration(t *testing.T) {
	var command []string
	err := activateInterface("utun37", false, func(args ...string) ([]byte, error) {
		command = append([]string(nil), args...)
		return nil, nil
	}, func(name string) (*net.Interface, error) {
		return &net.Interface{Name: name, Flags: net.FlagUp}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(command, []string{"utun37", "up"}) {
		t.Fatalf("manual activation changed address configuration: %v", command)
	}
}
