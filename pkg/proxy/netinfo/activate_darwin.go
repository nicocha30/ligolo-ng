//go:build darwin

package netinfo

import (
	"fmt"
	"net"
	"os/exec"
)

type ifconfigRunner func(...string) ([]byte, error)

func runIfconfig(args ...string) ([]byte, error) {
	return exec.Command("ifconfig", args...).CombinedOutput()
}

func activateInterface(name string, run ifconfigRunner, lookup func(string) (*net.Interface, error)) error {
	iface, err := lookup(name)
	if err != nil {
		return fmt.Errorf("find interface %q before activation: %w", name, err)
	}
	output, err := run(iface.Name, "up")
	if err != nil {
		return fmt.Errorf("activate interface %q with ifconfig: %w: %s", iface.Name, err, string(output))
	}
	iface, err = lookup(iface.Name)
	if err != nil {
		return fmt.Errorf("verify interface %q after activation: %w", iface.Name, err)
	}
	if iface.Flags&net.FlagUp == 0 {
		return fmt.Errorf("interface %q remained down after activation", iface.Name)
	}
	return nil
}

// ActivateTUN brings an opened Darwin interface up without shell parsing and
// verifies the resulting kernel interface state.
func ActivateTUN(name string) error {
	return activateInterface(name, runIfconfig, net.InterfaceByName)
}
