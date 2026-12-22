//go:build darwin

package netinfo

import (
	"fmt"
	"net"
	"os/exec"
)

// Darwin requires a utun to have an IPv4 point-to-point address before an
// interface route can be installed. This address is only the local/peer
// plumbing address; Ligolo routes continue to target the selected agent CIDRs.
const darwinTunPointToPointAddress = "240.0.0.1"

type ifconfigRunner func(...string) ([]byte, error)

func runIfconfig(args ...string) ([]byte, error) {
	return exec.Command("ifconfig", args...).CombinedOutput()
}

func activateInterface(name string, pointToPoint bool, run ifconfigRunner, lookup func(string) (*net.Interface, error)) error {
	iface, err := lookup(name)
	if err != nil {
		return fmt.Errorf("find interface %q before activation: %w", name, err)
	}
	args := []string{iface.Name}
	if pointToPoint {
		args = append(args, "inet", darwinTunPointToPointAddress, darwinTunPointToPointAddress)
	}
	args = append(args, "up")
	output, err := run(args...)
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
	return activateInterface(name, false, runIfconfig, net.InterfaceByName)
}

// ActivateAutomaticTUN configures an automatically allocated utun with the
// point-to-point IPv4 endpoints required by Darwin before interface routes can
// be installed, then verifies that the interface is up.
func ActivateAutomaticTUN(name string) error {
	return activateInterface(name, true, runIfconfig, net.InterfaceByName)
}
