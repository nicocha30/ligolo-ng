//go:build darwin

package netinfo

// AutomaticTunName asks the WireGuard Darwin backend to let the kernel choose
// an available utun unit. The returned TUN device name is authoritative.
func AutomaticTunName() string { return "utun" }
