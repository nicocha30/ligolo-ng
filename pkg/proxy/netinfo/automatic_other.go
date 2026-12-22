//go:build !darwin

package netinfo

// AutomaticTunName is available only on Darwin, where "utun" requests an
// operating-system-assigned interface unit.
func AutomaticTunName() string { return "" }
