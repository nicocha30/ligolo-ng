//go:build !darwin

package netinfo

// ActivateTUN is a no-op outside Darwin. Existing Linux and Windows TUN
// backends already activate interfaces during creation.
func ActivateTUN(string) error { return nil }

func ActivateAutomaticTUN(string) error { return nil }
