package app

import (
	"errors"
	"fmt"
	"net"
)

type tunnelRouteOperations struct {
	owners func(string) ([]string, error)
	add    func(string, string) error
	del    func(string, string) error
}

// installTunnelRoutes installs only routes that do not already exist. It
// returns the normalized request and the subset created by this generation.
// Existing routes on the target interface are treated as manual and retained.
func installTunnelRoutes(iface string, routes []string, ops tunnelRouteOperations) ([]string, []string, error) {
	if len(routes) == 0 {
		return nil, nil, nil
	}
	if ops.owners == nil || ops.add == nil || ops.del == nil {
		return nil, nil, errors.New("route operations are unavailable")
	}

	normalized := make([]string, 0, len(routes))
	seen := make(map[string]struct{}, len(routes))
	for _, route := range routes {
		_, network, err := net.ParseCIDR(route)
		if err != nil {
			return nil, nil, fmt.Errorf("invalid route %q: %w", route, err)
		}
		ones, bits := network.Mask.Size()
		if ones == 0 && (bits == 32 || bits == 128) {
			return nil, nil, fmt.Errorf("refusing default route %s", network)
		}
		canonical := network.String()
		if _, exists := seen[canonical]; exists {
			return nil, nil, fmt.Errorf("duplicate route %s", canonical)
		}
		seen[canonical] = struct{}{}
		normalized = append(normalized, canonical)
	}

	owned := make([]string, 0, len(normalized))
	rollback := func(cause error) error {
		for i := len(owned) - 1; i >= 0; i-- {
			if err := deleteOwnedRoute(iface, owned[i], ops); err != nil {
				cause = errors.Join(cause, fmt.Errorf("rollback route %s: %w", owned[i], err))
			}
		}
		return cause
	}
	for _, route := range normalized {
		owners, err := ops.owners(route)
		if err != nil {
			return normalized, nil, rollback(fmt.Errorf("inspect route %s: %w", route, err))
		}
		if len(owners) != 0 {
			if len(owners) == 1 && owners[0] == iface {
				continue
			}
			return normalized, nil, rollback(fmt.Errorf("route %s conflicts with existing interface(s) %v", route, owners))
		}
		if err := ops.add(iface, route); err != nil {
			return normalized, nil, rollback(fmt.Errorf("add route %s to %s: %w", route, iface, err))
		}
		owned = append(owned, route)
	}
	return normalized, owned, nil
}

func deleteOwnedRoute(iface, route string, ops tunnelRouteOperations) error {
	owners, err := ops.owners(route)
	if err != nil {
		return err
	}
	if len(owners) == 0 {
		return nil
	}
	if len(owners) != 1 || owners[0] != iface {
		return fmt.Errorf("route %s is now owned by interface(s) %v", route, owners)
	}
	return ops.del(iface, route)
}

func removeOwnedTunnelRoutes(iface string, routes []string, ops tunnelRouteOperations) error {
	var result error
	for i := len(routes) - 1; i >= 0; i-- {
		if err := deleteOwnedRoute(iface, routes[i], ops); err != nil {
			result = errors.Join(result, fmt.Errorf("remove route %s: %w", routes[i], err))
		}
	}
	return result
}
