package app

import (
	"errors"
	"fmt"
	"runtime"
	"testing"

	"github.com/nicocha30/ligolo-ng/cmd/proxy/config"
	"github.com/nicocha30/ligolo-ng/pkg/controller"
	"github.com/nicocha30/ligolo-ng/pkg/proxy/netinfo"
	"github.com/nicocha30/ligolo-ng/pkg/proxy/netstack"
)

func TestStartTunnelPlatformCreation(t *testing.T) {
	for _, goos := range []string{"darwin", "linux", "windows", "freebsd", "openbsd"} {
		for _, configured := range []bool{false, true} {
			for _, exists := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/configured=%v/exists=%v", goos, configured, exists), func(t *testing.T) {
					calls, opened := 0, 0
					reachedConstructor := errors.New("fake constructor reached")
					deps := tunnelStartDeps{
						goos: goos, canCreate: goos == "linux",
						configState: func() (map[string]config.InterfaceInfo, error) {
							m := map[string]config.InterfaceInfo{}
							if configured {
								m["isolated"] = config.InterfaceInfo{}
							}
							return m, nil
						},
						interfaceExists: func(string) bool { return exists },
						create: func(name string) error {
							calls++
							if goos == "linux" {
								return nil
							}
							// On Darwin, exercise the actual unsupported implementation.
							// It returns an error without making a system call.
							if goos == "darwin" && runtime.GOOS == "darwin" {
								return netinfo.CreateTUN(name)
							}
							return errors.New("tun should be created when starting tunnel")
						},
						newTunnel: func(netstack.StackSettings) (tunnelRunner, error) {
							opened++
							return nil, reachedConstructor
						},
					}
					err := startTunnel(&controller.LigoloAgent{}, "isolated", deps)
					wantCreate := 0
					if goos == "linux" && !exists {
						wantCreate = 1
					}
					if !errors.Is(err, reachedConstructor) || opened != 1 || calls != wantCreate {
						t.Fatalf("create calls=%d want=%d constructor calls=%d want=1 error=%v", calls, wantCreate, opened, err)
					}
				})
			}
		}
	}
}

func TestStartTunnelStartupErrors(t *testing.T) {
	configErr := errors.New("config failed")
	createErr := errors.New("create failed")
	openErr := errors.New("open failed")
	for _, stage := range []string{"config", "create", "open"} {
		t.Run(stage, func(t *testing.T) {
			creates, opens := 0, 0
			deps := tunnelStartDeps{
				goos: "linux", canCreate: true,
				configState: func() (map[string]config.InterfaceInfo, error) {
					if stage == "config" {
						return nil, configErr
					}
					return nil, nil
				},
				interfaceExists: func(string) bool { return false },
				create: func(string) error {
					creates++
					if stage == "create" {
						return createErr
					}
					return nil
				},
				newTunnel: func(netstack.StackSettings) (tunnelRunner, error) {
					opens++
					return nil, openErr
				},
			}
			err := startTunnel(&controller.LigoloAgent{}, "isolated", deps)
			want := map[string]error{"config": configErr, "create": createErr, "open": openErr}[stage]
			if !errors.Is(err, want) {
				t.Fatalf("error=%v want=%v", err, want)
			}
			if stage == "config" && (creates != 0 || opens != 0) || stage == "create" && opens != 0 {
				t.Fatalf("continued after error: creates=%d opens=%d", creates, opens)
			}
		})
	}
}
