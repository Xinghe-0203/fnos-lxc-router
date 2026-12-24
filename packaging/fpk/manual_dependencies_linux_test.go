package main

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestDependenciesPreserveExistingNetworks(t *testing.T) {
	for _, path := range []string{
		"/sys/class/net/lxcbr0", "/etc/default/lxc-net", "/etc/init.d/lxc-net",
		"/lib/systemd/system/lxc-net.service", "/run/systemd/system/lxc-net.service",
		"/etc/systemd/system/lxc-net.service.d", "/run/lxc/network_up",
	} {
		t.Run(path, func(t *testing.T) {
			err := ensureDependencies(
				func(tool string) bool { return tool != "/usr/bin/lxc-attach" },
				func(file string) bool { return path == file },
				func(...string) error { t.Fatal("attempted to change packages"); return nil },
				func() error { t.Fatal("attempted to disable existing network"); return nil },
			)
			if err == nil || !strings.Contains(err.Error(), "lxc-attach") {
				t.Fatalf("unhelpful refusal: %v", err)
			}
		})
	}
}

func TestDependenciesNeverReconfigureLXCForOtherTools(t *testing.T) {
	for _, missing := range []string{"", "/usr/bin/unsquashfs", "/usr/bin/ovs-vsctl"} {
		t.Run(missing, func(t *testing.T) {
			var calls []string
			installed := false
			err := ensureDependencies(
				func(tool string) bool { return installed || tool != missing },
				func(string) bool { t.Fatal("unexpected LXC network probe"); return true },
				func(args ...string) error {
					calls = append(calls, strings.Join(args, " "))
					installed = installed || slices.Contains(args, "install")
					return nil
				},
				func() error { t.Fatal("attempted to disable existing network"); return nil },
			)
			if err != nil {
				t.Fatal(err)
			}
			if missing == "" {
				if len(calls) > 0 {
					t.Fatal(calls)
				}
				return
			}
			pkg := map[string]string{"/usr/bin/unsquashfs": "squashfs-tools", "/usr/bin/ovs-vsctl": "openvswitch-switch"}[missing]
			if !slices.Equal(calls, []string{"update", "-y --no-install-recommends install " + pkg}) {
				t.Fatal(calls)
			}
		})
	}
}

func TestDependenciesVerifyNewInstallation(t *testing.T) {
	const bridge = "/sys/class/net/lxcbr0"
	const unit = "/lib/systemd/system/lxc-net.service"
	for _, scenario := range []string{"fresh", "late-network", "partial", "no-unit", "disable-failed", "bridge-remains", "apt-failed"} {
		t.Run(scenario, func(t *testing.T) {
			var calls []string
			installed, disabled, updated := false, false, false
			err := ensureDependencies(
				func(tool string) bool {
					return !strings.Contains(tool, "/lxc-") || (installed && !(scenario == "partial" && tool == "/usr/bin/lxc-info"))
				},
				func(path string) bool {
					if scenario == "late-network" && updated && path == bridge {
						return true
					}
					return installed && (path == unit && scenario != "no-unit" || path == bridge && scenario == "bridge-remains")
				},
				func(args ...string) error {
					calls = append(calls, strings.Join(args, " "))
					if args[0] == "update" {
						updated = true
						return nil
					}
					if scenario == "apt-failed" {
						return errors.New("apt error")
					}
					installed = true
					return nil
				},
				func() error {
					if !installed || disabled {
						t.Fatal("unexpected service change")
					}
					disabled = true
					if scenario == "disable-failed" {
						return errors.New("failed")
					}
					return nil
				},
			)
			if (err == nil) != (scenario == "fresh" || scenario == "no-unit") {
				t.Fatalf("result: %v", err)
			}
			expected := []string{"update", "-y --no-install-recommends install lxc lxc-templates uidmap"}
			if scenario == "late-network" {
				expected = expected[:1]
			}
			if !slices.Equal(calls, expected) || disabled != (installed && scenario != "no-unit") {
				t.Fatalf("calls=%v disabled=%v", calls, disabled)
			}
		})
	}
}
