package main

import (
	"bytes"
	"encoding/json"
	"fnos-router/internal/lxcroot"
	"os"
	"path/filepath"
	"testing"
)

func setupEdit(t *testing.T) (string, string, lxcroot.Settings) {
	t.Helper()
	dir := t.TempDir()
	s := lxcroot.InstanceSpec{ID: "router-123456abcd", Name: "old", Bridge: "lan0", AddressMode: "dhcp", MemoryMiB: 512, VCPUs: 1, MAC: "02:11:22:33:44:55", ImageID: "istoreos-x86-64", ImageSHA256: "original"}
	n, e := validLXCNetwork(s)
	if e != nil || writeContainerFiles(dir, dir, s, n) != nil {
		t.Fatal(e)
	}
	for _, name := range []string{"rootfs/etc/config/network", "rootfs/etc/fnos-router-network"} {
		if err := writeGuestFile(dir, name, []byte("original")); err != nil {
			t.Fatal(err)
		}
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "meta.json"))
	return dir, s.ID, lxcroot.Settings{Revision: configRevision(raw), Name: "new", Bridge: "lan1", AddressMode: "static", Address: "192.168.3.2/24", Gateway: "192.168.3.1", DNS: []string{"1.1.1.1"}, MemoryMiB: 1024, VCPUs: 3}
}
func TestConfigureStopped(t *testing.T) {
	dir, id, edit := setupEdit(t)
	stopped := func() bool { return true }
	check := func(lxcroot.InstanceSpec) error { return nil }
	if err := configureAt(dir, id, edit, stopped, check); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "meta.json"))
	var s lxcroot.InstanceSpec
	if json.Unmarshal(raw, &s) != nil || s.ImageSHA256 != "original" || s.MAC != "02:11:22:33:44:55" || s.VCPUs != 3 || s.MemoryMiB != 1024 || !limitsConfigured(dir, s) {
		t.Fatal("unexpected spec or limits")
	}
	for path, word := range map[string]string{"rootfs/etc/config/network": "192.168.3.2", "rootfs/etc/fnos-router-network": "192.168.3.2", "config": "192.168.3.2/24", "ovs-up": "lan1", "ovs-down": "lan1"} {
		b, _ := os.ReadFile(filepath.Join(dir, path))
		if !bytes.Contains(b, []byte(word)) {
			t.Error(path)
		}
	}
	if configureAt(dir, id, edit, stopped, check) == nil {
		t.Fatal("stale revision")
	}
	edit.Revision = configRevision(raw)
	edit.AddressMode, edit.Address, edit.Gateway, edit.DNS = "dhcp", "", "", nil
	if err := configureAt(dir, id, edit, stopped, check); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "config"))
	if bytes.Contains(b, []byte("ipv4.address")) {
		t.Fatal("stale static address")
	}
}
func TestConfigureGuards(t *testing.T) {
	for _, bad := range []string{"running", "restart", "revision", "memory", "cpu", "address", "symlink", "busy", "conflict"} {
		t.Run(bad, func(t *testing.T) {
			dir, id, edit := setupEdit(t)
			switch bad {
			case "revision":
				edit.Revision = ""
			case "memory":
				edit.MemoryMiB = 64
			case "cpu":
				edit.VCPUs = 9
			case "address":
				edit.Gateway = edit.Address
			case "symlink":
				path := filepath.Join(dir, "rootfs/etc/config/network")
				if os.Remove(path) != nil || os.Symlink("other", path) != nil {
					t.Fatal("fixture")
				}
			case "busy":
				os.Mkdir(filepath.Join(dir, ".configure"), 0700)
			}
			calls := 0
			if configureAt(dir, id, edit, func() bool { calls++; return bad != "running" && (bad != "restart" || calls == 1) }, func(lxcroot.InstanceSpec) error {
				if bad == "conflict" {
					return os.ErrExist
				}
				return nil
			}) == nil {
				t.Fatal("accepted invalid edit")
			}
			b, _ := os.ReadFile(filepath.Join(dir, "meta.json"))
			if configRevision(b) != edit.Revision && bad != "revision" {
				t.Fatal("changed metadata")
			}
		})
	}
}
func TestConfigureResourcesOnly(t *testing.T) {
	dir, id, edit := setupEdit(t)
	edit.AddressMode, edit.Address, edit.Gateway, edit.DNS, edit.Bridge = "dhcp", "", "", nil, "lan0"
	if err := configureAt(dir, id, edit, func() bool { return true }, nil); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "rootfs/etc/config/network"))
	if string(b) != "original" {
		t.Error("overwrote network")
	}
}
func TestPluginDatabase(t *testing.T) {
	root := t.TempDir()
	if openClashState(root) != "unknown" {
		t.Fatal("missing DB")
	}
	for _, tc := range []struct{ path, text, want string }{
		{"usr/lib/opkg/status", "Package: luci-app-openclash\nStatus: deinstall ok not-installed\n", "absent"},
		{"usr/lib/opkg/status", "Package: luci-app-openclash\nStatus: install user installed\n", "installed"},
		{"lib/apk/db/installed", "P:luci-app-openclash-extra\n", "absent"},
		{"lib/apk/db/installed", "P:luci-app-openclash\n", "installed"},
	} {
		if writeGuestFile(root, tc.path, []byte(tc.text)) != nil || openClashState(root) != tc.want {
			t.Fatal(tc)
		}
	}
}

func TestConfigureRollbackOnMidCommitFailure(t *testing.T) {
	dir, id, edit := setupEdit(t)
	raw, _ := os.ReadFile(filepath.Join(dir, "config"))
	calls := 0
	err := configureAt(dir, id, edit, func() bool {
		calls++
		if calls == 2 {
			// Simulate loss of a staged file after preflight. At this point the
			// replacement of config will succeed but the next rename will fail.
			if e := os.Remove(filepath.Join(dir, ".configure", "ovs-up")); e != nil {
				t.Fatal(e)
			}
		}
		return true
	}, func(lxcroot.InstanceSpec) error { return nil })
	after, _ := os.ReadFile(filepath.Join(dir, "config"))
	if err == nil || !bytes.Equal(raw, after) {
		t.Fatal("failed to restore original configuration")
	}
	for _, name := range []string{"ovs-up", "ovs-down", "meta.json"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
}
