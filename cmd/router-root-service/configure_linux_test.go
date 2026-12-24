package main

import (
	"bytes"
	"encoding/json"
	"fnos-router/internal/lxcroot"
	"os"
	"path/filepath"
	"testing"
)

const originalNetwork = "config interface 'lan'\n    option device 'eth0'\n    option proto 'dhcp'\n"

func setupEdit(t *testing.T) (string, string, lxcroot.Settings) {
	t.Helper()
	dir := t.TempDir()
	s := lxcroot.InstanceSpec{ID: "router-123456abcd", Name: "old", Bridge: "lan0", AddressMode: "dhcp", MemoryMiB: 512, VCPUs: 1, MAC: "02:11:22:33:44:55", ImageID: "istoreos-x86-64", ImageSHA256: "original"}
	n, e := validLXCNetwork(s)
	if e != nil || writeContainerFiles(dir, dir, s, n) != nil {
		t.Fatal(e)
	}
	for _, name := range []string{"rootfs/etc/config/network", "rootfs/etc/fnos-router-network"} {
		if err := writeGuestFile(dir, name, []byte(originalNetwork)); err != nil {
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
	if string(b) != originalNetwork {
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

func TestDNSPreservesCustomLANAndImport(t *testing.T) {
	dir, id, edit := setupEdit(t)
	raw, _ := os.ReadFile(filepath.Join(dir, "meta.json"))
	var old lxcroot.InstanceSpec
	json.Unmarshal(raw, &old)
	old.AddressMode, old.Address, old.Gateway, old.DNS = edit.AddressMode, edit.Address, edit.Gateway, []string{"9.9.9.9"}
	raw, _ = json.Marshal(old)
	if err := os.WriteFile(filepath.Join(dir, "meta.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	edit.Revision = configRevision(raw)
	edit.Bridge = old.Bridge
	edit.MemoryMiB, edit.VCPUs = old.MemoryMiB, old.VCPUs
	if err := writeGuestFile(dir, "config", []byte("custom host config")); err != nil {
		t.Fatal(err)
	}
	const head = "# site-specific\nconfig device\n option type '8021q'\n option vid '40'\nconfig interface \"lan\" # managed\n option device 'br-lan.40'\n option proto static\n option ipaddr '192.168.3.2'\n option netmask '255.255.255.0'\n option gateway '192.168.3.1'\n option metric '7'\n"
	const tail = "config interface 'wan'\n option proto 'dhcp'\n list dns '8.8.4.4'\nconfig route\n option target '10.0.0.0/8'\n option gateway '192.168.3.8'\n"
	for _, name := range lanFiles {
		b := []byte("# " + name + "\n" + head + " option dns '9.9.9.9' # resolver\n" + tail)
		if err := writeGuestFile(dir, "rootfs/"+name, b); err != nil {
			t.Fatal(err)
		}
	}
	if err := writeGuestFile(dir, "rootfs/etc/config/dhcp", []byte("custom policy")); err != nil {
		t.Fatal(err)
	}
	if err := configureAt(dir, id, edit, func() bool { return true }, func(lxcroot.InstanceSpec) error { return nil }); err != nil {
		t.Fatal(err)
	}
	for _, name := range lanFiles {
		b, _ := readGuestFile(dir, "rootfs/"+name, 16384)
		want := "# " + name + "\n" + head + "    # resolver\n    list dns '1.1.1.1'\n" + tail
		if string(b) != want {
			t.Fatalf("custom data changed in %s: %s", name, b)
		}
	}
	if b, _ := readGuestFile(dir, "config", 1024); string(b) != "custom host config" {
		t.Fatal("DNS change rewrote host config")
	}
	old.DNS = edit.DNS
	next := old
	next.Address = "192.168.3.4/24"
	if err := updateImportedLAN(filepath.Join(dir, "rootfs"), old, next); err != nil {
		t.Fatal(err)
	}
	b, _ := readGuestFile(dir, "rootfs/etc/config/network", 16384)
	for _, s := range []string{"br-lan.40", "192.168.3.4", "1.1.1.1", tail} {
		if !bytes.Contains(b, []byte(s)) {
			t.Fatalf("import lost %q", s)
		}
	}
	if b, _ := readGuestFile(dir, "rootfs/etc/config/dhcp", 16384); string(b) != "custom policy" {
		t.Fatal("DHCP changed")
	}
}

func TestAmbiguousLANFailsBeforeCommit(t *testing.T) {
	for _, bad := range []string{"", originalNetwork + originalNetwork, originalNetwork + "option proto static\n", originalNetwork + "list ipaddr '10.0.0.1'\n", "config interface 'lan\n", originalNetwork + "option x 'unfinished"} {
		dir, id, edit := setupEdit(t)
		if err := writeGuestFile(dir, "rootfs/etc/config/network", []byte(bad)); err != nil {
			t.Fatal(err)
		}
		if err := configureAt(dir, id, edit, func() bool { return true }, func(lxcroot.InstanceSpec) error { return nil }); err == nil {
			t.Fatalf("unsafe edit: %q", bad)
		}
		seed, _ := readGuestFile(dir, "rootfs/etc/fnos-router-network", 16384)
		raw, _ := readGuestFile(dir, "meta.json", 8192)
		if string(seed) != originalNetwork || configRevision(raw) != edit.Revision || configurationComplete(dir) != nil {
			t.Fatal("partial edit")
		}
	}
}

func TestLegacyHookMigrationAndFirstBoot(t *testing.T) {
	dir := t.TempDir()
	const path = "rootfs/etc/fnos-router-boot"
	const marker = "rootfs/etc/fnos-router-first-boot"
	v114, err := os.ReadFile("testdata/boot-1.1.4.sh")
	if err != nil {
		t.Fatal(err)
	}
	legacy := bytes.Replace(v114, []byte("[ -f /etc/fnos-router-first-boot ] && rm /etc/fnos-router-first-boot"), []byte("[ -f /etc/fnos-router-network ]"), 1)
	if err := writeGuestScript(dir, path, legacy); err != nil {
		t.Fatal(err)
	}
	if err := prepareGuestBoot(dir); err != nil {
		t.Fatal(err)
	}
	if b, _ := readGuestFile(dir, path, 8192); string(b) != guestBoot {
		t.Fatal("legacy boot hook still active")
	}
	for _, name := range []string{marker, "rootfs/etc/config/network", "rootfs/etc/config/dhcp", "rootfs/etc/fnos-router-network", "rootfs/etc/fnos-router-dhcp"} {
		if err := writeGuestFile(dir, name, []byte("pending\n")); err != nil {
			t.Fatal(err)
		}
	}
	if err := prepareGuestBoot(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, marker)); err != nil {
		t.Fatal("lost first boot")
	}
	if err := writeGuestFile(dir, "rootfs/etc/config/dhcp", []byte("custom")); err != nil {
		t.Fatal(err)
	}
	if err := prepareGuestBoot(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, marker)); !os.IsNotExist(err) {
		t.Fatal("would overwrite custom DHCP")
	}
}
