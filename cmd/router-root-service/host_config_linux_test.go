package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"fnos-router/internal/lxcroot"
)

func TestLegacyQuotaRepairPreservesCustomDirectives(t *testing.T) {
	dir, id, edit := setupEdit(t)
	path := filepath.Join(dir, "config")
	read := func(name string) string {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	var spec lxcroot.InstanceSpec
	if err := json.Unmarshal([]byte(read("meta.json")), &spec); err != nil {
		t.Fatal(err)
	}
	const custom = "# NAS mount\nlxc.mount.entry = /srv/share mnt none bind 0 0\nlxc.environment = CAM=1\nlxc.net.1.type = empty\n"
	raw := strings.Replace(read("config"), resourceDirectives(spec), custom, 1)
	if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	if limitsConfigured(dir, spec) {
		t.Fatal("fixture")
	}
	same := lxcroot.Settings{Name: spec.Name, Revision: edit.Revision, Bridge: spec.Bridge, AddressMode: spec.AddressMode, MemoryMiB: spec.MemoryMiB, VCPUs: spec.VCPUs}
	stopped := func() bool { return true }
	if err := configureAt(dir, id, same, stopped, nil); err != nil {
		t.Fatal(err)
	}
	if !limitsConfigured(dir, spec) || !strings.Contains(read("config"), custom) {
		t.Fatal("legacy repair")
	}
	edit.Revision = configRevision([]byte(read("meta.json")))
	if err := configureAt(dir, id, edit, stopped, func(lxcroot.InstanceSpec) error { return nil }); err != nil {
		t.Fatal(err)
	}
	spec.VCPUs, spec.MemoryMiB = edit.VCPUs, edit.MemoryMiB
	if !limitsConfigured(dir, spec) || !strings.Contains(read("config"), custom) || !strings.Contains(read("config"), edit.Address) {
		t.Fatal("settings lost")
	}
	double := read("config") + resourceDirectives(spec)
	if err := os.WriteFile(path, []byte(double), 0600); err != nil {
		t.Fatal(err)
	}
	if limitsConfigured(dir, spec) {
		t.Fatal("duplicate limits accepted")
	}
	edit.Revision = configRevision([]byte(read("meta.json")))
	edit.VCPUs++
	if err := configureAt(dir, id, edit, stopped, nil); err == nil || read("config") != double {
		t.Fatal("ambiguous host config overwritten")
	}
}

func TestVerifyAfterCommitRollsBack(t *testing.T) {
	dir, _, _ := setupEdit(t)
	stage := filepath.Join(dir, ".configure")
	if err := os.Mkdir(stage, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stage, "config"), []byte("staged"), 0600); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(filepath.Join(dir, "config"))
	keep, err := commitSettings(dir, stage, []string{"config"}, func() bool { return true }, func() bool { return false })
	after, _ := os.ReadFile(filepath.Join(dir, "config"))
	if err == nil || keep || string(before) != string(after) {
		t.Fatal("failed read-back did not roll back")
	}
}
