package lxcmigrate

import (
	"slices"
	"strings"
	"testing"
)

const (
	exportFlags = "  --force-local    Local socket\n  --project string\n  --compression string\n  --root-only\n"
	importFlags = "  --force-local\n  --project string\n  --copy\n  -s, --storage string\n  -c, --config array\n  -d, --device array\n"
)

func capabilityExtensions() []string {
	return []string{
		"container_backup", "backup_compression_algorithm", "dependent", "nic_attached_connected",
		"container_backup_override_pool", "backup_override_name", "backup_override_config", "backup_import_copy",
	}
}

func capabilities() Capabilities {
	return Detect(capabilityExtensions(), exportFlags, importFlags)
}

func source() Source {
	return Source{
		Name: "router-12345", Project: "fnos-router", Type: "container", Arch: "x86_64", Managed: true, Stopped: true,
		ManagedVolumes: []string{"nas/data", "nas/config"},
		ExpandedConfig: map[string]string{"security.privileged": "false"},
		ExpandedDevices: map[string]map[string]string{
			"root":   {"type": "disk", "path": "/", "pool": "nas"},
			"data":   {"type": "disk", "path": "/mnt/disk", "source": "data", "pool": "nas", "dependent": "true"},
			"config": {"type": "disk", "path": "/etc/openclash", "source": "config", "pool": "nas", "dependent": "true"},
			"eth0":   {"type": "nic", "nictype": "bridged", "parent": "ovs-1"},
			"tun":    {"type": "unix-char", "path": "/dev/net/tun", "source": "/dev/net/tun"},
		},
	}
}
func target() Target {
	return Target{Name: "router-new", Project: "fnos-router", Arch: "x86_64", Pool: "nas", Bridge: "ovs-2", Verified: true, NamesFree: true, HostCompatible: true}
}

func TestNativeIncusRoundTripPlan(t *testing.T) {
	caps := capabilities()
	src := source()
	from, err := PlanExport(src, caps)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(from.Argv, []string{"incus", "--force-local", "--project", "fnos-router", "export", "router-12345", "-", "--compression=gzip"}) {
		t.Fatal("expected a portable, non-optimized stdout export", from.Argv)
	}
	if !slices.Equal(from.Metadata.Volumes, []string{"nas/config", "nas/data"}) || src.ManagedVolumes[0] != "nas/data" || !from.Metadata.RequiresNetworkReview {
		t.Fatal("lost storage coverage, altered source, or unsafe review policy")
	}
	to, err := PlanImport(from.Metadata, target(), caps)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(to.Argv, []string{"incus", "--force-local", "--project", "fnos-router", "import", "-", "router-new", "--copy", "--storage", "nas", "--config", "boot.autostart=false", "--device", "eth0,parent=ovs-2", "--device", "eth0,attached=false", "--device", "eth0,connected=false", "--device", "eth0,hwaddr=", "--device", "eth0,ipv4.address=", "--device", "eth0,ipv6.address="}) {
		t.Fatal("expected offline copy, not activation", to.Argv)
	}
}

func TestImportOverrideGates(t *testing.T) {
	if full := capabilities(); !full.ImportCopy || !full.Export {
		t.Fatal(full)
	}
	for _, missing := range []string{"container_backup_override_pool", "backup_override_name", "backup_override_config", "backup_import_copy"} {
		t.Run(missing, func(t *testing.T) {
			exts := slices.DeleteFunc(capabilityExtensions(), func(s string) bool { return s == missing })
			if got := Detect(exts, exportFlags, importFlags); got.ImportCopy || !got.Export {
				t.Fatal(got)
			}
		})
	}
}

func TestLegacyCapabilityGates(t *testing.T) {
	noAPI := Detect(nil, exportFlags, importFlags)
	if noAPI.Export || noAPI.ImportCopy || noAPI.Dependent {
		t.Fatal(noAPI)
	}
	noFlags := Detect(capabilityExtensions(), "", "")
	if noFlags.Export || noFlags.ImportCopy || noFlags.Dependent {
		t.Fatal(noFlags)
	}
	caps := Detect([]string{"container_backup", "backup_compression_algorithm", "backup_override_config"}, exportFlags, importFlags)
	if !caps.Export || caps.Dependent || caps.ImportCopy {
		t.Fatal(caps)
	}
	src := source()
	if _, err := PlanExport(src, caps); err == nil {
		t.Fatal("dependent volume omitted")
	}
	delete(src.ExpandedDevices, "data")
	delete(src.ExpandedDevices, "config")
	delete(src.ExpandedDevices, "eth0")
	src.ManagedVolumes = nil
	plan, err := PlanExport(src, caps)
	if err != nil {
		t.Fatal("root-only source should remain portable", err)
	}
	dst := target()
	dst.Bridge = ""
	if _, err := PlanImport(plan.Metadata, dst, caps); err == nil {
		t.Fatal("copy support required")
	}
	dst.Pool = "new-pool"
	if _, err := PlanImport(plan.Metadata, dst, capabilities()); err != nil {
		t.Fatal(err)
	}
}

func TestRejectPartialOrUnsafeSources(t *testing.T) {
	for name, mutate := range map[string]func(*Source){
		"foreign":                func(s *Source) { s.Managed = false },
		"running":                func(s *Source) { s.Stopped = false },
		"saved":                  func(s *Source) { s.Stateful = true },
		"ephemeral":              func(s *Source) { s.Ephemeral = true },
		"VM":                     func(s *Source) { s.Type = "virtual-machine" },
		"remote":                 func(s *Source) { s.Name = "remote:instance" },
		"project-option":         func(s *Source) { s.Project = "--project" },
		"external":               func(s *Source) { s.External = []string{"media"} },
		"missing-root":           func(s *Source) { delete(s.ExpandedDevices, "root") },
		"missing-disk":           func(s *Source) { delete(s.ExpandedDevices, "data") },
		"extra-disk":             func(s *Source) { s.ManagedVolumes = nil },
		"bind-mount":             func(s *Source) { s.ExpandedDevices["data"]["source"] = "/var/lib/media" },
		"independent":            func(s *Source) { delete(s.ExpandedDevices["data"], "dependent") },
		"other-pool":             func(s *Source) { s.ExpandedDevices["data"]["pool"] = "other"; s.ManagedVolumes[0] = "other/data" },
		"subpath":                func(s *Source) { s.ExpandedDevices["data"]["source"] = "data/subfolder" },
		"duplicate":              func(s *Source) { s.ExpandedDevices["data"]["source"] = "config"; s.ManagedVolumes[0] = "nas/config" },
		"unsafe-char":            func(s *Source) { s.ExpandedDevices["tun"]["source"] = "/dev/sda" },
		"host-kmods":             func(s *Source) { s.ExpandedConfig["linux.kernel_modules"] = "tun" },
		"host-routes":            func(s *Source) { s.ExpandedDevices["eth0"]["ipv4.routes"] = "192.0.2.0/24" },
		"host-interfaces":        func(s *Source) { s.ExpandedDevices["eth0"]["host_name"] = "eth0" },
		"syscall-intercept":      func(s *Source) { s.ExpandedConfig["security.syscalls.intercept.mount"] = "true" },
		"privileged":             func(s *Source) { s.ExpandedConfig["security.privileged"] = "true" },
		"raw":                    func(s *Source) { s.ExpandedConfig["raw.lxc"] = "custom" },
		"profile-config-missing": func(s *Source) { s.ExpandedConfig = nil },
		"managed-net":            func(s *Source) { s.ExpandedDevices["eth0"]["network"] = "incusbr0" },
	} {
		t.Run(name, func(t *testing.T) {
			s := source()
			mutate(&s)
			p, err := PlanExport(s, capabilities())
			if err == nil || len(p.Argv) > 0 {
				t.Fatal("unsafe export", p)
			}
		})
	}
}

func TestRejectUnverifiedImports(t *testing.T) {
	p, err := PlanExport(source(), capabilities())
	if err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*Target){
		"unverified":            func(t *Target) { t.Verified = false },
		"conflict":              func(t *Target) { t.NamesFree = false },
		"unprobed":              func(t *Target) { t.HostCompatible = false },
		"same-identity":         func(t *Target) { t.Name = p.Metadata.Source },
		"other-arch":            func(t *Target) { t.Arch = "aarch64" },
		"dependent-pool-change": func(t *Target) { t.Pool = "other" },
		"option":                func(t *Target) { t.Name = "--force" },
		"remote":                func(t *Target) { t.Name = "foo:router" },
		"bridge-options":        func(t *Target) { t.Bridge = "br1,mtu=5" },
		"loopback":              func(t *Target) { t.Bridge = "lo" },
		"no-bridge":             func(t *Target) { t.Bridge = "" },
	} {
		t.Run(name, func(t *testing.T) {
			dst := target()
			mutate(&dst)
			if plan, err := PlanImport(p.Metadata, dst, capabilities()); err == nil || len(plan.Argv) > 0 {
				t.Fatal("unsafe import", plan)
			}
		})
	}
	for _, id := range []string{"--force", "x,parent=bad", "foo:remote", strings.Repeat("A", 64)} {
		p.Metadata.NIC = id
		if _, err := PlanImport(p.Metadata, target(), capabilities()); err == nil {
			t.Fatal(id)
		}
	}
}

func TestStandaloneCheckOnly(t *testing.T) {
	help := "--dry-run\n  --containers strings"
	got, err := NativeCheck("router-1", true, true, help)
	if err != nil || !slices.Equal(got, []string{"lxc-to-incus", "--containers", "router-1", "--dry-run"}) {
		t.Fatal(got, err)
	}
	if _, err := NativeCheck("a,b", true, true, help); err == nil {
		t.Fatal("ambiguous name")
	}
	if _, err := NativeCheck("router-1", true, true, "--containers strings\nexample: lxc-to-incus --dry-run"); err == nil {
		t.Fatal("missing dry-run")
	}
}

func TestImportRequiresDisconnectedNIC(t *testing.T) {
	caps := capabilities()
	p, err := PlanExport(source(), caps)
	if err != nil {
		t.Fatal(err)
	}
	caps.NICDisconnect = false
	if _, err := PlanImport(p.Metadata, target(), caps); err == nil {
		t.Fatal("unsafe fallback on older Incus")
	}
}

func TestCapturedRequirementsFollowDetector(t *testing.T) {
	// Give the detector complete export help solely to isolate the two
	// static dimensions. The operator tool never fabricates export evidence.
	all := capabilityExtensions()
	long := []string{"--force-local", "--project", "--config", "--device", "--storage", "--copy"}
	for _, m := range []Metadata{{}, {NIC: "eth0"}, {Volumes: []string{"pool/data"}}, {NIC: "eth0", Volumes: []string{"pool/data"}}} {
		requiredAPI, requiredFlags := m.CaptureRequirements()
		if len(requiredAPI) == 0 || !slices.Equal(long, requiredFlags) {
			t.Fatal("unexpected flag contract")
		}
		for mask := 0; mask < 1<<len(all); mask++ {
			var ext []string
			for i, name := range all {
				if mask&(1<<i) != 0 {
					ext = append(ext, name)
				}
			}
			c := Detect(ext, exportFlags, importFlags)
			want := c.Export && c.ImportCopy && (m.NIC == "" || c.NICDisconnect) && (len(m.Volumes) == 0 || c.Dependent)
			got := !slices.ContainsFunc(requiredAPI, func(s string) bool { return !slices.Contains(ext, s) })
			if got != want {
				t.Fatalf("server policy drift at mask %d", mask)
			}
		}
		for mask := 0; mask < 1<<len(long); mask++ {
			var names []string
			for i, name := range long {
				if mask&(1<<i) != 0 {
					names = append(names, name)
				}
			}
			c := Detect(all, exportFlags, strings.Join(names, "\n"))
			if c.ImportCopy != slices.Equal(names, requiredFlags) {
				t.Fatalf("import policy drift at mask %d", mask)
			}
		}
		requiredAPI[0], requiredFlags[0] = "changed", "--changed"
		if !capabilities().ImportCopy {
			t.Fatal("report modified the detector")
		}
	}
}
