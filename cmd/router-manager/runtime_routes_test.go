package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Exercise both directions on an intentionally reused, synthetic directory.
// No host probe, daemon, production gateway, or real image is involved.
func TestRuntimeRoutesStaySeparate(t *testing.T) {
	cfg := Config{Runtime: "kvm", Demo: true, Root: t.TempDir(), Key: testKey}
	kvm, err := NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer kvm.cancelJobs()
	x := Instance{ID: "router-fixture", Name: "kvm-only", Bridge: "ovs-demo-lan",
		AddressMode: "dhcp", MAC: "02:00:00:01:02:03", Imported: true, Hold: "network"}
	if err := os.Mkdir(kvm.instanceDir(x.ID), 0700); err != nil {
		t.Fatal(err)
	}
	if err := kvm.save(x); err != nil {
		t.Fatal(err)
	}
	const list = "/api/v1/instances"
	console := list + "/" + x.ID + "/console-plan"
	for _, c := range []struct {
		method, path string
		code         int
		contains     string
	}{
		{"GET", list, 200, x.Name},
		{"POST", console, 200, `"check"`},
		{"POST", "/api/v1/lxc/plan", 409, "仅 LXC 模式"},
	} {
		rec := runRequest(t, kvm, c.method, c.path, "", testKey)
		if rec.Code != c.code || !strings.Contains(rec.Body.String(), c.contains) {
			t.Errorf("unexpected KVM response: %s %d", c.path, rec.Code)
		}
	}

	for _, demo := range []bool{false, true} {
		cfg.Runtime, cfg.Demo = "lxc", demo
		s, err := NewServer(cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer s.cancelJobs()
		rec := runRequest(t, s, "GET", list, "", testKey)
		var view struct {
			Runtime, InstanceControl string
			Instances                []json.RawMessage
			Guest                    guestObservation
		}
		reason := "standalone"
		if demo {
			reason = "demo"
		}
		if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &view) != nil || view.Runtime != "lxc" ||
			view.InstanceControl != "unavailable" || view.Instances == nil || len(view.Instances) != 0 ||
			view.Guest.State != "unknown" || view.Guest.Source != "none" || view.Guest.Reason != reason ||
			strings.Contains(rec.Body.String(), x.ID) || strings.Contains(rec.Body.String(), x.Name) {
			t.Fatal("KVM data mistaken for an LXC guest")
		}
		for _, path := range []string{list, "/api/v1/import", console, list + "/other/console-plan", list + "/" + x.ID + "/review", list + "/" + x.ID + "/export", list + "/" + x.ID + "/start"} {
			if rec := runRequest(t, s, "POST", path, "{}", testKey); rec.Code != 409 || !strings.Contains(rec.Body.String(), lxcNoControl) {
				t.Fatalf("KVM handler reached under LXC: %s %d", path, rec.Code)
			}
		}
		if rec := runRequest(t, s, "GET", list+"?target=other", "", testKey); rec.Code != 400 {
			t.Fatal("unexpected target override")
		}
		if rec := runRequest(t, s, "GET", list, "{}", ""); rec.Code != 401 {
			t.Fatal("authentication must precede routing")
		}
	}
	if rec := runRequest(t, kvm, "GET", list, "", testKey); !strings.Contains(rec.Body.String(), x.Name) {
		t.Fatal("KVM manifest lost")
	}
}

func TestRuntimePlanNamesCatalogRootfsOnly(t *testing.T) {
	s, err := NewServer(Config{Root: t.TempDir(), Key: testKey, Runtime: "lxc", Demo: true})
	if err != nil {
		t.Fatal(err)
	}
	defer s.cancelJobs()
	for _, c := range []struct {
		id   string
		code int
	}{
		{"", 200}, {"local-rootfs-x86-64", 200}, {"openwrt-rootfs-x86-64", 200},
		{"unlisted-rootfs", 400}, {"istoreos-x86-64", 400}, {"openclash-apk", 400},
	} {
		b, err := json.Marshal(Instance{Name: "lab", Bridge: "ovs-demo-lan", ImageID: c.id, AddressMode: "dhcp", MemoryMiB: 512, VCPUs: 1})
		if err != nil {
			t.Fatal(err)
		}
		if rec := runRequest(t, s, "POST", "/api/v1/lxc/plan", string(b), testKey); rec.Code != c.code {
			t.Errorf("%s: got %d", c.id, rec.Code)
		}
	}
}

func TestFPKRuntimeRequiresNativeRouteAndBothCredentials(t *testing.T) {
	const prefix = "/app/fnos-router"
	base := Config{Root: filepath.Join(t.TempDir(), "sandbox"), Key: testKey, Gateway: true, Prefix: prefix, Runtime: "lxc", fpk: true}
	for _, change := range []func(*Config){
		func(c *Config) { c.Runtime = "kvm" }, func(c *Config) { c.Runtime = "kvm"; c.Live = true },
		func(c *Config) { c.Demo = true }, func(c *Config) { c.Gateway = false }, func(c *Config) { c.Prefix = "" },
	} {
		cfg := base
		change(&cfg)
		if _, err := NewServer(cfg); err == nil {
			t.Fatal("invalid launch accepted")
		}
	}
	if _, err := os.Stat(base.Root); !os.IsNotExist(err) {
		t.Fatal("invalid launch touched data directory")
	}
	s, err := NewServer(base)
	if err != nil {
		t.Fatal(err)
	}
	defer s.cancelJobs()
	reads := 0
	s.panelRead = func() guestObservation {
		reads++
		return guestObservation{Source: "none", State: "unknown", Reason: "not-configured"}
	}
	for _, tc := range []struct {
		admin, auth bool
		code        int
	}{{false, true, 403}, {true, false, 401}, {true, true, 200}} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, prefix+"/api/v1/instances", nil)
		if tc.admin {
			req.Header.Set("X-Trim-Isadmin", "true")
		}
		if tc.auth {
			req.Header.Set("Authorization", "Bearer "+testKey)
		}
		s.ServeHTTP(rec, req)
		if rec.Code != tc.code || rec.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("unexpected gateway result: %d", rec.Code)
		}
		if (rec.Code == 200) != strings.Contains(rec.Body.String(), `"guest"`) {
			t.Fatal("guest status disclosed to wrong caller")
		}
	}
	if reads != 1 {
		t.Fatal("guest source consulted outside authenticated read")
	}
}
