package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"fnos-router/internal/guest"
	"fnos-router/internal/lxcprobe"
)

const testKey = "test-only-management-key-at-least-32-characters"

func TestStatusReportsManagerClockNotGuestUptime(t *testing.T) {
	s, err := NewServer(Config{Root: t.TempDir(), Key: testKey, Runtime: "lxc", Demo: true})
	if err != nil {
		t.Fatal(err)
	}
	s.startedAt = time.Now().Add(-10 * time.Minute)
	before := time.Now()
	r := runRequest(t, s, http.MethodGet, "/api/v1/status", "", testKey)
	var result struct {
		ObservedAt time.Time `json:"observedAt"`
		Uptime     int64     `json:"managerUptimeSeconds"`
		Demo       bool      `json:"demo"`
		Live       bool      `json:"live"`
	}
	if err := json.Unmarshal(r.Body.Bytes(), &result); r.Code != http.StatusOK || err != nil {
		t.Fatalf("could not parse status: %d %s", r.Code, r.Body)
	}
	if result.ObservedAt.Before(before) || result.ObservedAt.After(time.Now()) || result.Uptime < 600 || result.Uptime > 605 || !result.Demo || result.Live {
		t.Fatalf("bad manager status: %+v", result)
	}
}

func runRequest(t *testing.T, s *Server, method, path, body, key string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	s.ServeHTTP(rec, req)
	return rec
}

func TestPlanIsReadOnlyAndRequiresKey(t *testing.T) {
	s, err := NewServer(Config{Root: t.TempDir(), Key: testKey, Runtime: "lxc", Demo: true})
	if err != nil {
		t.Fatal(err)
	}
	valid := `{"name":"路由测试","bridge":"ovs-demo-lan","addressMode":"static","address":"192.168.15.8/24","gateway":"192.168.15.1","dns":["192.168.15.1"],"memoryMiB":512,"vcpus":1,"imageId":"openwrt-rootfs-x86-64"}`
	path := "/api/v1/lxc/plan"
	if x := runRequest(t, s, http.MethodPost, path, valid, ""); x.Code != 401 {
		t.Fatal(x.Code)
	}
	x := runRequest(t, s, http.MethodPost, path, valid, testKey)
	var plan map[string]any
	if x.Code != 200 || json.Unmarshal(x.Body.Bytes(), &plan) != nil || plan["isolated"] != true || plan["unprivileged"] != true {
		t.Fatalf("plan failed: %d %s", x.Code, x.Body)
	}
	if a := s.entries(); len(a) != 0 {
		t.Fatalf("plan unexpectedly created an instance: %v", a)
	}
	for _, bad := range []string{
		strings.Replace(valid, "ovs-demo-lan", "unknown", 1),
		strings.Replace(valid, "192.168.15.8/24", "192.168.15.1/24", 1),
		strings.Replace(valid, "openwrt-rootfs-x86-64", "istoreos-x86-64", 1),
	} {
		if r := runRequest(t, s, http.MethodPost, path, bad, testKey); r.Code != 400 {
			t.Errorf("invalid plan accepted: %d %s", r.Code, r.Body)
		}
	}
}

func TestPreviewCannotCreateRealInstance(t *testing.T) {
	s, err := NewServer(Config{Root: t.TempDir(), Key: testKey, Runtime: "lxc"})
	if err != nil {
		t.Fatal(err)
	}
	x := runRequest(t, s, http.MethodPost, "/api/v1/instances", "{}", testKey)
	if x.Code != 409 {
		t.Fatalf("preview must refuse mutations, got %d", x.Code)
	}
}

func demoTrialFixture(t *testing.T) (*Server, Instance) {
	t.Helper()
	s, err := NewServer(Config{Root: t.TempDir(), Key: testKey, Runtime: "kvm", Demo: true})
	if err != nil {
		t.Fatal(err)
	}
	x := Instance{ID: "router-demo", Name: "demo", Bridge: "ovs-demo-lan", TrialUntil: time.Now().Add(time.Minute)}
	if err := os.Mkdir(s.instanceDir(x.ID), 0700); err != nil {
		t.Fatal(err)
	}
	if err := s.save(x); err != nil {
		t.Fatal(err)
	}
	return s, x
}

func TestDemoRestartClearsOnlySyntheticPendingTrial(t *testing.T) {
	s, x := demoTrialFixture(t)
	preview, err := NewServer(Config{Root: s.cfg.Root, Key: testKey, Runtime: "kvm"})
	if err != nil {
		t.Fatal(err)
	}
	old, err := preview.read(x.ID)
	if err != nil || !old.TrialUntil.Equal(x.TrialUntil) {
		t.Fatalf("non-demo preview changed the on-disk record: %v", err)
	}
	restarted, err := NewServer(s.cfg)
	if err != nil {
		t.Fatal(err)
	}
	clean, err := restarted.read(x.ID)
	if err != nil || !clean.TrialUntil.IsZero() || clean.Name != x.Name {
		t.Fatalf("stale simulation was not cleared or config was lost: %v", err)
	}
	ctx := context.Background()
	if err := restarted.perform(ctx, clean, "disconnect"); err != nil {
		t.Fatal(err)
	}
	state, err := restarted.current(ctx, x.ID)
	if err != nil || state.State != "stopped" || state.Connected {
		t.Fatalf("restart or uninitialized disconnect should leave it stopped, got %+v (%v)", state, err)
	}
}

func TestStaleTrialCallbackCannotWithdrawNewTrial(t *testing.T) {
	s, x := demoTrialFixture(t)
	ctx := context.Background()
	for _, action := range []string{"start", "connect"} {
		if err := s.perform(ctx, x, action); err != nil {
			t.Fatal(err)
		}
	}
	next := x
	next.TrialUntil = x.TrialUntil.Add(time.Minute)
	if err := s.save(next); err != nil {
		t.Fatal(err)
	}
	s.expireTrial(x)
	current, err := s.current(ctx, x.ID)
	record, readErr := s.read(x.ID)
	if err != nil || readErr != nil || !current.Connected || !record.TrialUntil.Equal(next.TrialUntil) {
		t.Fatalf("stale callback changed the newer trial: %+v", current)
	}
	s.expireTrial(next)
	current, err = s.current(ctx, x.ID)
	record, readErr = s.read(x.ID)
	if err != nil || readErr != nil || current.Connected || !record.TrialUntil.IsZero() {
		t.Fatalf("matching callback did not withdraw the trial: %+v", current)
	}
}

func TestAuthenticatedLXCPlanReturnsBlockedReadOnlyEvidence(t *testing.T) {
	s, err := NewServer(Config{Root: t.TempDir(), Key: testKey, Runtime: "lxc"})
	if err != nil {
		t.Fatal(err)
	}
	s.lxcBridges = func(context.Context) ([]string, error) { return []string{"ovs-test"}, nil }
	calls := 0
	s.lxcPreview = func(_ context.Context, bridge string, net guest.Network) (lxcprobe.Plan, error) {
		calls++
		if bridge != "ovs-test" || net.Address != "192.168.54.8/24" || net.MAC != "02:00:00:01:02:03" {
			t.Fatalf("wrong candidate: %s %+v", bridge, net)
		}
		return lxcprobe.Plan{Bridge: bridge, Isolated: true, Unprivileged: true, Rollback: []string{"仅撤回来宾网卡"},
			Network: &lxcprobe.NetworkEvidence{Verdict: "blocked", HostIP: "conflict"}}, nil
	}
	body := `{"name":"测试","bridge":"ovs-test","mac":"02:00:00:01:02:03","addressMode":"static","address":"192.168.54.8/24","gateway":"192.168.54.1","dns":["192.168.54.1"],"memoryMiB":512,"vcpus":1}`
	path := "/api/v1/lxc/plan"
	for _, c := range []struct {
		name, key, payload string
		status, wantCalls  int
	}{
		{"not authorized", "", body, 401, 0},
		{"unknown bridge", testKey, strings.ReplaceAll(body, "ovs-test", "not-listed"), 400, 0},
		{"existing bridge", testKey, body, 200, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := runRequest(t, s, http.MethodPost, path, c.payload, c.key)
			if r.Code != c.status || calls != c.wantCalls {
				t.Fatalf("unexpected response %d calls %d: %s", r.Code, calls, r.Body)
			}
			if r.Code == 200 {
				var plan lxcprobe.Plan
				if err := json.Unmarshal(r.Body.Bytes(), &plan); err != nil || plan.Network == nil ||
					plan.Network.Verdict != "blocked" || plan.Network.HostIP != "conflict" || len(plan.Rollback) != 1 {
					t.Fatalf("missing blocked evidence or rollback guidance: %s", r.Body)
				}
			}
			if len(s.entries()) != 0 {
				t.Fatal("the preview persisted or provisioned an instance")
			}
		})
	}
}

func TestGatewayAndLocalKeys(t *testing.T) {
	s, err := NewServer(Config{Root: t.TempDir(), Key: testKey, Runtime: "lxc", Gateway: true, Prefix: "/app/fnos-router", Demo: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		path   string
		admins []string
		auth   string
		want   int
	}{
		{"/app/fnos-router/", nil, "", 403},
		{"/app/fnos-router/", []string{"1"}, "", 403},
		{"/app/fnos-router/", []string{"true", "true"}, "", 403},
		{"/app/fnos-router", []string{"true"}, "", 307},
		{"/outside", []string{"true"}, "", 404},
		{"/app/fnos-router/api/v1/status", []string{"true"}, testKey, 401},
		{"/app/fnos-router/api/v1/status", []string{"true"}, "Bearer " + testKey, 200},
	} {
		r := httptest.NewRequest("GET", c.path, nil)
		for _, a := range c.admins {
			r.Header.Add("X-Trim-Isadmin", a)
		}
		if c.auth != "" {
			r.Header.Set("Authorization", c.auth)
		}
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, r)
		if rec.Code != c.want {
			t.Errorf("%s: got %d, want %d", c.path, rec.Code, c.want)
		}
	}
}

func TestLxcDemoCannotUseKvmMutationRoutes(t *testing.T) {
	s, err := NewServer(Config{Root: t.TempDir(), Key: testKey, Runtime: "lxc", Demo: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/api/v1/instances", "/api/v1/import"} {
		if r := runRequest(t, s, http.MethodPost, path, "{}", testKey); r.Code != http.StatusConflict {
			t.Errorf("LXC demo must not call KVM flow %s: %d", path, r.Code)
		}
	}
	if _, err = NewServer(Config{Root: t.TempDir(), Key: testKey, Runtime: "lxc", Live: true}); err == nil {
		t.Fatal("an embedded caller must not enable unimplemented LXC mutations")
	}
}
