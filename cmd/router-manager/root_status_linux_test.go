package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"fnos-router/internal/lxcprobe"
	"fnos-router/internal/lxcreview"
)

func TestRootStatusOnlyAuthorizedUnparameterizedFPK(t *testing.T) {
	s, err := NewServer(Config{Root: t.TempDir(), Prefix: "/app/fnos-router", Key: testKey, Runtime: "lxc", Gateway: true, fpk: true})
	if err != nil {
		t.Fatal(err)
	}
	s.lxcProbe = func(context.Context) lxcprobe.Report { return lxcprobe.Report{} }
	calls := 0
	s.rootProbe = func(ctx context.Context) (rootEvidence, error) {
		calls++
		if deadline, set := ctx.Deadline(); !set || time.Until(deadline) > 1500*time.Millisecond {
			t.Fatal("root check missing deadline")
		}
		return rootEvidence{LXCInstalled: true, StorageReady: true}, nil
	}
	request := func(method, suffix, body, key string, admin bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "/app/fnos-router/api/v1/status"+suffix, strings.NewReader(body))
		if admin {
			req.Header.Set("X-Trim-Isadmin", "true")
		}
		if key != "" {
			req.Header.Set("Authorization", "Bearer "+key)
		}
		out := httptest.NewRecorder()
		s.ServeHTTP(out, req)
		return out
	}
	for _, tc := range []struct {
		method, suffix, body, key string
		admin                     bool
		status                    int
	}{
		{"GET", "", "", testKey, false, 403},
		{"GET", "", "", "", true, 401},
		{"GET", "?bridge=lan", "", testKey, true, 200},
		{"GET", "", "unexpected", testKey, true, 200},
		{"POST", "", "", testKey, true, 405},
		{"HEAD", "", "", testKey, true, 200},
	} {
		if r := request(tc.method, tc.suffix, tc.body, tc.key, tc.admin); r.Code != tc.status || strings.Contains(r.Body.String(), `"state":"observed"`) {
			t.Fatalf("unexpected root observation for %s: %d", tc.method, r.Code)
		}
	}
	if calls != 0 {
		t.Fatal("unauthorized or parameterized request invoked root probe")
	}
	var got struct {
		Local rootStatus `json:"localBackend"`
	}
	req := request("GET", "", "", testKey, true)
	if err := json.Unmarshal(req.Body.Bytes(), &got); err != nil || got.Local.Scope != "local-preflight-only" ||
		got.Local.State != "observed" || got.Local.Evidence == nil || *got.Local.Evidence != (rootEvidence{LXCInstalled: true, StorageReady: true}) || calls != 1 {
		t.Fatalf("bad bounded view: %s", req.Body)
	}
	s.rootCheck.Lock()
	req = request("GET", "", "", testKey, true)
	s.rootCheck.Unlock()
	if calls != 1 || !strings.Contains(req.Body.String(), `"state":"unavailable"`) || strings.Contains(req.Body.String(), `"evidence"`) {
		t.Fatal("contended check retained a positive result")
	}
	s.rootProbe = func(context.Context) (rootEvidence, error) {
		return rootEvidence{LXCInstalled: true}, errors.New("/private/socket/secret")
	}
	req = request("GET", "", "", testKey, true)
	if !strings.Contains(req.Body.String(), `"state":"unavailable"`) || strings.Contains(req.Body.String(), "secret") || strings.Contains(req.Body.String(), `"evidence"`) {
		t.Fatal("unavailable checker leaked a low-level error or stale evidence")
	}
	s.cfg.fpk = false
	req = request("GET", "", "", testKey, true)
	if strings.Contains(req.Body.String(), `"localBackend"`) {
		t.Fatal("standalone response exposed root backend")
	}
	if request(http.MethodGet, "", "", testKey, true).Code != http.StatusOK {
		t.Fatal("root status disabled should not take the dashboard down")
	}
}

func TestRootStatusManualOptInIsNotAuthority(t *testing.T) {
	for _, tc := range []struct {
		fpk     bool
		profile string
		account lxcreview.Account
		want    bool
	}{
		{true, "", lxcreview.ReviewAccount, false},
		{true, "manual-admin", lxcreview.DisplayOnly, false},
		{true, "manual-admin", lxcreview.UnsafeAccount, false},
		{false, "manual-admin", lxcreview.ReviewAccount, false},
		{true, "manual-admin ", lxcreview.ReviewAccount, false},
		{true, "manual-admin", lxcreview.ReviewAccount, true},
	} {
		s := Server{cfg: Config{fpk: tc.fpk}}
		s.bindRootProbe(tc.account, tc.profile)
		if (s.rootProbe != nil) != tc.want {
			t.Fatalf("bad root monitor eligibility %+v", tc)
		}
	}
}
