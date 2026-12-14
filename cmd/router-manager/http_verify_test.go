package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Exercise the actual manager and mux, without a listener or any download.
// A synthetic sparse file of the right length must not pass its pinned digest.
func TestVerifyCacheRoute(t *testing.T) {
	s, err := NewServer(Config{Root: t.TempDir(), Key: testKey, Runtime: "lxc"})
	if err != nil {
		t.Fatal(err)
	}
	defer s.cancelJobs()
	const endpoint = "/api/v1/dependencies/openclash-ipk/verify"
	for _, tc := range []struct {
		path, body, key string
		code            int
	}{
		{endpoint, "", "", 401},
		{endpoint, "", "bad", 401},
		{endpoint, "", testKey, 404},
		{endpoint, "{}", testKey, 400},
		{endpoint + "?url=not-accepted", "", testKey, 400},
		{"/api/v1/dependencies/unknown/verify", "", testKey, 400},
		{"/api/v1/dependencies/local-rootfs-x86-64/verify", "", testKey, 400},
	} {
		rec := runRequest(t, s, http.MethodPost, tc.path, tc.body, tc.key)
		if rec.Code != tc.code || strings.Contains(rec.Body.String(), s.cfg.Root) {
			t.Fatalf("%s: %d %s", tc.path, rec.Code, rec.Body)
		}
	}
	override := httptest.NewRequest(http.MethodPost, endpoint, nil)
	override.Header.Set("Authorization", "Bearer "+testKey)
	override.Header.Set("X-Artifact-SHA256", strings.Repeat("0", 64))
	blocked := httptest.NewRecorder()
	s.ServeHTTP(blocked, override)
	if blocked.Code != 400 {
		t.Fatal(blocked.Code)
	}
	s.cfg.Demo = true
	if r := runRequest(t, s, http.MethodPost, endpoint, "", testKey); r.Code != 409 {
		t.Fatal(r.Code)
	}
	s.cfg.Demo = false
	s.cfg.Gateway = true
	if r := runRequest(t, s, http.MethodPost, endpoint, "", testKey); r.Code != 403 {
		t.Fatal(r.Code)
	}
	s.cfg.Gateway = false
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, endpoint, nil)
	req.Header.Set("Authorization", "Bearer "+testKey)
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if rec.Code != 408 {
		t.Fatal(rec.Code)
	}
	for _, a := range s.dl.Catalog() {
		if a.ID != "openclash-ipk" {
			continue
		}
		path := filepath.Join(s.cfg.Root, "downloads", a.ID+"-"+a.SHA256+"."+a.Format)
		if err := os.WriteFile(path, nil, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Truncate(path, a.Size); err != nil {
			t.Fatal(err)
		}
		r := runRequest(t, s, http.MethodPost, endpoint, "", testKey)
		if r.Code != 422 || !strings.Contains(r.Body.String(), "SHA-256") || strings.Contains(r.Body.String(), s.cfg.Root) {
			t.Fatal(r.Code, r.Body)
		}
		return
	}
	t.Fatal("missing pinned package")
}
