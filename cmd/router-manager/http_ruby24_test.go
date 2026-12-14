package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"fnos-router/internal/downloads"
)

func TestRuby24AuthenticatedManager(t *testing.T) {
	const prefix = "/app/fnos-router"
	const group = prefix + "/api/v1/dependency-sets/openwrt-24-ruby/"
	s, err := NewServer(Config{Root: t.TempDir(), Runtime: "lxc", Gateway: true, Prefix: prefix, Key: testKey, fpk: true})
	if err != nil {
		t.Fatal(err)
	}
	defer s.cancelJobs()
	request := func(ctx context.Context, path, body, key string, admin, override bool) *httptest.ResponseRecorder {
		r := httptest.NewRequestWithContext(ctx, http.MethodPost, path, strings.NewReader(body))
		if key != "" {
			r.Header.Set("Authorization", "Bearer "+key)
		}
		if admin {
			r.Header.Set("X-Trim-Isadmin", "true")
		}
		if override {
			r.Header.Set("X-Artifact-SHA256", strings.Repeat("a", 64))
		}
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if strings.Contains(w.Body.String(), s.cfg.Root) || strings.Contains(w.Body.String(), testKey) {
			t.Fatal("response leaked private data")
		}
		return w
	}
	ctx := t.Context()
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	for _, action := range []string{"download", "verify"} {
		path := group + action
		if request(ctx, path, "", testKey, false, false).Code != 403 ||
			request(ctx, path, "", "", true, false).Code != 401 ||
			request(ctx, path, "", "wrong", true, false).Code != 401 ||
			request(ctx, path, "{}", testKey, true, false).Code != 400 ||
			request(ctx, path+"?url=anything", "", testKey, true, false).Code != 400 ||
			request(ctx, path, "", testKey, true, true).Code != 400 ||
			request(canceled, path, "", testKey, true, false).Code != 408 {
			t.Fatalf("%s gate failed", action)
		}
		s.cfg.Demo = true
		if request(ctx, path, "", testKey, true, false).Code != 409 {
			t.Fatal("demo cache allowed")
		}
		s.cfg.Demo = false
		s.cfg.Runtime = "kvm"
		if request(ctx, path, "", testKey, true, false).Code != 409 {
			t.Fatal("wrong runtime allowed")
		}
		s.cfg.Runtime = "lxc"
	}
	if w := request(ctx, group+"install", "", testKey, true, false); w.Code < 400 {
		t.Fatal("install route must not exist")
	}
	if w := request(ctx, group+"verify", "", testKey, true, false); w.Code != 200 {
		t.Fatal(w.Code)
	} else {
		var result downloads.Ruby24Scan
		if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil || result.IndexSHA != downloads.Ruby24IndexSHA || len(result.Files) != 11 {
			t.Fatal("incomplete receipt", err)
		}
		for i, p := range downloads.Ruby24Packages() {
			if result.Files[i].ID != p.ID || result.Files[i].State != "missing" {
				t.Fatal("incorrect missing entry")
			}
		}
	}
	if len(s.jobs) != 0 {
		t.Fatal("read or bad request queued a download")
	}
}

// The real manager accepts a job, not a blanket success. A synthetic remote
// response of the exact pinned length must still be rejected for its digest.
// No live socket is used by this process.
type failedRubyTransport struct{ calls []string }

func (f *failedRubyTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	f.calls = append(f.calls, r.URL.String())
	n := downloads.Ruby24Packages()[0].Size
	return &http.Response{StatusCode: 200, ContentLength: n, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(strings.Repeat("x", int(n))))}, nil
}
func TestRuby24DownloadJob(t *testing.T) {
	transport := new(failedRubyTransport)
	old := http.DefaultTransport
	http.DefaultTransport = transport
	defer func() { http.DefaultTransport = old }()
	s, err := NewServer(Config{Root: t.TempDir(), Key: testKey, Runtime: "lxc"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		for _, done := range s.stopJobs() {
			<-done
		}
	}()
	w := runRequest(t, s, "POST", "/api/v1/dependency-sets/openwrt-24-ruby/download", "", testKey)
	var job Job
	if w.Code != 202 || json.Unmarshal(w.Body.Bytes(), &job) != nil || job.Kind != "download" || job.Status != "running" || len(job.ID) != 24 {
		t.Fatalf("unexpected queue reply: %d %s", w.Code, w.Body)
	}
	running, ok := s.jobInfo(job.ID)
	if !ok {
		t.Fatal("job not found")
	}
	select {
	case <-running.finished:
	case <-time.After(5 * time.Second):
		t.Fatal("pending job timeout")
	}
	r := runRequest(t, s, "GET", "/api/v1/jobs/"+job.ID, "", testKey)
	if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &job) != nil || job.Status != "failed" || strings.Contains(job.Error, s.cfg.Root) || strings.Contains(job.Error, "https://") || !strings.Contains(job.Error, "libruby3.3") {
		t.Fatal("invalid failure receipt", job)
	}
	if len(transport.calls) != 1 || transport.calls[0] != downloads.Ruby24Packages()[0].URL {
		t.Fatal("unexpected retry or URL")
	}
	for _, p := range s.dl.Catalog() {
		if p.Cached {
			t.Fatal("bad package published")
		}
	}
}
