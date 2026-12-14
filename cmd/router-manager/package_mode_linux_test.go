package main

import (
	"flag"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"fnos-router/internal/lxcreview"
)

// Exercise run() with the actual CLI parser and a marker, but never use a
// real package, listener or key: a regular-file sentinel also blocks mkdir.
func TestFPKMarkerNeverFallsBackToStandalone(t *testing.T) {
	old, oldArgs := flag.CommandLine, os.Args
	t.Cleanup(func() { flag.CommandLine, os.Args = old, oldArgs })
	work := t.TempDir()
	root := filepath.Join(work, "sentinel")
	if err := os.WriteFile(root, []byte("unchanged"), 0600); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(work, "app.sock")
	t.Setenv("FNOS_MANAGER_INSTANCE", "fixture")
	base := []string{"router-manager", "--data-dir", root, "--gateway-prefix", "/app/fnos-router", "--runtime", "lxc", "--socket", socket}
	for _, args := range [][]string{
		base[:3], base[:7], append(base[:3:3], base[5:]...),
		append(base, "--listen", "127.0.0.1:0"), append(base, "--demo"),
		append(base, "--token-file", root), append(base, "--runtime", "kvm"),
		append(base, "--runtime", "kvm", "--enable-live"), append(base, "--enable-live=false"),
		append(base, "--socket", filepath.Join(work, "other.sock")), append(base, "other"),
	} {
		flag.CommandLine = flag.NewFlagSet("router-manager", flag.ContinueOnError)
		os.Args = args
		if err := run(); err != errFPKMode {
			t.Fatalf("unexpected package mode for %s: %v", strings.Join(args, " "), err)
		}
	}
	t.Setenv("FNOS_MANAGER_INSTANCE", "")
	flag.CommandLine = flag.NewFlagSet("router-manager", flag.ContinueOnError)
	os.Args = base
	if err := run(); err != errFPKMode {
		t.Fatal("empty package marker must not select standalone mode")
	}
	cfg := Config{Runtime: "lxc", Prefix: "/app/fnos-router", Root: root}
	if !validFPKLaunch(flag.CommandLine, "non-empty", cfg, socket) {
		t.Fatal("normal gateway options rejected before lease validation")
	}
	if b, err := os.ReadFile(root); err != nil || string(b) != "unchanged" {
		t.Fatal("startup should not write before rejecting a bad launch")
	}
}

// A developer-created gateway with the same URL and both headers is not
// a verified FPK launch. A display-only package also has no review route.
func TestReviewNeedsPackageLeaseAndFullCredentials(t *testing.T) {
	for _, fpk := range []bool{false, true} {
		s, err := NewServer(Config{Root: t.TempDir(), Key: testKey, Runtime: "lxc", Gateway: true, Prefix: "/app/fnos-router", fpk: fpk})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(s.cancelJobs)
		s.panelRead = func() guestObservation { return noPanelEvidence("not-configured") }
		if fpk {
			if s.review.client == nil {
				t.Fatal("missing package path")
			}
			s.restrictReview(lxcreview.DisplayOnly)
			s.restrictReview(lxcreview.ReviewAccount)
		}
		if s.review.client != nil {
			t.Fatal("opened unverified or previously disabled handoff")
		}
		rec := reviewRequest(s, "GET", "", func(r *http.Request) { r.URL.Path = "/app/fnos-router/api/v1/instances" })
		if rec.Code != 200 || strings.Contains(rec.Body.String(), "reviewProtocol") || !strings.Contains(rec.Body.String(), "unavailable") {
			t.Fatal("incorrect display-only surface")
		}
		for _, method := range []string{"GET", "POST"} {
			if rec := reviewRequest(s, method, "", nil); rec.Code != 409 {
				t.Fatal("unexpected review access")
			}
		}
	}
}
