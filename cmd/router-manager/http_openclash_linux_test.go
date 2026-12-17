package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"fnos-router/internal/downloads"
	"fnos-router/internal/openclashmeta"
)

const inventoryEndpoint = "/app/fnos-router/api/v1/dependency-sets/openclash/inventory"

func inventoryServer(t *testing.T) *Server {
	t.Helper()
	s, err := NewServer(Config{Root: t.TempDir(), Runtime: "lxc", Gateway: true, Prefix: "/app/fnos-router", Key: testKey, fpk: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.cancelJobs)
	return s
}

func inventoryRequest(t *testing.T, s *Server, ctx context.Context, method, path, body, key string, admin, override bool) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequestWithContext(ctx, method, path, strings.NewReader(body))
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
	if strings.Contains(w.Body.String(), s.cfg.Root) || strings.Contains(w.Body.String(), testKey) || strings.Contains(w.Body.String(), "private-untrusted") ||
		(method == "POST" || w.Code < 400) && w.Header().Get("Cache-Control") != "no-store" || len(s.jobs) != 0 {
		t.Fatal("inventory leaked, cached, or scheduled work")
	}
	return w
}

func TestOpenClashInventoryRoute(t *testing.T) {
	s := inventoryServer(t)
	for _, tc := range []struct {
		suffix, body, key string
		admin, override   bool
		status            int
	}{
		{"", "", testKey, false, false, 403},
		{"", "", "", true, false, 401},
		{"", "", "wrong", true, false, 401},
		{"", "{}", testKey, true, false, 400},
		{"?", "", testKey, true, false, 400},
		{"?file=/private-untrusted", "", testKey, true, false, 400},
		{"", "", testKey, true, true, 400},
		{"", "", testKey, true, false, 422},
	} {
		if got := inventoryRequest(t, s, t.Context(), "POST", inventoryEndpoint+tc.suffix, tc.body, tc.key, tc.admin, tc.override).Code; got != tc.status {
			t.Fatalf("got %d want %d", got, tc.status)
		}
	}
	call := func(ctx context.Context) int {
		return inventoryRequest(t, s, ctx, "POST", inventoryEndpoint, "", testKey, true, false).Code
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if call(ctx) != 408 {
		t.Fatal("ignored cancellation")
	}
	s.cfg.Demo = true
	if call(t.Context()) != 409 {
		t.Fatal("allowed demo")
	}
	s.cfg.Demo = false
	s.cfg.Runtime = "kvm"
	if call(t.Context()) != 409 {
		t.Fatal("allowed KVM")
	}
	s.cfg.Runtime = "lxc"
	dir := filepath.Join(s.cfg.Root, "downloads")
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatal("unexpected cache writes", err)
	}
	// The selector only hints at a package. No cache pointer or matching
	// length alone can produce an inventory for forged or unrecognized data.
	for _, pin := range []string{strings.Repeat("f", 64), "bc958805ed17536399d07f9297b1dcdbf13d3b7c94744d42e791e3f4684008df"} {
		if err := os.WriteFile(filepath.Join(dir, "local-rootfs-x86-64.current"), []byte(pin), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "local-rootfs-x86-64-"+pin+".tar.gz"), []byte("private-untrusted"), 0600); err != nil {
			t.Fatal(err)
		}
		if call(t.Context()) != 422 {
			t.Fatal("accepted unavailable pair")
		}
	}
	for _, path := range []string{inventoryEndpoint + "/install", strings.TrimSuffix(inventoryEndpoint, "inventory") + "install"} {
		if w := inventoryRequest(t, s, t.Context(), "POST", path, "", testKey, true, false); w.Code < 400 {
			t.Fatal("exposed installation")
		}
	}
	// The static GET fallback produces a file-not-found response, not an inventory.
	if w := inventoryRequest(t, s, t.Context(), "GET", inventoryEndpoint, "", testKey, true, false); w.Code != 404 {
		t.Fatal("implicit scan")
	}
}

type noInventoryNetwork struct{ t *testing.T }

func (m noInventoryNetwork) RoundTrip(*http.Request) (*http.Response, error) {
	m.t.Fatal("unexpected HTTP fetch")
	return nil, context.Canceled
}

// Route through real FPK auth, catalog, cache and parsers with verified media
// in a separate, read-only fixture directory. No listener or live guest.
func TestOpenClashInventoryMedia(t *testing.T) {
	old := http.DefaultTransport
	http.DefaultTransport = noInventoryNetwork{t}
	t.Cleanup(func() { http.DefaultTransport = old })
	for _, env := range []string{"FNOS_OPENCLASH_FIXTURES", "FNOS_OPENCLASH_GO1269_FIXTURES"} {
		t.Run(env, func(t *testing.T) {
			base := os.Getenv(env)
			if base == "" {
				t.Skip("no offline copies supplied")
			}
			for _, tc := range []struct {
				series, format, manager string
				records                 int
			}{{"24", "ipk", "opkg", 1041}, {"25", "apk", "apk", 1065}} {
				t.Run(tc.series, func(t *testing.T) {
					s := inventoryServer(t)
					dir := filepath.Join(base, tc.series, "downloads")
					s.dl = downloads.New(dir)
					cat := inventoryRequest(t, s, t.Context(), "GET", s.cfg.Prefix+"/api/v1/dependencies", "", testKey, true, false)
					var items []dependencyItem
					if cat.Code != 200 || json.Unmarshal(cat.Body.Bytes(), &items) != nil {
						t.Fatal("no catalog")
					}
					var root, packageSHA string
					for _, a := range items {
						switch a.ID {
						case "local-rootfs-x86-64":
							if !a.Cached || a.InventoryPlugin != "openclash-"+tc.format {
								t.Fatal("no pinned plugin selection")
							}
							root = a.SHA256
						case "openclash-" + tc.format:
							if !a.Cached {
								t.Fatal("missing plugin")
							}
							packageSHA = a.SHA256
						default:
							if a.InventoryPlugin != "" {
								t.Fatal("unrelated hint")
							}
						}
					}
					w := inventoryRequest(t, s, t.Context(), "POST", inventoryEndpoint, "", testKey, true, false)
					var v openclashmeta.Report
					missing := []string{"ruby", "ruby-yaml"}
					if w.Code != 200 || strings.Contains(w.Body.String(), dir) || json.Unmarshal(w.Body.Bytes(), &v) != nil ||
						v.Scope != "offline-inventory-only" || v.RootSHA != root || root == "" || v.Plugin.SHA != packageSHA || packageSHA == "" ||
						v.Manager != tc.manager || v.Records != tc.records || v.Plugin.Format != tc.format ||
						!slices.Equal(v.MissingDeclared, missing) || !slices.Equal(v.MissingFirewall4, missing) ||
						v.OpenClashRecord || v.MihomoRecord || !slices.Contains(v.NotChecked, "publisher-signature") ||
						(tc.series == "25" && (v.GuestAPK == nil || v.GuestAPK.Status != "no-matching-guest-key" || v.GuestAPK.KeyCount != 3)) ||
						(tc.series == "24" && v.GuestAPK != nil) {
						t.Fatal("wrong result", w.Code)
					}
				})
			}
		})
	}
}
