package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRestartListsOnlyPrivateManagedArchives(t *testing.T) {
	root := t.TempDir()
	cfg := Config{Root: root, Key: strings.Repeat("x", 32), Runtime: "kvm", Demo: true}
	if _, err := NewServer(cfg); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, "exports")
	now := time.Now().Truncate(time.Second).UTC()
	first, second := strings.Repeat("a", 24), strings.Repeat("b", 24)
	badPerm, incomplete := strings.Repeat("c", 24), strings.Repeat("d", 24)
	linked, shared := strings.Repeat("e", 24), strings.Repeat("f", 24)
	write := func(name string, perm os.FileMode) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte("archive fixture"), perm); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(filepath.Join(dir, name), perm); err != nil {
			t.Fatal(err)
		}
	}
	write(first+".fnrb", 0600)
	write(second+".fnrb", 0600)
	write(badPerm+".fnrb", 0644)
	write(incomplete+".fnrb.partial", 0600)
	write("unmanaged.fixture", 0600)
	if err := os.Symlink(first+".fnrb", filepath.Join(dir, linked+".fnrb")); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(dir, "unmanaged.fixture"), filepath.Join(dir, shared+".fnrb")); err != nil {
		t.Fatal(err)
	}
	for i, id := range []string{first, second} {
		mtime := now.Add(time.Duration(i) * time.Second)
		if err := os.Chtimes(filepath.Join(dir, id+".fnrb"), mtime, mtime); err != nil {
			t.Fatal(err)
		}
	}
	s, err := NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	get := func(path string, auth bool) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, "/api/v1/"+path, nil)
		if auth {
			r.Header.Set("Authorization", "Bearer "+cfg.Key)
		}
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w
	}
	if w := get("exports", false); w.Code != 401 {
		t.Fatal(w.Code)
	}
	w := get("exports", true)
	var listing struct {
		Exports   []exportEntry
		Limit     int
		Truncated bool
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &listing) != nil ||
		listing.Limit != exportRetention || listing.Truncated || len(listing.Exports) != 2 ||
		listing.Exports[0].ID != second || !listing.Exports[0].ModifiedAt.Equal(now.Add(time.Second)) ||
		listing.Exports[1].ID != first || listing.Exports[1].SizeBytes != int64(len("archive fixture")) {
		t.Fatalf("unexpected listing status or metadata: %d", w.Code)
	}
	for _, id := range []string{badPerm, incomplete, linked, shared, "not-an-id"} {
		if w := get("exports/"+id, true); w.Code != 404 {
			t.Fatal(w.Code)
		}
	}
	if w := get("exports/"+first, true); w.Code != 200 || w.Body.String() != "archive fixture" {
		t.Fatal(w.Code)
	}
	cfg.Runtime = "lxc"
	s, err = NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"exports", "exports/" + first} {
		if w := get(path, true); w.Code != 404 {
			t.Fatal(w.Code)
		}
	}
}

func TestPublishingDoesNotReplaceExistingArchive(t *testing.T) {
	dir := t.TempDir()
	f, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	dst := filepath.Join(dir, strings.Repeat("a", 24)+".fnrb")
	if err := os.WriteFile(dst, []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst+".partial", []byte("new draft"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := publishExport(f, dst); err == nil {
		t.Fatal("unexpected replacement")
	}
	if got, err := os.ReadFile(dst); err != nil || string(got) != "original" {
		t.Fatal("published archive changed", err)
	}
}
