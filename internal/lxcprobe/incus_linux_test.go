package lxcprobe

import (
	"context"
	"io"
	"io/fs"
	"net/http"
	"strings"
	"testing"
	"testing/fstest"
)

type localTransport func(*http.Request) (*http.Response, error)

func (f localTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestLocalIncusReadOnlyAndNoRedirects(t *testing.T) {
	trusted := `{"type":"sync","metadata":{"auth":"trusted","environment":{"server":"incus"}}}`
	for _, tc := range []struct {
		code int
		body string
		ok   bool
	}{
		{200, trusted, true}, {200, strings.Replace(trusted, "trusted", "untrusted", 1), false},
		{200, strings.Replace(trusted, "incus", "other", 1), false}, {200, "invalid", false},
		{302, trusted, false}, {403, trusted, false}, {200, strings.Repeat(" ", 1<<20) + trusted, false},
	} {
		count := 0
		err := checkLocalAPI(context.Background(), localTransport(func(r *http.Request) (*http.Response, error) {
			count++
			if r.Method != http.MethodGet || r.URL.String() != "http://unix.socket/1.0" || r.Body != nil {
				t.Fatal("unexpected request", r)
			}
			return &http.Response{StatusCode: tc.code, Header: http.Header{"Location": []string{"https://example.invalid/"}}, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
		}))
		if (err == nil) != tc.ok || count != 1 {
			t.Fatalf("status %d count %d: %v", tc.code, count, err)
		}
	}
}

func TestIncusOptionalBackend(t *testing.T) {
	s, f := fixture(t)
	f["usr/bin/incus"] = &fstest.MapFile{Mode: 0755}
	delete(f, "usr/bin/lxc-start")
	s.incus = func(context.Context) error { return nil }
	r := s.probe(context.Background())
	if !r.Ready || r.Backend != "incus" {
		t.Fatal(r)
	}
	check(t, r, "incus-client", available)
	check(t, r, "incus-api", available)
	p, e := s.plan(r, "lan0", "test", "12345")
	if e != nil || !p.Unprivileged || !p.Isolated || !strings.Contains(p.UIDMap, "Incus") || !strings.Contains(p.GIDMap, "65536") {
		t.Fatal(p, e)
	}
	s.incus = func(context.Context) error { return fs.ErrPermission }
	r = s.probe(context.Background())
	if r.Ready || r.Backend != "" {
		t.Fatal("unverified daemon selected")
	}
	check(t, r, "incus-api", unknown)
}

func TestPreviewDoesNotAllocateOrExposeOtherIDs(t *testing.T) {
	s, f := fixture(t)
	f["etc/subuid"] = &fstest.MapFile{Data: []byte("other:900000:65536\ntest:0:65536\ntest:150000:65536\n")}
	f["etc/subgid"] = &fstest.MapFile{Data: []byte("12345:200000:65536\n")}
	r := s.probe(context.Background())
	if r.Backend != "lxc" {
		t.Fatal(r)
	}
	p, e := s.plan(r, "lan0", "test", "12345")
	if e != nil || p.UIDMap != "0–65535 → 150000–215535（候选）" || p.GIDMap != "0–65535 → 200000–265535（候选）" {
		t.Fatal(p, e)
	}
	if _, e = s.plan(r, "br-local", "test", "12345"); e == nil {
		t.Fatal("unverified bridge")
	}
	if _, e = Preview(context.Background(), "lan0;echo"); e == nil {
		t.Fatal("invalid bridge")
	}
	for _, v := range []string{"test:4294967200:65536", "test:100000:1", "other:200000:65536", "test:0:65536", "test::0"} {
		if subordinateRange(v, "test", "12345") != "" {
			t.Fatal("unsafe allocation", v)
		}
	}
}
