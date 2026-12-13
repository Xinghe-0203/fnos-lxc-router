package lxcprobe

import (
	"context"
	"errors"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
)

func TestSocketGuard(t *testing.T) {
	for _, tc := range []struct {
		mode    fs.FileMode
		uid     uint32
		allowed bool
	}{
		{fs.ModeSocket | 0660, 0, true}, {fs.ModeSocket | 0600, 0, true},
		{fs.ModeSocket | 0666, 0, false}, {fs.ModeSocket | 0660, 1001, false},
		{fs.ModeSymlink | 0777, 0, false}, {0644, 0, false},
	} {
		if trustedSocket(tc.mode, tc.uid) != tc.allowed {
			t.Fatalf("%+v", tc)
		}
	}
	// No real connection, Unix socket or system service is involved.
	c, peer := net.Pipe()
	defer c.Close()
	defer peer.Close()
	if !errors.Is(checkPeer(c), errInsecureSocket) {
		t.Fatal("non-Unix transport accepted")
	}
}

func TestSkipAdminSocketWithoutClient(t *testing.T) {
	s, _ := fixture(t)
	s.incus = func(context.Context) error { t.Fatal("unnecessary high-privilege socket access"); return nil }
	r := s.probe(context.Background())
	check(t, r, "incus-client", missing)
	check(t, r, "incus-api", unknown)
	if r.Backend != "lxc" || !r.Ready {
		t.Fatal(r)
	}
}

func TestCancelledProbeAvoidsSubprocessAndAPI(t *testing.T) {
	s, f := fixture(t)
	f["usr/bin/incus"] = &fstest.MapFile{Mode: 0755}
	s.incus = func(context.Context) error { t.Fatal("API called"); return nil }
	s.listOVS = func(context.Context, string) (string, error) { t.Fatal("OVS called"); return "", nil }
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r := s.probe(ctx)
	if r.Ready {
		t.Fatal("cancelled result considered complete")
	}
	check(t, r, "probe", unknown)
}

func TestBoundedOVSAndUntrustedLocation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	b := &commandOutput{cancel: cancel}
	if _, e := b.Write(make([]byte, maxOVSBytes)); e != nil {
		t.Fatal(e)
	}
	if n, e := b.Write([]byte("x")); e == nil || n != 0 || ctx.Err() == nil || len(b.buf) != maxOVSBytes {
		t.Fatal("output limit not enforced")
	}
	path := filepath.Join(t.TempDir(), "ovs-vsctl")
	if e := os.WriteFile(path, []byte("not an executable"), 0755); e != nil {
		t.Fatal(e)
	}
	if _, e := trustedOVS(path); !errors.Is(e, fs.ErrPermission) {
		t.Fatal("non-system location", e)
	}
}

func TestNamespaceLimitsAndPartialModuleEvidence(t *testing.T) {
	s, f := fixture(t)
	f["proc/sys/user/max_user_namespaces"] = &fstest.MapFile{Data: []byte("0\n")}
	f["proc/sys/user/max_net_namespaces"] = &fstest.MapFile{Data: []byte("1\n")}
	f["sys/module/nft_socket/initstate"] = &fstest.MapFile{Data: []byte("coming\n")}
	r := s.probe(context.Background())
	check(t, r, "userns", missing)
	check(t, r, "netns", available)
	check(t, r, "nft_socket", unknown)
	p, e := s.plan(r, "lan0", "router", "1234")
	warning := strings.Join(p.Warnings, " ")
	if e != nil || !strings.Contains(warning, "当前缺项：userns") || !strings.Contains(warning, "待核实：nft_socket") ||
		!strings.Contains(warning, "lxc-usernet") || strings.Contains(warning, "incus-api") {
		t.Fatal(p, e)
	}
	delete(f, "sys/module/nft_socket/initstate")
	check(t, s.probe(context.Background()), "nft_socket", unknown)
}

func TestConflictingSubIDNotOffered(t *testing.T) {
	for _, other := range []string{"other:140000:10001", "other:215535:1", "someone:150000:65536"} {
		if subordinateRange("router:150000:65536\n"+other, "router", "1234") != "" {
			t.Fatal("overlapping allocation proposed")
		}
	}
	if subordinateRange("router:150000:65536\nother:215536:65536", "router", "1234") == "" {
		t.Fatal("adjacent non-overlapping allocation rejected")
	}
}
