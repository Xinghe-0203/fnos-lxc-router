package lxcprobe

import (
	"context"
	"errors"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"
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

func TestFPKNoIncusDial(t *testing.T) {
	for _, tc := range []struct {
		name        string
		ovs, client bool
	}{
		{"client only", false, true}, {"with OVS", true, true}, {"no client", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, files := networkFixture(t)
			delete(files, "usr/bin/lxc-start") // No fallback, no OS user lookup.
			if !tc.client {
				delete(files, "usr/bin/incus")
			}
			if !tc.ovs {
				delete(files, "usr/bin/ovs-vsctl")
			}
			apiCalls, runs := 0, 0
			s.incus = func(context.Context) error { apiCalls++; return nil }
			s.listOVS = func(ctx context.Context, path string) (string, error) {
				return runBridgeQuery(ctx, path, func(cmd *exec.Cmd) error {
					runs++
					if !tc.ovs || !slices.Equal(cmd.Args, []string{"/usr/bin/ovs-vsctl", "--timeout=4", "--dry-run", "--no-wait", "--real", "list-br"}) {
						t.Fatalf("unexpected process: %v", cmd.Args)
					}
					_, err := cmd.Stdout.Write([]byte("lan0\n"))
					return err
				})
			}
			pkg := s.forFPK()
			ctx := t.Context()
			report := pkg.Preflight(ctx)
			check(t, report, "incus-api", unknown)
			if tc.client {
				check(t, report, "incus-client", available)
			}
			if report.Ready || report.Backend != "" {
				t.Fatalf("client alone selected a backend: %+v", report)
			}
			for _, c := range report.Checks {
				if c.ID == "incus-api" && (c.Detail != incusNotProbed || !c.Optional) {
					t.Fatal("absent or misleading package evidence:", c)
				}
			}
			plan, err := pkg.PreviewNetwork(ctx, "lan0", candidate())
			if apiCalls != 0 {
				t.Fatalf("package queried the Incus API %d times", apiCalls)
			}
			if tc.ovs {
				if err != nil || plan.Backend != "" || plan.Network == nil || runs != 2 || !slices.Contains(plan.Warnings, incusNotProbed) {
					t.Fatalf("read-only OVS plan: %+v, %v, runs=%d", plan, err, runs)
				}
			} else if err == nil || runs != 0 {
				t.Fatalf("missing OVS: %v, runs=%d", err, runs)
			}
			// Restrict a copy, not the independent local probe.
			if tc.client {
				if direct := s.probe(ctx); direct.Backend != "incus" || apiCalls != 1 {
					t.Fatal("standalone Incus query changed")
				}
			}
		})
	}
}

func TestFPKStillRecognizesNativeLXC(t *testing.T) {
	s, _ := networkFixture(t)
	s.incus = func(context.Context) error { t.Fatal("unexpected Incus dial"); return nil }
	r := s.forFPK().Preflight(t.Context())
	if !r.Ready || r.Backend != "lxc" {
		t.Fatal(r)
	}
	check(t, r, "incus-api", unknown)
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

func TestReadOnlyBridgeQuery(t *testing.T) {
	for _, tc := range []struct {
		name, stdout string
		err          error
		want         []string
	}{
		{"empty", "", nil, nil},
		{"visible", "lan0\n", nil, []string{"lan0"}},
		{"unsupported option", "lan0\n", errors.New("unsupported option"), nil},
		{"access denied", "lan0\n", fs.ErrPermission, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _ := fixture(t)
			calls := 0
			// Inspect the production command, without starting a process.
			s.listOVS = func(ctx context.Context, path string) (string, error) {
				return runBridgeQuery(ctx, path, func(cmd *exec.Cmd) error {
					calls++
					want := []string{"/usr/bin/ovs-vsctl", "--timeout=4", "--dry-run", "--no-wait", "--real", "list-br"}
					if cmd.Path != want[0] || !slices.Equal(cmd.Args, want) {
						t.Fatalf("unexpected command: %q %q", cmd.Path, cmd.Args)
					}
					if !slices.Equal(cmd.Env, []string{"LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}) ||
						cmd.WaitDelay != 500*time.Millisecond {
						t.Fatal("unexpected subprocess environment or wait limit")
					}
					if _, err := cmd.Stdout.Write([]byte(tc.stdout)); err != nil {
						t.Fatal(err)
					}
					return tc.err
				})
			}
			names, err := s.bridges(context.Background())
			if calls != 1 || (err != nil) != (tc.err != nil) || !slices.Equal(names, tc.want) {
				t.Fatalf("calls=%d names=%v err=%v", calls, names, err)
			}
		})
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
