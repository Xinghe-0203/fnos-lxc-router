package lxcseed

import (
	"context"
	"errors"
	"io"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"fnos-router/internal/guest"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func sandbox(t *testing.T) locations {
	t.Helper()
	loc := locations{anchor: t.TempDir(), admin: owner{uint32(os.Geteuid()), uint32(os.Getegid())}}
	for _, sub := range []string{seedDir, stageDir} {
		must(t, os.MkdirAll(filepath.Join(loc.anchor, "var/lib", sub), 0700))
	}
	return loc
}

func seedPath(loc locations) string { return filepath.Join(loc.anchor, "var/lib", seedDir, sourceFile) }

func scratch(t *testing.T, loc locations) string {
	t.Helper()
	stage, err := os.MkdirTemp(filepath.Join(loc.anchor, "var/lib", stageDir), ".preparing-")
	must(t, err)
	root := filepath.Join(stage, "rootfs")
	must(t, os.Mkdir(root, 0700))
	return root
}

func testRequest() Request {
	return Request{100000, 200000, guest.Network{MAC: "02:ab:cd:10:20:30", AddressMode: "dhcp"}}
}

// Only read a local, size- and digest-pinned artifact. No test downloads,
// starts, executes or follows anything in the input.
func fixture(t *testing.T) []byte {
	t.Helper()
	src := os.Getenv("OPENWRT_ROOTFS_FIXTURE")
	if src == "" {
		t.Skip("set OPENWRT_ROOTFS_FIXTURE to an independently verified 25.12.6 x86-64 tar.gz")
	}
	st, err := os.Lstat(src)
	must(t, err)
	if !st.Mode().IsRegular() || st.Size() != compressedSize {
		t.Fatal("fixture type/size mismatch")
	}
	f, err := os.OpenFile(src, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	must(t, err)
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, compressedSize+1))
	must(t, err)
	if checksum(b) != SourceSHA256 {
		t.Fatal("fixture digest mismatch")
	}
	return b
}

type lease func(context.Context, string, uint32, uint32, func(string) error) error

func (f lease) WithPreparedMapping(ctx context.Context, d string, u, g uint32, populate func(string) error) error {
	return f(ctx, d, u, g, populate)
}

func TestPinnedFixture(t *testing.T) {
	compressed := fixture(t)
	ctx := context.Background()
	loc := sandbox(t)
	must(t, os.WriteFile(seedPath(loc), compressed, 0400))
	req := testRequest()
	for _, mode := range []string{"dhcp", "static"} {
		t.Run(mode, func(t *testing.T) {
			req := req
			if mode == "static" {
				req.Network.AddressMode = mode
				req.Network.Address = "192.168.50.2/24"
				req.Network.Gateway = "192.168.50.1"
				req.Network.DNS = []string{"192.168.50.1", "1.1.1.1"}
			}
			p, err := loc.inspect(ctx, req)
			must(t, err)
			r := p.recipe
			legacy := map[string]string{
				"dhcp":   "eb90f43384bb3fa242c17baf04b048493322f0976bf2ddde0aac55e444ead2d3",
				"static": "747de08dafb3aca34d37f85400401d371b77ad56e62143b827f7d2845209c8d3",
			}
			// Recomputed independently from the upstream tar and four exact edits.
			want := map[string]string{
				"dhcp":   "ad0610ea39d00d49e18cabc1becc34a5b670ac9b8a1a213490b5b7b69be4b45a",
				"static": "990685e80300a1709eb0eab9b844e05a513e337a86464763d5a8c22615173935",
			}
			if r.Fingerprint() != want[mode] {
				t.Fatalf("recipe generation changed: %s", r.Fingerprint())
			}
			t.Logf("original=%s derived=%s recipe=%s", r.Original.SHA256, r.Derived.SHA256, r.Fingerprint())
			if len(r.Fingerprint()) != 64 || r.Fingerprint() == r.SourceSHA256 ||
				r.Original.Files != 753 || r.Original.Links != 218 || r.Original.Directories != 118 ||
				r.Derived.Files != 754 || r.Derived.Links != 216 || r.Derived.Directories != 118 ||
				r.Changes[0].Before.Kind != "absent" || r.Changes[0].After.Mode != 0600 ||
				r.Changes[1].Before.Size != 1183 || r.Changes[1].After.Mode != 0600 ||
				r.Changes[2].Before.Kind != "link" || r.Changes[2].After.Kind != "absent" ||
				r.Changes[3] != (Change{"etc/rc.d/S98sysntpd", Member{"link", 0777, 17, checksum([]byte("../init.d/sysntpd"))}, Member{Kind: "absent"}}) {
				t.Fatal("incomplete receipt")
			}
			before, err := decode(ctx, compressed)
			must(t, err)
			modifiedCount := 0
			for name, n := range before {
				if n.description() != p.tree[name].description() {
					modifiedCount++
					if name != dhcpPath && name != startupPath && name != ntpStartupPath {
						t.Fatal("unexpected change", name)
					}
				}
			}
			if modifiedCount != 3 || len(p.tree) != len(before)-1 {
				t.Fatal("unexpected edit set")
			}
			for _, name := range []string{
				"etc/rc.d/S19dnsmasq", "etc/rc.d/K85odhcpd", defaultsPath, "bin/sh", "sbin/init",
				"etc/init.d/sysntpd", "etc/capabilities/ntpd.json", "etc/init.d/dnsmasq", "sbin/ujail",
			} {
				if _, ok := p.tree[name]; !ok {
					t.Fatal("lost member", name)
				}
			}
			denied := errors.New("mock mapping not provisioned")
			attempts := 0
			runtime := lease(func(_ context.Context, d string, u, g uint32, run func(string) error) error {
				attempts++
				if d != r.Fingerprint() || u != req.UIDBase || g != req.GIDBase || run == nil {
					t.Fatal("wrong lock binding")
				}
				return denied
			})
			if got, e := loc.prepare(ctx, runtime, req, SourceSHA256); e != ErrApproval || got != (Recipe{}) || attempts != 0 {
				t.Fatal("raw archive approved derivative")
			}
			if got, e := loc.prepare(ctx, runtime, req, legacy[mode]); e != ErrApproval || got != (Recipe{}) || attempts != 0 {
				t.Fatal("v1 approval reached v2 staging")
			}
			if got, e := loc.prepare(ctx, runtime, req, r.Fingerprint()); e != denied || got != (Recipe{}) || attempts != 1 {
				t.Fatal("lock failure hidden", e)
			}

			// Exercise actual file creation as the current unprivileged test
			// user. No subuid/subgid delegation or native runtime is assumed.
			root := scratch(t, loc)
			must(t, loc.materialize(ctx, root, p.tree, loc.admin))
			if e := loc.materialize(ctx, root, p.tree, loc.admin); e != ErrStage {
				t.Fatal("overwrote nonempty root", e)
			}
			net, dhcp, err := guest.InitialLAN(req.Network)
			must(t, err)
			for name, want := range map[string]string{networkPath: net, dhcpPath: dhcp} {
				got, err := os.ReadFile(filepath.Join(root, name))
				must(t, err)
				if string(got) != want {
					t.Fatal("UCI readback mismatch")
				}
			}
			if !strings.Contains(dhcp, "option piodir '/tmp/odhcpd-piodir'") || !strings.Contains(dhcp, "option hostsdir '/tmp/hosts'") {
				t.Fatal("vendor defaults missing")
			}
			for _, name := range []string{startupPath, ntpStartupPath} {
				if _, e := os.Lstat(filepath.Join(root, name)); !errors.Is(e, os.ErrNotExist) {
					t.Fatal("startup link present", name)
				}
			}
			for _, name := range []string{"etc/mtab", "etc/resolv.conf", "bin/sh", "etc/rc.d/K85odhcpd"} {
				link, e := os.Readlink(filepath.Join(root, name))
				must(t, e)
				if link != string(before[name].data) {
					t.Fatal("link changed", name)
				}
			}
			count := 0
			err = filepath.Walk(root, func(file string, st os.FileInfo, err error) error {
				if err != nil {
					return err
				}
				name, e := filepath.Rel(root, file)
				if e != nil {
					return e
				}
				n, ok := p.tree[name]
				if !ok || !memberOK(st, n, loc.admin, identityOf(st).Dev) {
					t.Fatal("unsealed member", name)
				}
				count++
				return nil
			})
			must(t, err)
			if count != entries-1 {
				t.Fatal("missing members", count)
			}
			after, err := os.ReadFile(seedPath(loc))
			must(t, err)
			if checksum(after) != SourceSHA256 {
				t.Fatal("modified source")
			}
		})
	}
}

func TestPinnedFixtureRejectsUnreviewedChanges(t *testing.T) {
	ctx := context.Background()
	compressed := fixture(t)
	original, e := decode(ctx, compressed)
	must(t, e)
	sum := inventory(original, owner{})
	for name, change := range map[string]func(tree){
		"preconfigured-network":   func(tr tree) { tr[networkPath] = node{"file", 0600, nil} },
		"mode":                    func(tr tree) { a := tr[dhcpPath]; a.mode = 0644; tr[dhcpPath] = a },
		"defaults-edited":         func(tr tree) { tr[defaultsPath] = node{"file", 0755, []byte("different script")} },
		"link-repointed":          func(tr tree) { tr[startupPath] = node{"link", 0777, []byte("../init.d/network")} },
		"link-missing":            func(tr tree) { delete(tr, startupPath) },
		"ntp-link-repointed":      func(tr tree) { tr[ntpStartupPath] = node{"link", 0777, []byte("../init.d/network")} },
		"ntp-link-missing":        func(tr tree) { delete(tr, ntpStartupPath) },
		"ntp-duplicate-start":     func(tr tree) { tr["etc/rc.d/S99sysntpd"] = tr[ntpStartupPath] },
		"ntp-policy-changed":      func(tr tree) { tr["etc/capabilities/ntpd.json"] = node{"file", 0644, []byte("{}")} },
		"vendor-shutdown-missing": func(tr tree) { delete(tr, "etc/rc.d/K85odhcpd") },
		"other-bytes": func(tr tree) {
			a := tr["bin/busybox"]
			a.data = append([]byte(nil), a.data...)
			a.data[0] ^= 1
			tr["bin/busybox"] = a
		},
	} {
		t.Run(name, func(t *testing.T) {
			tr := maps.Clone(original)
			change(tr)
			r, output, e := derive(tr, testRequest())
			if e != ErrSeed || output != nil || r != (Recipe{}) {
				t.Fatalf("unreviewed change accepted: %v", e)
			}
		})
	}
	if sum != inventory(original, owner{}) {
		t.Fatal("modified original fixture")
	}
	// Even a byte-identical replacement under the exclusive lease invalidates this plan.
	loc := sandbox(t)
	path := seedPath(loc)
	must(t, os.WriteFile(path, compressed, 0400))
	req := testRequest()
	approved, e := loc.inspect(ctx, req)
	must(t, e)
	root := scratch(t, loc)
	runtime := lease(func(_ context.Context, _ string, _, _ uint32, run func(string) error) error {
		must(t, os.Rename(path, path+".old"))
		must(t, os.WriteFile(path, compressed, 0400))
		return run(root)
	})
	got, e := loc.prepare(ctx, runtime, req, approved.recipe.Fingerprint())
	if got != (Recipe{}) || e != ErrSeed {
		t.Fatal("accepted new generation", e)
	}
	list, e := os.ReadDir(root)
	must(t, e)
	if len(list) != 0 {
		t.Fatal("wrote from invalidated generation")
	}
}
