package openclashmeta

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"fnos-router/internal/lxclocal"
	"fnos-router/internal/lxcseed"
)

func guestDiskFixture24(t *testing.T) (string, guestDisk24) {
	t.Helper()
	name := t.TempDir()
	root, err := os.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	return name, guestDisk24{root, lxclocal.Mapping{UIDBase: uint32(os.Geteuid()), GIDBase: uint32(os.Getegid())}}
}
func TestLXC24Staging(t *testing.T) {
	for _, edit := range []string{"before", "empty", "good", "extra", "linked", "folder-link", "fifo", "symlink", "missing", "edited", "wrong-owner", "mode", "suid", "size", "cleanup", "reused"} {
		t.Run(edit, func(t *testing.T) {
			where, d := guestDiskFixture24(t)
			ok := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			ctx := t.Context()
			w := guestCheck24{ticket: [16]byte{5}, stage: makeDir24}
			dir := filepath.Join(where, stageDir24(w.ticket))
			ok(os.Mkdir(filepath.Join(where, "tmp"), 0700))
			if !d.spool(ctx, w) {
				t.Fatal("pristine refused")
			}
			ok(os.Mkdir(dir, 0700))
			if edit == "before" || edit == "reused" {
				if edit == "reused" {
					w.stage = 0
					w.installed = true
				}
				if d.spool(ctx, w) {
					t.Fatal("unexpected staging directory")
				}
				return
			}
			w.stage = stage24
			if !d.spool(ctx, w) {
				t.Fatal("empty private directory refused")
			}
			if edit == "empty" {
				return
			}
			for i := range w.release.Packages {
				body := []byte("not a package " + slot24(i))
				w.release.Packages[i] = IPK{Size: int64(len(body)), SHA256: sum(body)}
				ok(os.WriteFile(filepath.Join(dir, slot24(i)), body, 0600))
			}
			w.stage = solve24
			path := filepath.Join(dir, slot24(3))
			switch edit {
			case "extra":
				ok(os.WriteFile(filepath.Join(dir, "extra"), []byte("x"), 0600))
			case "linked":
				ok(os.Link(path, filepath.Join(where, "copy")))
			case "folder-link":
				ok(os.Rename(dir, dir+".saved"))
				ok(os.Symlink(dir+".saved", dir))
			case "fifo":
				ok(os.Remove(path))
				ok(syscall.Mkfifo(path, 0600))
			case "symlink":
				ok(os.Rename(path, filepath.Join(where, "copy")))
				ok(os.Symlink(filepath.Join(where, "copy"), path))
			case "missing":
				ok(os.Remove(path))
			case "edited":
				ok(os.WriteFile(path, []byte("tampered"), 0600))
			case "wrong-owner":
				d.mapping.UIDBase++
			case "mode":
				ok(os.Chmod(path, 0644))
			case "suid":
				ok(os.Chmod(path, os.ModeSetuid|0600))
			case "size":
				w.release.Packages[3].Size--
			case "cleanup":
				w.stage = emptyDir24
			}
			if d.spool(ctx, w) != (edit == "good") {
				t.Fatal("unverified spool")
			}
			if edit == "good" {
				for _, phase := range []guestPhase24{install24, discard24} {
					w.stage = phase
					if !d.spool(ctx, w) {
						t.Fatal("verified slots rejected")
					}
				}
			}
		})
	}
}
func TestLXC24Startup(t *testing.T) {
	root, d := guestDiskFixture24(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	rc := filepath.Join(root, "etc/rc.d")
	must(os.MkdirAll(rc, 0755))
	must(os.Mkdir(filepath.Join(root, "bin"), 0755))
	must(os.Symlink("busybox", filepath.Join(root, "bin/sh")))
	must(os.Symlink("tmp", filepath.Join(root, "var")))
	for _, name := range []string{"K89log", "K90network", "S10boot", "S12log", "S12rpcd", "S19firewall", "S20network"} {
		must(os.Symlink("../init.d/"+name[3:], filepath.Join(rc, name)))
	}
	if !d.startup() {
		t.Fatal("canonical set rejected")
	}
	hidden := filepath.Join(rc, "S99openclash")
	must(os.Symlink("../init.d/openclash", hidden))
	if d.startup() {
		t.Fatal("added service allowed")
	}
	must(os.Remove(hidden))
	old := filepath.Join(rc, "S10boot")
	must(os.Remove(old))
	must(os.Symlink("../init.d/openclash", old))
	if d.startup() || d.missing("etc/rc.d/S10boot") || d.missing("bin/sh") {
		t.Fatal("link target not checked")
	}
	for _, path := range []string{".", "..", "/etc", "bin/../tmp", "bad//name", "./tmp"} {
		if f, e := d.pin(path); e == nil {
			f.Close()
			t.Fatal("unbound path")
		}
	}
}
func TestLXC24Mounts(t *testing.T) {
	const base = "11 1 1:3 /data / rw - ext4 /dev/test rw\n12 11 0:1 / /proc rw - proc proc rw\n13 11 0:2 / /sys ro - sysfs sysfs ro\n14 11 0:3 / /dev rw - tmpfs tmpfs rw\n16 12 0:1 /sys /proc/sys ro - proc proc rw\n17 12 0:1 /sysrq-trigger /proc/sysrq-trigger ro - proc proc rw\n"
	if !mounts24(base) || !mounts24(base+"15 11 0:4 / /tmp rw - tmpfs tmpfs rw\n") {
		t.Fatal("canonical profile")
	}
	for _, bad := range []string{"", strings.TrimSuffix(base, "\n"), base + base, strings.Replace(base, "/sys ro", "/sys rw", 1), strings.Replace(base, "/proc/sys ro", "/proc/sys rw", 1),
		strings.Replace(base, "0:1 /sys ", "0:5 /sys ", 1), base + "19 12 0:1 /else /proc/else rw - proc proc rw\n",
		strings.Replace(base, "/ rw - ext4", "/ rw shared:42 - ext4", 1), strings.Replace(base, "/dev rw", "/other rw", 1),
		base + "15 11 0:4 /nest /tmp rw - tmpfs tmpfs rw\n", base + "15 11 0:4 / /tmp/else rw - tmpfs tmpfs rw\n", base + "15 11 1:4 /data /mnt rw - ext4 /dev/test rw\n",
		base + "15 11 0:1 / /proc/../tmp rw - proc proc rw\n", base + "15 11 0:1 / /proc/foo\\040bar rw - proc proc rw\n",
	} {
		if mounts24(bad) {
			t.Fatal("unexpected mount layout")
		}
	}
}
func TestLXC24Recipe(t *testing.T) {
	s, e := lxcseed.IStore24.Layout()
	if e != nil {
		t.Fatal(e)
	}
	req := lxcseed.Request{UIDBase: 100000, GIDBase: 200000}
	req.Network.MAC = "02:00:00:00:00:02"
	req.Network.DNS = []string{"192.0.2.1"}
	proof := lxcseed.IStoreReview{Major: lxcseed.IStore24, SourceKeySHA256: sum([]byte("one")), BuildKeySHA256: sum([]byte("two")), PolicySHA256: sum([]byte("policy"))}
	r := lxcseed.Recipe{Schema: lxcseed.IStoreSchema, SourceSHA256: s.Image.SHA256, TarSHA256: s.TarSHA256, Artifact: s.Image.ID,
		CompressedBytes: int(s.Image.Size), TarBytes: int(s.TarBytes), ModifiedUnix: s.ModifiedUnix, IStore: proof,
		Original: lxcseed.Inventory{SHA256: s.TarSHA256}, Derived: lxcseed.Inventory{SHA256: sum([]byte("derived"))}, MAC: req.Network.MAC, UIDBase: req.UIDBase, GIDBase: req.GIDBase}
	r.IStore.OmittedEntries = s.OmittedEntries
	r.IStore.OmittedSHA256 = s.OmittedSHA256
	r.IStore.DemotedSetuid = 10
	r.IStore.CanonicalTarBytes = 1024
	copy(r.DNS[:], req.Network.DNS)
	if !samePolicy24(r, s, proof) || !sameRequest24(r, req) {
		t.Fatal("matching policy rejected")
	}
	for _, mutate := range []func(*lxcseed.Recipe){func(x *lxcseed.Recipe) { x.IStore.PolicySHA256 = sum([]byte("new")) }, func(x *lxcseed.Recipe) { x.IStore.Major = lxcseed.IStore25 },
		func(x *lxcseed.Recipe) { x.IStore.SourceKeySHA256 = x.IStore.BuildKeySHA256 }, func(x *lxcseed.Recipe) { x.TarSHA256 = x.SourceSHA256 }, func(x *lxcseed.Recipe) { x.Original.SHA256 = x.SourceSHA256 }} {
		x := r
		mutate(&x)
		if samePolicy24(x, s, proof) {
			t.Fatal("unrelated authority accepted")
		}
	}
	r.MAC = "02:00:00:00:00:04"
	if sameRequest24(r, req) {
		t.Fatal("different operator request")
	}
}
func TestLXC24DryNotices(t *testing.T) {
	f := newProvisioning(t)
	p, err := media(t.Context(), f.p, func(_ context.Context, id string) (string, error) { return f.bytes[id], nil }, f.core)
	if err != nil {
		t.Fatal(err)
	}
	r := f.p.release
	out := simulatedPlan24(r, false)
	repeated := out + installing24(r.Packages[2]) + installing24(r.Packages[10])
	if !dryPlan24(out, r, p) || !dryPlan24(repeated, r, p) {
		t.Fatal("legitimate dependency trace rejected")
	}
	for _, bad := range []string{repeated + installing24(r.Packages[2]), out + installing24(r.Packages[11]), out + out, strings.Replace(repeated, "to root", "to ram", 1)} {
		if dryPlan24(bad, r, p) {
			t.Fatal("unsafe extra notice accepted")
		}
	}
	if plan24(repeated+strings.TrimPrefix(simulatedPlan24(r, true), out), r, true) {
		t.Fatal("repeated install accepted")
	}
}
