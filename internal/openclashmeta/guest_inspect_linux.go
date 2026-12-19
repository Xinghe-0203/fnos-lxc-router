package openclashmeta

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"fnos-router/internal/lxclocal"
)

// The live managed / mount must be the pinned LXC directory. No extra disk,
// overlay, host path, nested /tmp mount or mount propagation in an install.
// Mixed /proc, read-only /sys and the runtime's private devices are the only
// pseudo filesystems admitted; reject unfamiliar layouts rather than guessing.
func mounts24(raw string) bool {
	if raw == "" || len(raw) > 1<<20 || !strings.HasSuffix(raw, "\n") {
		return false
	}
	seen := map[string]bool{}
	var proc string
	for line := range strings.SplitSeq(strings.TrimSuffix(raw, "\n"), "\n") {
		before, after, ok := strings.Cut(line, " - ")
		a, b := strings.Fields(before), strings.Fields(after)
		if !ok || len(a) < 6 || len(b) != 3 || len(seen) >= 128 || seen[a[4]] || strings.Contains(a[4], "\\") ||
			!filepath.IsAbs(a[4]) || filepath.Clean(a[4]) != a[4] {
			return false
		}
		for _, flag := range a[6:] {
			if strings.HasPrefix(flag, "shared:") || strings.HasPrefix(flag, "master:") || strings.HasPrefix(flag, "propagate_from:") {
				return false
			}
		}
		name, kind := a[4], b[0]
		seen[name] = true
		switch {
		case name == "/":
			if kind != "ext4" && kind != "btrfs" && kind != "xfs" || !strings.Contains(","+a[5]+",", ",rw,") {
				return false
			}
		case name == "/proc" || name == "/proc/sys" || name == "/proc/sys/net" || name == "/proc/sysrq-trigger":
			// LXC_AUTO_PROC_MIXED: only the guest's own proc and the
			// three exact remounts. Reject a foreign proc bind.
			if kind != "proc" || proc != "" && proc != a[2] || name == "/proc" && a[3] != "/" ||
				name != "/proc" && a[3] != strings.TrimPrefix(name, "/proc") ||
				(name == "/proc/sys" || name == "/proc/sysrq-trigger") && !strings.Contains(","+a[5]+",", ",ro,") {
				return false
			}
			proc = a[2]
		case name == "/sys":
			if kind != "sysfs" || a[3] != "/" || !strings.Contains(","+a[5]+",", ",ro,") {
				return false
			}
		case name == "/dev" || name == "/dev/shm" || name == "/tmp":
			if kind != "tmpfs" || a[3] != "/" {
				return false
			}
		case name == "/dev/pts":
			if kind != "devpts" || a[3] != "/" {
				return false
			}
		default:
			return false
		}
	}
	return seen["/"] && seen["/proc"] && seen["/proc/sys"] && seen["/proc/sysrq-trigger"] && seen["/sys"] && seen["/dev"]
}

type guestDisk24 struct {
	root    *os.File
	mapping lxclocal.Mapping
}

// Resolve one component at a time relative to the pinned directory without
// following links. Open only O_PATH first, so a FIFO or device masquerading as
// package metadata cannot block, deliver bytes or receive an open callback.
func (d guestDisk24) pin(name string) (*os.File, error) {
	if !filepath.IsLocal(name) || filepath.Clean(name) != name || name == "." {
		return nil, ErrDeclined
	}
	parent := d.root
	const oPath = 0x200000
	parts := strings.Split(name, "/")
	for i, part := range parts {
		flags := oPath | syscall.O_NOFOLLOW | syscall.O_CLOEXEC
		if i != len(parts)-1 {
			flags |= syscall.O_DIRECTORY
		}
		fd, err := syscall.Openat(int(parent.Fd()), part, flags, 0)
		if parent != d.root {
			parent.Close()
		}
		if err != nil {
			return nil, err
		}
		parent = os.NewFile(uintptr(fd), "guest-object")
	}
	return parent, nil
}

func (d guestDisk24) missing(name string) bool {
	f, e := d.pin(name)
	if e == nil {
		f.Close()
		return false
	}
	return errors.Is(e, syscall.ENOENT)
}

func (d guestDisk24) open(name string, mode os.FileMode) (*os.File, error) {
	f, e := d.pin(name)
	if e != nil {
		return nil, ErrDeclined
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || st.Mode() != mode || !st.IsDir() && (!st.Mode().IsRegular() || st.Sys().(*syscall.Stat_t).Nlink != 1) ||
		st.Sys().(*syscall.Stat_t).Uid != d.mapping.UIDBase || st.Sys().(*syscall.Stat_t).Gid != d.mapping.GIDBase {
		return nil, ErrDeclined
	}
	rd, e := os.OpenFile("/proc/self/fd/"+strconv.FormatUint(uint64(f.Fd()), 10), os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if e != nil {
		return nil, ErrDeclined
	}
	actual, e := rd.Stat()
	if e != nil || !os.SameFile(st, actual) || actual.Mode() != mode {
		rd.Close()
		return nil, ErrDeclined
	}
	return rd, nil
}
func (d guestDisk24) exact(ctx context.Context, name string, mode os.FileMode, maxSize int64, digest string) bool {
	if !validDigest(digest) || ctx.Err() != nil {
		return false
	}
	f, err := d.open(name, mode)
	if err != nil {
		return false
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || st.Size() < 1 || st.Size() > maxSize {
		return false
	}
	h := sha256.New()
	n, err := io.Copy(h, cancellable{ctx, io.LimitReader(f, maxSize+1)})
	after, e := f.Stat()
	if err != nil || e != nil || n != st.Size() || ctx.Err() != nil {
		return false
	}
	a, b := st.Sys().(*syscall.Stat_t), after.Sys().(*syscall.Stat_t)
	return a.Ctim == b.Ctim && a.Mtim == b.Mtim && a.Size == b.Size && hex.EncodeToString(h.Sum(nil)) == digest
}
func (d guestDisk24) directory(name string, perm os.FileMode, want ...string) bool {
	f, e := d.open(name, os.ModeDir|perm)
	if e != nil {
		return false
	}
	defer f.Close()
	got, e := f.Readdirnames(len(want) + 1)
	slices.Sort(got)
	return (e == nil || e == io.EOF) && slices.Equal(got, want)
}

// Inspect only the literal link text. Never traverse a link in the guest
// using host path resolution; also pin the parent against substitution.
func (d guestDisk24) link(parent *os.File, leaf, want string) bool {
	if parent == nil || !filepath.IsLocal(leaf) || filepath.Base(leaf) != leaf || leaf == "." {
		return false
	}
	path := "/proc/self/fd/" + strconv.FormatUint(uint64(parent.Fd()), 10) + "/" + leaf
	st, err := os.Lstat(path)
	if err != nil || st.Mode()&os.ModeSymlink == 0 {
		return false
	}
	raw := st.Sys().(*syscall.Stat_t)
	if raw.Uid != d.mapping.UIDBase || raw.Gid != d.mapping.GIDBase || raw.Nlink != 1 {
		return false
	}
	target, err := os.Readlink(path)
	fresh, e := os.Lstat(path)
	return err == nil && e == nil && target == want && os.SameFile(st, fresh)
}

func (d guestDisk24) startup() bool {
	const rc = "etc/rc.d"
	names := []string{"K89log", "K90network", "S10boot", "S12log", "S12rpcd", "S19firewall", "S20network"}
	if !d.directory(rc, 0755, names...) || !d.link(d.root, "var", "tmp") {
		return false
	}
	parent, err := d.open(rc, os.ModeDir|0755)
	if err != nil {
		return false
	}
	defer parent.Close()
	for _, name := range names {
		if !d.link(parent, name, "../init.d/"+name[3:]) {
			return false
		}
	}
	bin, err := d.open("bin", os.ModeDir|0755)
	if err != nil {
		return false
	}
	defer bin.Close()
	return d.link(bin, "sh", "busybox")
}

const guestRelease24 = "2b772226a3cd5cffd5ae0b1a74997ddc032c2c89ccf46bd4af32af95c8f3a824"

func (d guestDisk24) tools(ctx context.Context) bool {
	// Byte identities from the isolated 24.10.8 profile. They are additional
	// admission constraints, never a substitute for the two review signatures.
	for _, v := range []struct {
		name string
		mode os.FileMode
		sha  string
	}{
		{"bin/busybox", 0755, "3b1425b4a2ce6a4480c841a125d26b6e3862e49d5d538e90984da293fafa86c7"},
		{"bin/opkg", 0755, "f6d3a863efa13faa8185b5950d8b16521cc6c61e000988e1db7c6e8076253af7"},
		{"etc/openwrt_release", 0644, guestRelease24},
		{"etc/init.d/boot", 0755, "6d22ee188185ed794f9d03e3960a45f1ea07513f597d19ede448d95790862252"},
		{"etc/opkg.conf", 0644, "96e320e29d0a336daa5177f31ca1e70a9cf251d57f4a870a9989d389791debcb"},
		{"etc/opkg/compatfeeds.conf", 0644, "9ffce643c05318d22fb7ff215d6c0ba777b0a55450ed6b799823298c76637b14"},
		{"etc/opkg/customfeeds.conf", 0644, "61d1f3aa62fe977614ed0c2f0ad3b2ee2f7b451bfb34812071d86d31a4d43d4a"},
		{"etc/opkg/distfeeds.conf", 0644, "e1993344dd8aeccd17e2dd1133618087c37a0b3ccaabde287f7aa51adfbcbae4"},
		{"etc/opkg/keys/a56f16274c6d486b", 0644, "1d1722a67025a160806e52a53ba630f249ea8c32a9c6031298d0445663cde4fa"},
		{"etc/opkg/keys/d310c6f2833e97f7", 0644, "e3624aa9be785362a172595b4919b233268871c4365a9b8da2b42ac41745ad95"},
		{"etc/opkg/keys/e767f93a0951ff45", 0644, "479ab7d7be89bd67093f4e3800bd201dd2dcb01d637bf1f052842a8cd0fb0434"},
	} {
		if !d.exact(ctx, v.name, v.mode, 1<<20, v.sha) {
			return false
		}
	}
	return d.directory("etc/opkg", 0755, "compatfeeds.conf", "customfeeds.conf", "distfeeds.conf", "keys") &&
		d.directory("etc/opkg/keys", 0755, "a56f16274c6d486b", "d310c6f2833e97f7", "e767f93a0951ff45") &&
		d.startup() &&
		(d.missing("tmp/opkg-lists") || d.directory("tmp/opkg-lists", 0755))
}

func (d guestDisk24) spool(ctx context.Context, w guestCheck24) bool {
	if w.ticket == [16]byte{} {
		return w.stage == 0 && !w.installed
	}
	dir := stageDir24(w.ticket)[1:]
	switch w.stage {
	case 0, makeDir24:
		return d.missing(dir)
	case stage24, emptyDir24:
		return d.directory(dir, 0700)
	case solve24, install24, discard24:
		names := make([]string, len(w.release.Packages))
		for i, a := range w.release.Packages {
			names[i] = slot24(i)
			if !d.exact(ctx, dir+"/"+names[i], 0600, a.Size, a.SHA256) {
				return false
			}
		}
		return d.directory(dir, 0700, names...)
	}
	return false
}

func (d guestDisk24) state(ctx context.Context, w guestCheck24) bool {
	if sum([]byte(w.read.ReleaseFile)) != guestRelease24 || !d.tools(ctx) || !d.spool(ctx, w) {
		return false
	}
	if !w.installed {
		return d.directory("etc/uci-defaults", 0755) && d.missing("etc/openclash") && d.missing("etc/config/openclash") && d.missing("etc/init.d/openclash") &&
			d.missing("etc/uci-defaults/luci-openclash") && d.missing("tmp/openclash.bak") &&
			d.exact(ctx, opkgDB, 0644, 4<<20, w.release.InitialDBSHA256)
	}
	// No init script enabled, no volatile or setuid core, no UI defaults
	// applied to firewall, networking, or HTTP services.
	if !d.directory("etc/uci-defaults", 0755, "luci-openclash") || !d.exact(ctx, "etc/config/openclash", 0644, 1<<16, "e615c5e056c803ce0721b158441d51425832bd9ca78da1037f07ca77cf7fd8cc") ||
		!d.exact(ctx, "etc/init.d/openclash", 0755, 1<<20, "f664f3a47a27bc38ff92e26d88fd90c6414d68162d0f4538eadde6f72a01fc44") ||
		!d.exact(ctx, "etc/uci-defaults/luci-openclash", 0644, 1<<16, "99f7913f04c9c3a0783650bbb9c4857a681de756ba92c5526fc74210dcb8ebe0") ||
		!d.exact(ctx, "etc/openclash/core/clash_meta", 0755, 128<<20, w.release.CoreExecutableSHA256) {
		return false
	}
	if w.stage != 0 {
		return w.stage == discard24 || w.stage == emptyDir24
	}
	return d.exact(ctx, opkgDB, 0644, 4<<20, sum([]byte(w.read.OpkgStatus)))
}

func openGuestRoot24(ctx context.Context, g lxclocal.OpkgGuest) (*os.File, error) {
	proc := "/proc/" + strconv.Itoa(g.PID)
	m, err := os.Open(proc + "/mountinfo")
	if err != nil {
		return nil, ErrDeclined
	}
	defer m.Close()
	raw, err := io.ReadAll(cancellable{ctx, io.LimitReader(m, 1<<20+1)})
	if err != nil || !mounts24(string(raw)) {
		return nil, ErrDeclined
	}
	root, err := os.Open(proc + "/root")
	if err != nil {
		return nil, ErrDeclined
	}

	if !g.MatchesRoot(root) || ctx.Err() != nil {
		root.Close()
		return nil, ErrDeclined
	}
	return root, nil
}

func inspectGuest24(ctx context.Context, g lxclocal.OpkgGuest, w guestCheck24) error {
	root, err := openGuestRoot24(ctx, g)
	if err != nil {
		return err
	}
	defer root.Close()
	if !(guestDisk24{root, g.Mapping}).state(ctx, w) || ctx.Err() != nil {
		return ErrDeclined
	}
	return nil
}
