package lxcnic

import (
	"crypto/sha256"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"fnos-router/internal/guest"
)

// This is deliberately exact, not a permissive UCI parser. Manual edits,
// first-boot rewrites or different layouts need an independent offline review.
func lanDigest(n guest.Network) [32]byte {
	network, dhcp, err := guest.InitialLAN(n)
	if err != nil {
		return [32]byte{}
	}
	return sha256.Sum256([]byte(network + "\x00" + dhcp))
}

// The native owner verifies an unmounted managed root under its exclusive
// stopped-instance lease. Bound every read and reject links and special files.
// No guest executable, shell or mount is involved.
func readLAN(path string, expected guest.Network) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || !validID(filepath.Base(path)) {
		return ErrLAN
	}
	real, err := filepath.EvalSymlinks(path)
	if err != nil || real != path {
		return ErrLAN
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return ErrLAN
	}
	defer root.Close()
	current, err := root.Stat(".")
	if err != nil || !current.IsDir() || current.Mode().Perm()&0022 != 0 {
		return ErrLAN
	}
	base := current.Sys().(*syscall.Stat_t)
	for _, dir := range []string{"etc", "etc/config"} {
		info, err := root.Lstat(dir)
		if err != nil || !info.IsDir() || info.Mode().Perm()&0022 != 0 {
			return ErrLAN
		}
		st := info.Sys().(*syscall.Stat_t)
		if st.Dev != base.Dev || st.Uid != base.Uid || st.Gid != base.Gid {
			return ErrLAN
		}
	}
	network, dhcp, err := guest.InitialLAN(expected)
	if err != nil || !matches(root, base, "etc/config/network", network) || !matches(root, base, "etc/config/dhcp", dhcp) {
		return ErrLAN
	}
	return nil
}

func matches(root *os.Root, base *syscall.Stat_t, name, want string) bool {
	info, err := root.Lstat(name)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&^0644 != 0 || info.Mode().Perm()&0400 == 0 || info.Size() != int64(len(want)) {
		return false
	}
	st := info.Sys().(*syscall.Stat_t)
	if st.Nlink != 1 || st.Dev != base.Dev || st.Uid != base.Uid || st.Gid != base.Gid {
		return false
	}
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return false
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) || opened.Mode() != info.Mode() {
		return false
	}
	b, err := io.ReadAll(io.LimitReader(f, int64(len(want))+1))
	if err != nil || string(b) != want {
		return false
	}
	after, err := root.Lstat(name)
	if err != nil || !os.SameFile(info, after) {
		return false
	}
	now := after.Sys().(*syscall.Stat_t)
	return st.Ctim == now.Ctim && st.Mtim == now.Mtim
}
