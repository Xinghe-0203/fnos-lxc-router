package main

import (
	"path/filepath"
	"strings"
	"syscall"

	"fnos-router/internal/lxcroot"
)

// Metadata only: do not run tools, list instances, open the lease, contact
// OVSDB or examine a guest. Check ancestors from the top down before looking
// at a leaf; reject symlinks instead of following package-controlled links.
func protectedPath(path string) bool {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return false
	}
	name := "/"
	for _, part := range strings.Split(path, "/") {
		name = filepath.Join(name, part)
		var st syscall.Stat_t
		if syscall.Lstat(name, &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFDIR ||
			st.Uid != 0 || st.Mode&0022 != 0 {
			return false
		}
	}
	return true
}

func program(st syscall.Stat_t) bool {
	return st.Mode&syscall.S_IFMT == syscall.S_IFREG && st.Mode&06022 == 0 &&
		st.Mode&0100 != 0 && st.Uid == 0 && st.Size > 0
}

func installed(name string) bool {
	var st syscall.Stat_t
	return protectedPath(filepath.Dir(name)) && syscall.Lstat(name, &st) == nil && program(st)
}

const store = "/var/lib/fnos-router-lxc"

func privateEntry(name string) (syscall.Stat_t, bool) {
	var st syscall.Stat_t
	if syscall.Lstat(name, &st) != nil || st.Uid != 0 || st.Gid != 0 {
		return st, false
	}
	if name == store+"/.lock" {
		if st.Mode != syscall.S_IFREG|0600 || st.Size != 0 || st.Nlink != 1 {
			return st, false
		}
	} else if st.Mode != syscall.S_IFDIR|0700 {
		return st, false
	}
	n, err := syscall.Listxattr(name, nil)
	return st, err == nil && n == 0
}

func storageLayout(entry func(string) (syscall.Stat_t, bool)) bool {
	root, ok := entry(store)
	if !ok {
		return false
	}
	for _, leaf := range [...]string{"prepared", "records", "instances", "reviews", ".lock"} {
		st, ok := entry(store + "/" + leaf)
		if !ok || st.Dev != root.Dev {
			return false
		}
	}
	after, ok := entry(store)
	return ok && stamp(after) == stamp(root)
}

func metadata(exists func(string) bool, layout func() bool) lxcroot.Status {
	return lxcroot.Status{
		LXCInstalled: exists("/usr/bin/lxc-create") && exists("/usr/bin/lxc-start") &&
			exists("/usr/bin/lxc-stop") && exists("/usr/bin/lxc-info"),
		OVSInstalled: exists("/usr/bin/ovs-vsctl") || exists("/usr/sbin/ovs-vsctl"),
		StorageReady: layout(),
	}
}

func inspect() lxcroot.Status {
	return metadata(installed, func() bool {
		return protectedPath(filepath.Dir(store)) && storageLayout(privateEntry)
	})
}
