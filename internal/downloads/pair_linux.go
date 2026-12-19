package downloads

import (
	"context"
	"errors"
	"io"
	"os"
	"syscall"
)

var ErrPairChanged = errors.New("核对期间缓存发生变化，请刷新后重新核对")

// A successful receipt describes only the bytes just examined. Changes to a
// direct entry, the local digest pointer or the cache directory invalidate it.
// atime is intentionally ignored: an ordinary read may change it.
type cacheStamp struct {
	dev, ino          uint64
	size              int64
	modified, changed syscall.Timespec
}

func pairStamp(name string) (cacheStamp, error) {
	st, err := os.Lstat(name)
	if err != nil {
		return cacheStamp{}, err
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok || !st.Mode().IsRegular() || sys.Nlink != 1 {
		return cacheStamp{}, ErrPairChanged
	}
	return cacheStamp{uint64(sys.Dev), sys.Ino, st.Size(), sys.Mtim, sys.Ctim}, nil
}

// LocalRootHint reads only the active digest pointer. It is not a receipt:
// InspectOpenClash must recheck the pointer and hash the actual pair.
func (m *Manager) LocalRootHint() (string, error) {
	a, err := m.find("local-rootfs-x86-64")
	if err != nil || a.Kind != "rootfs" || a.URL != "" {
		return "", ErrUnknown
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.pin(a)
}

// InspectOpenClash reads a single current local rootfs and a pinned plugin.
// The caller must first select a fixed reviewed pair, and verify the exact
// bytes it parses. Do not retain the readers or publish a result before this
// function returns nil. There is no repair, network request or path argument.
func (m *Manager) InspectOpenClash(ctx context.Context, rootSHA, pluginID string, inspect func(io.Reader, io.Reader) error) error {
	if !validPin(rootSHA) || (pluginID != "openclash-ipk" && pluginID != "openclash-apk") || inspect == nil {
		return ErrUnknown
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !m.verifyMu.TryLock() {
		return ErrBusy
	}
	defer m.verifyMu.Unlock()
	root, err := m.begin("local-rootfs-x86-64")
	if err != nil {
		return err
	}
	defer m.end(root.ID)
	plugin, err := m.begin(pluginID)
	if err != nil {
		return err
	}
	defer m.end(plugin.ID)
	if root.Kind != "rootfs" || root.URL != "" || plugin.Kind != "package" || plugin.URL == "" || !validPin(plugin.SHA256) {
		return ErrUnknown
	}
	dir, err := os.Lstat(m.dir)
	if err != nil || !dir.IsDir() {
		return ErrPairChanged
	}
	paths := [...]string{m.index(root), m.path(root, rootSHA), m.path(plugin, plugin.SHA256)}
	var before [3]cacheStamp
	for i, name := range paths {
		before[i], err = pairStamp(name)
		if err != nil {
			return err
		}
	}
	if active, err := m.pin(root); err != nil || active != rootSHA {
		return ErrPairChanged
	}
	file, err := m.verified(ctx, plugin)
	if err != nil {
		return err
	}
	defer file.Close()
	guest, err := m.verified(ctx, root)
	if err != nil {
		return err
	}
	defer guest.Close()
	if err := inspect(guest, file); err != nil {
		return err
	}
	if active, err := m.pin(root); err != nil || active != rootSHA {
		return ErrPairChanged
	}
	directory, err := os.Lstat(m.dir)
	if err != nil || !os.SameFile(dir, directory) {
		return ErrPairChanged
	}
	for i, name := range paths {
		if after, err := pairStamp(name); err != nil || after != before[i] {
			return ErrPairChanged
		}
	}
	return ctx.Err()
}
