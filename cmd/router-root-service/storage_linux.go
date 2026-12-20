package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"fnos-router/internal/lxcroot"
)

func storageReport() *lxcroot.Storage {
	return &lxcroot.Storage{
		Instances: lxcroot.DiskCapacity(lxcStore), Exports: lxcroot.DiskCapacity(exportDir), Snapshots: lxcroot.DiskCapacity(snapshotDir),
		App: lxcroot.DiskCapacity(appVar), Reserve: lxcroot.ReserveBytes, MaxArchive: lxcroot.MaxArchiveBytes,
	}
}

func spaceBudget(dir string) (int64, error) {
	c := lxcroot.DiskCapacity(dir)
	if c == nil {
		return 0, errors.New("无法核实目标磁盘可用空间")
	}
	if c.Available <= lxcroot.ReserveBytes {
		return 0, errors.New("目标磁盘可用空间不足，请先释放空间，需保留 1 GiB")
	}
	return c.Available - lxcroot.ReserveBytes, nil
}

func requireSpace(dir string, need int64) error {
	budget, err := spaceBudget(dir)
	if err != nil {
		return err
	}
	if need < 0 || need > budget {
		return fmt.Errorf("目标磁盘空间不足，需写入约 %d MiB 并保留 1 GiB", (need+(1<<20)-1)>>20)
	}
	return nil
}

// Recheck during external writes as other applications share the same disk.
// The caller owns and cleans the unpublished staging directory.
func runWithSpace(ctx context.Context, dir string, input *os.File, tool string, args ...string) (string, error) {
	if err := requireSpace(dir, 0); err != nil {
		return "", err
	}
	child, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan struct{})
	var output string
	var err error
	go func() {
		defer close(done)
		output, err = runFixedInput(child, input, tool, args...)
	}()
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-done:
			if err == nil {
				err = requireSpace(dir, 0)
			}
			return output, err
		case <-tick.C:
			if check := requireSpace(dir, 0); check != nil {
				cancel()
				<-done
				return "", check
			}
		}
	}
}

// Count the actual tree after conversion, including space for directories
// and small files. Never traverse symlink targets inside a guest.
func checkCopySpace(ctx context.Context, src, dest string) error {
	budget, err := spaceBudget(dest)
	if err != nil {
		return err
	}
	return filepath.WalkDir(src, func(_ string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		st, err := d.Info()
		if err != nil {
			return err
		}
		if st.Size() > budget-4096 {
			return errors.New("实例磁盘空间不足，复制 rootfs 后需保留 1 GiB")
		}
		budget -= st.Size() + 4096
		return nil
	})
}

type archiveWriter struct {
	out        io.Writer
	dir        string
	written    int64
	untilCheck int64
	err        error
}

func (w *archiveWriter) Write(p []byte) (int, error) {
	if w.err != nil {
		return 0, w.err
	}
	n := int64(len(p))
	if n > lxcroot.MaxArchiveBytes-w.written {
		w.err = errors.New("归档超过 4 GiB，无法在本应用中恢复，请先精简容器")
	} else if n > w.untilCheck {
		var budget int64
		budget, w.err = spaceBudget(w.dir)
		if w.err == nil && budget < n {
			w.err = errors.New("归档目标磁盘空间不足，需保留 1 GiB")
		}
		w.untilCheck = min(budget, 8<<20)
	}
	if w.err != nil {
		return 0, w.err
	}
	count, err := w.out.Write(p)
	w.err = err
	w.written += int64(count)
	w.untilCheck -= int64(count)
	return count, err
}

// Only report what was configured. The kernel may enforce a tighter limit.
func resourceDirectives(spec lxcroot.InstanceSpec) string {
	return fmt.Sprintf("lxc.cgroup2.memory.max = %d\nlxc.cgroup2.cpu.max = %d 100000\n", int64(spec.MemoryMiB)<<20, spec.VCPUs*100000)
}

func limitsConfigured(dir string, spec lxcroot.InstanceSpec) bool {
	f, err := os.OpenFile(filepath.Join(dir, "config"), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return false
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > 64<<10 {
		return false
	}
	data, err := io.ReadAll(io.LimitReader(f, 64<<10))
	if err != nil {
		return false
	}
	return strings.Contains(string(data), "\n"+resourceDirectives(spec))
}
