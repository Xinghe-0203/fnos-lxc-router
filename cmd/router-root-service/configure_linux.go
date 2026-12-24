package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"fnos-router/internal/lxcroot"
)

func configRevision(meta []byte) string { return fmt.Sprintf("%x", sha256.Sum256(meta)) }

func configureLXC(ctx context.Context, id string, edit *lxcroot.Settings) error {
	if !lxcID.MatchString(id) || edit == nil {
		return errors.New("无效的实例配置")
	}
	dir := filepath.Join(lxcStore, id)
	return configureAt(dir, id, *edit, func() bool { return ctx.Err() == nil && lxcState(ctx, id) == "stopped" }, func(next lxcroot.InstanceSpec) error {
		return checkManagedNetwork(ctx, lxcStore, next, rootBridges)
	})
}

func configureAt(dir, id string, edit lxcroot.Settings, stopped func() bool, checkNetwork func(lxcroot.InstanceSpec) error) error {
	if !stopped() {
		return errors.New("请先停止容器，确认已关机再修改配置")
	}
	raw, err := readGuestFile(dir, "meta.json", 8192)
	var old lxcroot.InstanceSpec
	if err != nil || json.Unmarshal(raw, &old) != nil || old.ID != id {
		return errors.New("无法读取原实例配置")
	}
	if edit.Revision != configRevision(raw) {
		return errors.New("实例配置已更改，请刷新后重新编辑")
	}
	next := old
	next.Name, next.Bridge = strings.TrimSpace(edit.Name), edit.Bridge
	next.VCPUs, next.MemoryMiB = edit.VCPUs, edit.MemoryMiB
	next.AddressMode, next.Address, next.Gateway, next.DNS = edit.AddressMode, edit.Address, edit.Gateway, edit.DNS
	lan, err := validLXCNetwork(next)
	if err != nil {
		return err
	}
	changeLAN := changedLAN(old, next)
	if changeLAN || old.Bridge != next.Bridge {
		if err := checkNetwork(next); err != nil {
			return err
		}
	}
	// Stage on the same filesystem. The marker blocks starts after a crash.
	stage := filepath.Join(dir, ".configure")
	if err := os.Mkdir(stage, 0700); err != nil {
		return errors.New("无法暂存配置，请检查磁盘或上次配置是否中断")
	}
	keep := false
	defer func() {
		if !keep {
			os.RemoveAll(stage)
		}
	}()
	if err := writeContainerFiles(stage, dir, next, lan); err != nil {
		return err
	}
	var files []string
	// An unchanged save repairs pre-quota instances. Other edits preserve the
	// old limits unless the user explicitly asked to apply them.
	limits := edit.ApplyLimits || old.MemoryMiB != next.MemoryMiB || old.VCPUs != next.VCPUs ||
		(!changeLAN && old.Name == next.Name && old.Bridge == next.Bridge && !limitsConfigured(dir, old))
	if limits || old.AddressMode != next.AddressMode || old.Address != next.Address || old.Gateway != next.Gateway {
		data, err := mergeHostConfig(dir, old, next, limits)
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(stage, "config"), data, 0600); err != nil {
			return errors.New("无法暂存 LXC 配置")
		}
		files = append(files, "config")
	}
	if old.Bridge != next.Bridge {
		files = append(files, "ovs-up", "ovs-down")
	}
	if changeLAN {
		for _, rel := range lanFiles {
			name := "rootfs/" + rel
			network, err := editedLAN(dir, name, old, next)
			if err != nil {
				return err
			}
			if err := os.WriteFile(filepath.Join(stage, filepath.Base(name)), network, 0600); err != nil {
				return errors.New("无法暂存来宾网络配置")
			}
			files = append(files, name)
		}
	}
	files = append(files, "meta.json")
	keep, err = commitSettings(dir, stage, files, stopped, func() bool { return !limits || limitsConfigured(dir, next) })
	return err
}

// Pin all parent directories without following guest symlinks. Move originals
// to a host-only directory, rolling back in reverse order on any failed rename.
func commitSettings(dir, stage string, paths []string, stopped, verified func() bool) (keep bool, err error) {
	scratch, e := os.Open(stage)
	if e != nil {
		return false, errors.New("无法读取暂存配置")
	}
	defer scratch.Close()
	tmp := int(scratch.Fd())
	type part struct {
		fd   int
		name string
	}
	var parts []part
	unsafe := errors.New("配置路径异常，未更改实例")
	for _, path := range paths {
		base, name := filepath.Dir(path), filepath.Base(path)
		var fd int
		flags := syscall.O_DIRECTORY | syscall.O_NOFOLLOW | syscall.O_CLOEXEC | syscall.O_RDONLY
		if base == "." {
			fd, e = syscall.Open(dir, flags, 0)
		} else {
			fd, e = openInRoot(dir, base, flags, 0, false)
		}
		if e != nil {
			return false, unsafe
		}
		defer syscall.Close(fd)
		old, e := syscall.Openat(fd, name, oPathLinux|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if e != nil {
			return false, unsafe
		}
		var st syscall.Stat_t
		e = syscall.Fstat(old, &st)
		syscall.Close(old)
		if e != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Nlink != 1 {
			return false, unsafe
		}
		f, e := os.Open(filepath.Join(stage, name))
		if e != nil {
			return false, unsafe
		}
		e = f.Sync()
		f.Close()
		if e != nil {
			return false, errors.New("写入暂存配置失败")
		}
		parts = append(parts, part{fd, name})
	}
	if scratch.Sync() != nil || syncDirectory(dir) != nil {
		return false, errors.New("无法持久化配置暂存目录")
	}
	if !stopped() {
		return false, errors.New("容器状态已变化，已取消保存")
	}
	moved := 0
	for _, p := range parts {
		if err = syscall.Renameat(p.fd, p.name, tmp, "old-"+p.name); err != nil {
			break
		}
		moved++
		if err = scratch.Sync(); err != nil {
			break
		}
		if err = syscall.Renameat(tmp, p.name, p.fd, p.name); err != nil {
			break
		}
		if err = syscall.Fsync(p.fd); err != nil {
			break
		}
	}
	if err == nil && verified() {
		return false, nil
	}
	for i := moved - 1; i >= 0; i-- {
		p := parts[i]
		if syscall.Renameat(tmp, "old-"+p.name, p.fd, p.name) != nil || syscall.Fsync(p.fd) != nil {
			keep = true
		}
	}
	if keep {
		return true, errors.New("配置恢复不完整，已保留 .configure 和原文件，请勿启动")
	}
	return false, errors.New("写入配置失败，已回退到原配置")
}

func configurationComplete(dir string) error {
	if _, err := os.Lstat(filepath.Join(dir, ".configure")); !errors.Is(err, os.ErrNotExist) {
		return errors.New("检测到未完成的配置事务 .configure，已阻止操作，请保留现场并核对原配置和备份")
	}
	return nil
}
