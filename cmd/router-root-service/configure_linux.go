package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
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
		bridges, err := rootBridges(ctx)
		if err != nil || !slices.Contains(bridges, next.Bridge) {
			return errors.New("目标 OVS 网桥当前不可见")
		}
		if next.AddressMode == "static" && addressConflict(next.Bridge, guestIP(next.Address), id) {
			return errors.New("该地址已被宿主、网桥上的设备或其他实例占用")
		}
		return nil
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
	// A DNS-only edit has no corresponding LXC directive. Do not
	// regenerate the host configuration or drop custom LXC settings.
	if old.AddressMode != next.AddressMode || old.Address != next.Address || old.Gateway != next.Gateway || old.MemoryMiB != next.MemoryMiB || old.VCPUs != next.VCPUs {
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
	keep, err = commitSettings(dir, stage, files, stopped)
	return err
}

// Pin all parent directories without following guest symlinks. Move originals
// to a host-only directory, rolling back in reverse order on any failed rename.
func commitSettings(dir, stage string, paths []string, stopped func() bool) (keep bool, err error) {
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
	if !stopped() {
		return false, errors.New("容器状态已变化，已取消保存")
	}
	moved := 0
	for _, p := range parts {
		if err = syscall.Renameat(p.fd, p.name, tmp, "old-"+p.name); err != nil {
			break
		}
		moved++
		if err = syscall.Renameat(tmp, p.name, p.fd, p.name); err != nil {
			break
		}
		if err = syscall.Fsync(p.fd); err != nil {
			break
		}
	}
	if err == nil {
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

// Upgrade only the exact pre-1.1.4 boot hook. Never restore stale copies
// over a guest that has already booted, or a customized first-boot image.
func prepareGuestBoot(dir string) error {
	const hook = "rootfs/etc/fnos-router-boot"
	raw, err := readGuestFile(dir, hook, 64<<10)
	if err != nil {
		return errors.New("无法读取来宾启动脚本")
	}
	if string(raw) != guestBoot {
		if configRevision(raw) != "351742bbb61785e69c6b4f6bb898eafe1f1ca13d54d72abb33da334a7495d64f" {
			return errors.New("来宾引导脚本已自定义，请核对网络回写逻辑，未覆盖原脚本")
		}
		if err := removeGuestEtc(dir, "fnos-router-first-boot"); err != nil {
			return err
		}
		// Pin the guest parent, then atomically replace the known hook.
		fd, err := openInRoot(dir, "rootfs/etc", syscall.O_DIRECTORY|syscall.O_RDONLY|syscall.O_NOFOLLOW, 0, false)
		if err != nil {
			return err
		}
		defer syscall.Close(fd)
		tmp, err := os.CreateTemp(dir, ".boot-*")
		if err != nil {
			return err
		}
		defer os.Remove(tmp.Name())
		_, err = tmp.WriteString(guestBoot)
		if err == nil {
			err = tmp.Chmod(0755)
		}
		if err == nil {
			err = tmp.Sync()
		}
		closeErr := tmp.Close()
		parent, e := os.Open(dir)
		if e != nil {
			return e
		}
		defer parent.Close()
		if err != nil || closeErr != nil || syscall.Renameat(int(parent.Fd()), filepath.Base(tmp.Name()), fd, "fnos-router-boot") != nil || syscall.Fsync(fd) != nil {
			return errors.New("更新旧版引导脚本失败，已取消启动")
		}
		return nil
	}
	// A fresh image may regenerate the LAN during its first boot. Only
	// consume the seed when both live files still match their saved copies.
	if marker, err := readGuestFile(dir, "rootfs/etc/fnos-router-first-boot", 32); err != nil || string(marker) != "pending\n" {
		return removeGuestEtc(dir, "fnos-router-first-boot")
	}
	for _, name := range []string{"network", "dhcp"} {
		live, e1 := readGuestFile(dir, "rootfs/etc/config/"+name, 1<<20)
		seed, e2 := readGuestFile(dir, "rootfs/etc/fnos-router-"+name, 1<<20)
		if e1 != nil || e2 != nil || string(live) != string(seed) {
			return removeGuestEtc(dir, "fnos-router-first-boot")
		}
	}
	return nil
}
