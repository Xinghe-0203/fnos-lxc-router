package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

const (
	oldBoot   = "351742bbb61785e69c6b4f6bb898eafe1f1ca13d54d72abb33da334a7495d64f"
	boot114   = "14fcf027291846ea81ee9aa1f72d33d65e6ec83530d1926fec21a35b2f3c5864"
	boot115   = "ddd9eeeebf6ff7b5532bd07e39683da6e188e3dfa09ada6dc77516cd2993bf6a"
	oldRCS    = "428bd8100a9246f6ff160b35b6342bb72e41cb549c2fe9bbb23ed314e36d1546"
	firstBoot = "fnos-router-first-boot"
)

func recognizedBoot(dir string) (string, error) {
	raw, err := readGuestFile(dir, "rootfs/etc/fnos-router-boot", 64<<10)
	if err != nil {
		return "", errors.New("无法读取来宾启动脚本")
	}
	if string(raw) == guestBoot {
		return "", nil
	}
	sum := configRevision(raw)
	if sum != oldBoot && sum != boot114 && sum != boot115 {
		return "", errors.New("来宾引导脚本已自定义，请核对网络回写逻辑，未覆盖原脚本")
	}
	return sum, nil
}

// Migrate only byte-identical managed scripts. Pin the guest parent before
// publishing the replacement, including when upgrading a private restore tree.
func replaceGuestScript(dir, name, body string) error {
	fd, err := openInRoot(dir, filepath.Dir(name), syscall.O_DIRECTORY|syscall.O_RDONLY|syscall.O_NOFOLLOW, 0, false)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	parent, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer parent.Close()
	tmp, err := os.CreateTemp(dir, ".boot-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err = tmp.WriteString(body); err == nil {
		err = tmp.Chmod(0755)
	}
	if err == nil {
		err = tmp.Sync()
	}
	closeErr := tmp.Close()
	if err != nil || closeErr != nil || syscall.Renameat(int(parent.Fd()), filepath.Base(tmp.Name()), fd, filepath.Base(name)) != nil || syscall.Fsync(fd) != nil {
		return errors.New("无法安全更新旧版来宾脚本，已取消操作")
	}
	return nil
}

func upgradeRCS(dir string) error {
	const name = "rootfs/etc/init.d/rcS"
	if b, err := readGuestFile(dir, name, 64<<10); err == nil && configRevision(b) == oldRCS {
		return replaceGuestScript(dir, name, guestRCS)
	}
	return nil // Preserve native scripts, including distribution symlinks.
}

func checkFirstBootStage(dir string) error {
	fd, err := openInRoot(dir, "rootfs/etc/.fnos-router-network-stage", oPathLinux|syscall.O_NOFOLLOW, 0, false)
	if err == nil {
		syscall.Close(fd)
	}
	if !errors.Is(err, syscall.ENOENT) {
		return errors.New("首启网络事务未完成，请保留 /etc/.fnos-router-network-stage 并核对 network 和 dhcp")
	}
	return nil
}

// This inspection must stay read-only so that backups have the same
// preconditions as booting or migrating a privately extracted tree.
func firstBootPolicy(dir, previous string) (discard bool, err error) {
	if err := checkFirstBootStage(dir); err != nil {
		return false, err
	}
	fd, err := openInRoot(dir, "rootfs/etc/"+firstBoot, oPathLinux|syscall.O_NOFOLLOW, 0, false)
	if errors.Is(err, syscall.ENOENT) {
		return false, nil
	}
	if err != nil {
		return false, errors.New("无法核实首次启动标记")
	}
	syscall.Close(fd)
	marker, err := readGuestFile(dir, "rootfs/etc/"+firstBoot, 32)
	if err != nil || string(marker) != "pending\n" {
		return false, errors.New("首次启动标记异常，请核对来宾初始化状态")
	}
	if previous == oldBoot {
		// Instances predating 1.1.4 never opted into a one-shot write.
		return true, nil
	}
	for _, name := range []string{"network", "dhcp"} {
		live, e1 := readGuestFile(dir, "rootfs/etc/config/"+name, 1<<20)
		seed, e2 := readGuestFile(dir, "rootfs/etc/fnos-router-"+name, 1<<20)
		if e1 != nil || e2 != nil || len(bytes.TrimSpace(seed)) == 0 || len(bytes.TrimSpace(live)) == 0 {
			return false, errors.New("首启网络文件缺失或不可读，请核对来宾配置与初始化副本")
		}
		if !bytes.Equal(live, seed) {
			discard = true
		}
	}
	if discard {
		if _, failed := bootStatus(dir); failed != "" {
			return false, errors.New("上次首启失败且网络配置已变化，请先核对来宾 network、dhcp 和初始化副本")
		}
	}
	return discard, nil
}

func prepareGuestBoot(dir string) error {
	previous, err := recognizedBoot(dir)
	if err != nil {
		return err
	}
	discard, err := firstBootPolicy(dir, previous)
	if err != nil {
		return err
	}
	if discard {
		if err := removeGuestEtc(dir, firstBoot); err != nil {
			return err
		}
	}
	if previous != "" {
		if err := replaceGuestScript(dir, "rootfs/etc/fnos-router-boot", guestBoot); err != nil {
			return err
		}
	}
	return upgradeRCS(dir)
}

// Never return guest-controlled log lines to the panel.
func bootStatus(dir string) (bool, string) {
	raw, err := readGuestFile(dir, "rootfs/etc/fnos-boot.log", 64<<10)
	if err != nil {
		return false, ""
	}
	done := false
	for line := range strings.SplitSeq(string(raw), "\n") {
		switch line {
		case "boot driver: FAILED first-boot-network":
			return false, "首启网络配置或网络重启失败，请核对来宾 /etc/fnos-boot.log 和首次启动标记"
		case "boot driver: FAILED rcS":
			return false, "来宾 rcS 启动失败，请核对 /etc/fnos-boot.log"
		case "boot driver: rcS finished":
			done = true
		}
	}
	return done, ""
}
