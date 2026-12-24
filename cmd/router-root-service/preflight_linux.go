package main

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"unsafe"

	"fnos-router/internal/lxcroot"
)

// Resolve OpenWrt links (including absolute /bin/busybox links) relative
// to the guest. Only inspect metadata; never execute guest code on the NAS.
func executableIn(root, path string, followGuestLinks bool) bool {
	var fd int
	var err error
	if !followGuestLinks {
		fd, err = openInRoot(root, path, oPathLinux|syscall.O_NOFOLLOW, 0, false)
	} else {
		if runtime.GOARCH != "amd64" {
			return false
		}
		base, e := syscall.Open(root, syscall.O_DIRECTORY|syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if e != nil {
			return false
		}
		defer syscall.Close(base)
		p, e := syscall.BytePtrFromString(path)
		if e != nil {
			return false
		}
		const openat2, inRoot, noMagicLinks = 437, 0x10, 0x02
		how := struct{ flags, mode, resolve uint64 }{oPathLinux | syscall.O_CLOEXEC, 0, inRoot | noMagicLinks}
		value, _, errno := syscall.Syscall6(openat2, uintptr(base), uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&how)), unsafe.Sizeof(how), 0, 0)
		if errno != 0 {
			return false
		}
		fd = int(value)
	}
	if err != nil {
		return false
	}
	defer syscall.Close(fd)
	var st syscall.Stat_t
	return syscall.Fstat(fd, &st) == nil && st.Mode&syscall.S_IFMT == syscall.S_IFREG && st.Mode&0111 != 0 && st.Size > 0
}

// Check the same managed layout before publication, restoration and boot.
// The extracted tree is private, but LXC paths must name the final instance.
func checkManagedTree(dir, final string, s lxcroot.InstanceSpec) error {
	if !lxcID.MatchString(s.ID) || filepath.Base(final) != s.ID {
		return errors.New("实例标识与目标不一致")
	}
	if _, err := validLXCNetwork(s); err != nil {
		return err
	}
	if err := configurationComplete(dir); err != nil {
		return err
	}
	root := filepath.Join(dir, "rootfs")
	if err := verifyExtractedRootFS(root); err != nil {
		return err
	}
	need := []directive{
		{"lxc.rootfs.path", "dir:" + filepath.Join(final, "rootfs")},
		{"lxc.init.cmd", "/etc/fnos-router-init"},
		{"lxc.hook.start", "/etc/fnos-router-boot"},
		{"lxc.hook.start-host", filepath.Join(final, "ovs-up")},
		{"lxc.hook.post-stop", filepath.Join(final, "ovs-down")},
		{"lxc.net.0.type", "veth"}, {"lxc.net.0.name", "eth0"},
		{"lxc.net.0.hwaddr", s.MAC}, {"lxc.net.0.veth.pair", vethName(s.ID)},
		{addressKey, s.Address}, {gatewayKey, s.Gateway},
	}
	raw, err := readGuestFile(dir, "config", configLimit)
	if err != nil || !matchesDirectives(string(raw), need) {
		return errors.New("缺少受管 LXC 配置或启动路径、网卡与实例记录不一致")
	}
	for _, name := range []string{"ovs-up", "ovs-down", "rootfs/etc/fnos-router-boot", "rootfs/etc/fnos-router-init"} {
		if !executableIn(dir, name, false) {
			return fmt.Errorf("缺少可执行的受管脚本 %s", name)
		}
	}
	if !executableIn(root, "etc/init.d/rcS", true) {
		return errors.New("来宾缺少可执行的 rcS")
	}
	up, down := managedOVSHooks(s)
	for name, expected := range map[string]string{
		"ovs-up": up, "ovs-down": down, "rootfs/etc/fnos-router-init": guestInit,
	} {
		b, err := readGuestFile(dir, name, 64<<10)
		if err != nil || string(b) != expected {
			return fmt.Errorf("受管脚本 %s 与实例配置不一致，请核对，未覆盖原文件", name)
		}
	}
	previous, err := recognizedBoot(dir)
	if err != nil {
		return err
	}
	if _, err := firstBootPolicy(dir, previous); err != nil {
		return err
	}
	network, err := readGuestFile(root, "etc/config/network", 1<<20)
	if err != nil || strings.TrimSpace(string(network)) == "" {
		return errors.New("来宾网络配置为空或不可读")
	}
	return nil
}

type bridgeProbe func(context.Context) ([]string, error)

func checkManagedNetwork(ctx context.Context, store string, s lxcroot.InstanceSpec, probe bridgeProbe) error {
	names, err := probe(ctx)
	if err != nil || !slices.Contains(names, s.Bridge) {
		return errors.New("所选 OVS 网桥当前不可见")
	}
	if s.AddressMode == "static" && addressConflictAt(store, s.Bridge, guestIP(s.Address), s.ID) {
		return errors.New("静态地址已被宿主、网桥上的设备或其他实例占用，请先改址，或改用新地址导入备份")
	}
	return ctx.Err()
}
