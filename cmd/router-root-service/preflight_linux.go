package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"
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
	if s.AddressMode == "static" {
		if err := checkAddressAt(store, s.Bridge, guestIP(s.Address), s.ID); err != nil {
			return err
		}
	}
	return ctx.Err()
}

// Only run the active check on an explicit start or stopped diagnosis.
// An empty neighbour cache doesn't mean the address is unused.
func checkStartNetwork(ctx context.Context, s lxcroot.InstanceSpec) (string, error) {
	cached := checkManagedNetwork(ctx, lxcStore, s, rootBridges)
	if cached != nil && !errors.Is(cached, errCachedARP) {
		return "blocked", cached
	}
	if s.AddressMode != "static" {
		return "dhcp", nil
	}
	ip := guestIP(s.Address)
	if ip == "" || !lxcBridge.MatchString(s.Bridge) {
		return "blocked", errors.New("无法核实静态地址和网桥")
	}
	bin := toolPath("busybox")
	if bin == "" {
		if cached != nil {
			return "cached", cached
		}
		return "passive", nil
	}
	child, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := runFixed(child, bin, "arping", "-D", "-I", s.Bridge, "-c", "2", "-w", "3", ip)
	if child.Err() != nil {
		return "failed", errors.New("地址冲突检测超时或已取消")
	}
	return arpProbeResult(s.Bridge, ip, out, err, cached)
}

// A running container will also reply. Check every response, even if its
// own MAC answered first. Never forward raw command output to the panel.
func otherARPResponder(out, ip, ownMAC string) string {
	for line := range strings.SplitSeq(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 || (fields[1] != "reply" && fields[1] != "request") || fields[2] != "from" || fields[3] != ip {
			continue
		}
		mac, err := net.ParseMAC(strings.Trim(fields[4], "[]"))
		if err != nil || len(mac) != 6 {
			return "未知设备"
		}
		if !strings.EqualFold(mac.String(), ownMAC) {
			return mac.String()
		}
	}
	return ""
}

// Explicit diagnosis and the final readiness check only. A lease may have
// been reassigned while the container still holds its previous address.
func runningAddressConflict(ctx context.Context, s lxcroot.InstanceSpec, ip string) error {
	bin := toolPath("busybox")
	if bin == "" || net.ParseIP(ip).To4() == nil || !lxcBridge.MatchString(s.Bridge) || s.MAC == "" {
		return nil
	}
	child, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	out, err := runFixed(child, bin, "arping", "-b", "-I", s.Bridge, "-c", "2", "-w", "3", ip)
	if child.Err() != nil {
		return errors.New("运行地址复核超时或已取消，请重新诊断")
	}
	if device := otherARPResponder(out, ip, s.MAC); device != "" {
		advice := "请核对地址占用和代理 ARP，关机后改用空闲地址。"
		if s.AddressMode == "dhcp" {
			advice = "请在主路由核对租约和代理 ARP，在来宾重新申请 DHCP 租约后再检查。"
		}
		return fmt.Errorf("网桥 %s 上，%s 的应答 MAC %s 与容器 %s 不同。%s", s.Bridge, ip, device, s.MAC, advice)
	}
	if err != nil && out != "arping: applet not found" {
		return fmt.Errorf("未能在网桥 %s 上核实 %s 的 ARP 应答，请检查链路和地址", s.Bridge, ip)
	}
	return nil
}

// A live reply helps identify the device. Silence must never override a
// conflicting cache entry.
func arpProbeResult(bridge, ip, out string, runErr, cached error) (string, error) {
	if device := otherARPResponder(out, ip, ""); device != "" {
		return "responded", fmt.Errorf("网桥 %s 收到 %s 对 %s 的 ARP 应答。请核对地址占用和代理 ARP，或在关机时改用空闲地址", bridge, device, ip)
	}
	if cached != nil {
		return "cached", cached
	}
	if runErr == nil {
		return "no-reply", nil
	}
	if out == "arping: applet not found" {
		return "passive", nil
	}
	return "failed", fmt.Errorf("未能在网桥 %s 上完成地址冲突检测，请核对网桥链路和 BusyBox arping", bridge)
}
