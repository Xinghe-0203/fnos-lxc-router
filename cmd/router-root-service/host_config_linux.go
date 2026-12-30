package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"fnos-router/internal/lxcroot"
)

const (
	memoryKey   = "lxc.cgroup2.memory.max"
	cpuKey      = "lxc.cgroup2.cpu.max"
	addressKey  = "lxc.net.0.ipv4.address"
	gatewayKey  = "lxc.net.0.ipv4.gateway"
	configLimit = 64 << 10
)

type directive struct{ key, value string }

func quotas(s lxcroot.InstanceSpec) []directive {
	return []directive{
		{memoryKey, fmt.Sprint(int64(s.MemoryMiB) << 20)},
		{cpuKey, fmt.Sprintf("%d 100000", s.VCPUs*100000)},
	}
}

func resourceDirectives(s lxcroot.InstanceSpec) string {
	var b strings.Builder
	for _, item := range quotas(s) {
		fmt.Fprintf(&b, "%s = %s\n", item.key, item.value)
	}
	return b.String()
}

func configEntry(line string) (string, string) {
	key, value, ok := strings.Cut(line, "=")
	if !ok {
		return "", ""
	}
	return strings.TrimSpace(key), strings.TrimSpace(value)
}

// Do not allocate a host PTY for appliance guests. LXC creates a private
// /dev and devpts for SSH. Deny the real console device even if the image
// contains a 5:1 node or init tries to recreate one.
const managedConsole = `lxc.autodev = 1
lxc.tty.max = 0
lxc.pty.max = 1
lxc.console.path = none
lxc.cgroup2.devices.deny = c 5:1 rwm
`

// Only replace the complete, unambiguous block generated through 1.1.6.
// A user-supplied console, include or device policy stays under user control.
func headlessConsoleConfig(raw, dir string) (string, error) {
	if raw == "" || len(raw) > configLimit || strings.IndexByte(raw, 0) >= 0 {
		return "", errors.New("无法安全读取 LXC 配置，已取消启动")
	}
	logfile := filepath.Join(dir, "console.log")
	legacy := "\nlxc.autodev = 1\nlxc.tty.max = 2\nlxc.pty.max = 1\nlxc.console.logfile = " + logfile + "\n"
	prefix, suffix, found := strings.Cut(raw, legacy)
	// A later "allow = a" would reset the device restriction.
	if !found || !matchesDirectives(prefix, []directive{{"lxc.cgroup2.devices.allow", "a"}}) || !matchesDirectives(raw, []directive{
		{"lxc.autodev", "1"}, {"lxc.tty.max", "2"}, {"lxc.pty.max", "1"},
		{"lxc.console.logfile", logfile}, {"lxc.cgroup2.devices.allow", "a"},
	}) {
		return raw, nil
	}
	for line := range strings.SplitSeq(raw, "\n") {
		key, value := configEntry(line)
		if key == "lxc.include" || key == "lxc.tty.dir" || key == "lxc.cgroup2.devices.deny" ||
			(strings.HasPrefix(key, "lxc.console.") && key != "lxc.console.logfile") {
			return raw, nil
		}
		if key == "lxc.mount.entry" {
			fields := strings.Fields(value)
			if len(fields) > 1 {
				target := strings.TrimPrefix(filepath.Clean(fields[1]), "/")
				if target == "dev" || target == "dev/console" || target == "dev/pts" {
					return raw, nil
				}
			}
		}
	}
	next := prefix + "\n" + managedConsole + suffix
	if len(next) > configLimit {
		return "", errors.New("LXC 配置过大，已取消更新")
	}
	return next, nil
}

// Also used by explicit diagnostics while the instance is stopped.
func planConsoleConfig(dir string) ([]byte, string, error) {
	raw, err := readGuestFile(dir, "config", configLimit)
	if err != nil {
		return nil, "", errors.New("无法安全读取 LXC 配置")
	}
	next, err := headlessConsoleConfig(string(raw), dir)
	if err != nil {
		return nil, "", err
	}
	if readOnlyDevpts() && !matchesDirectives(next, []directive{{"lxc.tty.max", "0"}, {"lxc.console.path", "none"}}) {
		return nil, "", errors.New("宿主 /dev/pts 只读，实例控制台配置与原版不同。请在关机状态核对 LXC 控制台、设备和挂载设置，已保留原配置")
	}
	return raw, next, nil
}

// Use the same stop check, read-back and rollback as a settings edit.
func ensureHeadlessConsoleConfig(dir string, stopped func() bool) (err error) {
	raw, next, err := planConsoleConfig(dir)
	if err != nil || next == string(raw) {
		return err
	}
	stage := filepath.Join(dir, ".configure")
	if err := os.Mkdir(stage, 0700); err != nil {
		return errors.New("无法暂存 LXC 控制台配置，请核对 .configure 和磁盘空间")
	}
	keep := false
	defer func() {
		if !keep {
			if e := os.RemoveAll(stage); e != nil && err == nil {
				err = errors.New("控制台配置已写入，但未能清理 .configure，已阻止启动")
			}
		}
	}()
	if err := os.WriteFile(filepath.Join(stage, "config"), []byte(next), 0600); err != nil {
		return errors.New("无法暂存 LXC 控制台配置，已取消启动")
	}
	keep, err = commitSettings(dir, stage, []string{"config"}, func() bool {
		current, e := readGuestFile(dir, "config", configLimit)
		return e == nil && bytes.Equal(current, raw) && stopped()
	}, func() bool {
		current, e := readGuestFile(dir, "config", configLimit)
		return e == nil && string(current) == next
	})
	return err
}

func readOnlyDevpts() bool {
	const stReadOnly = 1
	var fs syscall.Statfs_t
	return syscall.Statfs("/dev/pts", &fs) == nil && fs.Flags&stReadOnly != 0
}

// Only a unique assignment counts. A missing value in the expected list
// denotes a directive that must be absent (e.g. a DHCP guest's static IP).
func matchesDirectives(raw string, want []directive) bool {
	found := make(map[string]int)
	for line := range strings.SplitSeq(raw, "\n") {
		key, value := configEntry(line)
		for _, item := range want {
			if item.key != key {
				continue
			}
			if item.value == "" || strings.Join(strings.Fields(value), " ") != item.value {
				return false
			}
			found[key]++
		}
	}
	for _, item := range want {
		if item.value != "" && found[item.key] != 1 {
			return false
		}
	}
	return true
}

// Report configuration, not the effective limits imposed by the kernel.
func limitsConfigured(dir string, spec lxcroot.InstanceSpec) bool {
	data, err := readGuestFile(dir, "config", configLimit)
	return err == nil && matchesDirectives(string(data), quotas(spec))
}

// Merge only the selected LXC directives; leave include files, mounts,
// other NICs, environment and custom comments byte-for-byte intact.
func mergeHostConfig(dir string, old, next lxcroot.InstanceSpec, limits bool) ([]byte, error) {
	raw, err := readGuestFile(dir, "config", configLimit)
	if err != nil || len(raw) == 0 || strings.IndexByte(string(raw), 0) >= 0 {
		return nil, errors.New("无法读取原 LXC 配置，已取消保存")
	}
	var changes []directive
	if limits {
		changes = quotas(next)
	}
	if old.AddressMode != next.AddressMode || old.Address != next.Address {
		changes = append(changes, directive{addressKey, next.Address})
	}
	if old.AddressMode != next.AddressMode || old.Gateway != next.Gateway {
		changes = append(changes, directive{gatewayKey, next.Gateway})
	}
	seen := make(map[string]bool)
	var out strings.Builder
	put := func(d directive) {
		if d.value != "" {
			if out.Len() > 0 && !strings.HasSuffix(out.String(), "\n") {
				out.WriteByte('\n')
			}
			fmt.Fprintf(&out, "%s = %s\n", d.key, d.value)
		}
	}
lines:
	for line := range strings.SplitAfterSeq(string(raw), "\n") {
		key, value := configEntry(line)
		for _, d := range changes {
			if d.key != key {
				continue
			}
			if seen[key] || (key == addressKey && value != old.Address) || (key == gatewayKey && value != old.Gateway) {
				return nil, fmt.Errorf("LXC 配置 %s 重复或与原记录不符，请先核对，已取消保存", key)
			}
			seen[key] = true
			put(d)
			continue lines
		}
		out.WriteString(line)
	}
	for _, d := range changes {
		if !seen[d.key] {
			put(d)
		}
	}
	if out.Len() > configLimit || !matchesDirectives(out.String(), changes) {
		return nil, errors.New("合并后的 LXC 配置过大或无法核实")
	}
	return []byte(out.String()), nil
}
