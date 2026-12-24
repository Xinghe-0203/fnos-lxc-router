package main

import (
	"errors"
	"fmt"
	"strings"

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
