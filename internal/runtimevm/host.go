// Package runtimevm manages only application-owned BIOS guests on qemu:///system.
// Inspection never edits host networking or explicitly starts services.
package runtimevm

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"
)

const uri = "qemu:///system"
const prefix = "fnos-router-"

type Check struct {
	ID     string `json:"id"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
}
type Report struct {
	Arch   string  `json:"arch"`
	Ready  bool    `json:"ready"`
	Checks []Check `json:"checks"`
}

type Manager struct {
	mu         sync.Mutex
	dataDir    string
	run        func(context.Context, string, ...string) (string, error)
	kvm        func() bool
	interfaces func() ([]net.Interface, error)
}

func New(dataDir string) *Manager {
	return &Manager{dataDir: dataDir, run: runCommand, interfaces: net.Interfaces, kvm: func() bool {
		s, e := os.Stat("/dev/kvm")
		return e == nil && s.Mode()&os.ModeCharDevice != 0
	}}
}

// Do not inherit PATH, libvirt URIs, editor options, proxy or shell settings.
const systemPath = "/usr/sbin:/usr/bin:/sbin:/bin"

type output struct{ buf bytes.Buffer }

func (b *output) Write(p []byte) (int, error) {
	if len(p) > (2<<20)-b.buf.Len() {
		return 0, errors.New("管理命令输出超出限制")
	}
	return b.buf.Write(p)
}

func runCommand(ctx context.Context, bin string, args ...string) (string, error) {
	if bin != "virsh" && bin != "ovs-vsctl" {
		return "", errors.New("未知管理工具")
	}
	var path string
	for _, dir := range filepath.SplitList(systemPath) {
		candidate := filepath.Join(dir, bin)
		if st, e := os.Stat(candidate); e == nil && st.Mode().IsRegular() && st.Mode().Perm()&0111 != 0 {
			path = candidate
			break
		}
	}
	if path == "" {
		return "", fmt.Errorf("未在系统目录找到 %s", bin)
	}
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = []string{"PATH=" + systemPath, "LC_ALL=C", "LANG=C"}
	cmd.WaitDelay = 2 * time.Second
	var out output
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		// No disk paths, domain XML or arbitrary service stderr in API errors.
		return "", fmt.Errorf("%s 执行失败，请检查飞牛服务、访问权限和系统日志", bin)
	}
	return strings.TrimSpace(out.buf.String()), nil
}

func (m *Manager) read(ctx context.Context, args ...string) (string, error) {
	return m.run(ctx, "virsh", append([]string{"--connect", uri, "--readonly"}, args...)...)
}
func (m *Manager) change(ctx context.Context, args ...string) error {
	_, err := m.run(ctx, "virsh", append([]string{"--connect", uri}, args...)...)
	if err != nil {
		return fmt.Errorf("%s: %w", args[0], err)
	}
	return nil
}

var bridgePattern = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}$`)

// Bridges lists real OVS bridges only. Never create a bridge or choose by default.
func (m *Manager) Bridges(ctx context.Context) ([]string, error) {
	// Without --dry-run, even list-br can initialize an empty OVSDB.
	out, e := m.run(ctx, "ovs-vsctl", "--timeout=4", "--dry-run", "--no-wait", "--real", "list-br")
	if e != nil {
		return nil, e
	}
	list := []string{}
	for _, br := range strings.Split(out, "\n") {
		if bridgePattern.MatchString(br) && br != "lo" {
			list = append(list, br)
		}
	}
	slices.Sort(list)
	return slices.Compact(list), nil
}
func (m *Manager) checkBridge(ctx context.Context, br string) error {
	list, e := m.Bridges(ctx)
	if e != nil {
		return e
	}
	if !slices.Contains(list, br) {
		return errors.New("所选 OVS 网桥不存在，请重新选择")
	}
	return nil
}

func (m *Manager) Preflight(ctx context.Context) Report {
	r := Report{Arch: runtime.GOARCH, Ready: true}
	add := func(id string, ok bool, yes, no string) {
		detail := yes
		if !ok {
			r.Ready = false
			detail = no
		}
		r.Checks = append(r.Checks, Check{id, ok, detail})
	}
	add("arch", runtime.GOOS == "linux" && runtime.GOARCH == "amd64", "x86_64 · BIOS", "首版只支持 x86_64 Linux 宿主机")
	add("kvm", m.kvm(), "已检测到 /dev/kvm", "未检测到 /dev/kvm，请检查 CPU 虚拟化和飞牛虚拟机功能")
	_, err := m.read(ctx, "list", "--all", "--name")
	add("libvirt", err == nil, "可读取 "+uri, "无法通过 virsh 读取系统虚拟机服务，请检查安装和权限")
	ok := false
	if err == nil {
		caps, err := m.read(ctx, "domcapabilities", "--virttype", "kvm", "--arch", "x86_64")
		ok = err == nil && strings.Contains(caps, "<domain>kvm</domain>") && strings.Contains(caps, "<arch>x86_64</arch>")
	}
	add("qemu", ok, "系统支持 x86_64 KVM 来宾", "无法确认系统 QEMU/KVM 支持 x86_64")
	bridges, err := m.Bridges(ctx)
	reason := "未找到可用的现有 OVS 网桥，请先在飞牛中确认网络"
	if err != nil {
		reason = "无法列出 OVS 网桥，请检查 ovs-vsctl、服务和权限"
	}
	add("ovs", err == nil && len(bridges) > 0, fmt.Sprintf("检测到 %d 个 OVS 网桥", len(bridges)), reason)
	return r
}
