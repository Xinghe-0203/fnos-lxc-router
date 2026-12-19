// Package lxcprobe gathers read-only evidence for an isolated LXC side router.
// It does not start LXC, load kernel modules, open TUN, or edit host networking.
package lxcprobe

import (
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	available = "available"
	missing   = "missing"
	unknown   = "unknown"
)

type Check struct {
	ID       string `json:"id"`
	Optional bool   `json:"optional,omitempty"`
	OK       bool   `json:"ok"`
	Status   string `json:"status"`
	Detail   string `json:"detail"`
}

type Report struct {
	Arch        string       `json:"arch"`
	Backend     string       `json:"backend"`
	Kernel      string       `json:"kernel"`
	Ready       bool         `json:"ready"`
	Checks      []Check      `json:"checks"`
	Bridges     []string     `json:"bridges"`
	BridgeLinks []BridgeLink `json:"bridgeLinks"`
}

// Ready only means the observed prerequisites were positive. Container
// permissions and the forwarding path still need an isolated on-host test.
func Preflight(ctx context.Context) Report          { return host().probe(ctx) }
func Bridges(ctx context.Context) ([]string, error) { return host().bridges(ctx) }

// FPKReader has no Incus transport. Both status and the plan's repeated
// preflight use this same restricted source, with normal OVS enumeration.
type FPKReader struct{ src source }

func ForFPK() FPKReader {
	s := host()
	// The manual FPK obtains OVS bridges through its root helper. Do not run
	// ovs-vsctl as the unprivileged package account: it cannot read the local
	// OVS database and would only emit permission-denied noise in syslog.
	s.noDirectOVS = true
	s.incus = nil
	return FPKReader{src: s}
}

func (s source) forFPK() FPKReader {
	s.incus = nil
	return FPKReader{src: s}
}

func (r FPKReader) Preflight(ctx context.Context) Report { return r.src.probe(ctx) }

const incusNotProbed = "FPK 不直接探测 Incus 管理接口，无法据此判断服务是否可用。"

type source struct {
	root          fs.FS
	listOVS       func(context.Context, string) (string, error)
	isTun         func(fs.FileInfo) bool
	incus         func(context.Context) error
	interfaces    func() ([]net.Interface, error)
	addresses     func() ([]net.Addr, error)
	useBootConfig bool
	noDirectOVS   bool
}

func host() source {
	return source{
		root: os.DirFS("/"), listOVS: listOVS, incus: incusAPI,
		interfaces: net.Interfaces, addresses: net.InterfaceAddrs,
		isTun: func(st fs.FileInfo) bool {
			info, ok := st.Sys().(*syscall.Stat_t)
			// Linux /dev/net/tun is the misc device major 10, minor 200.
			return ok && st.Mode()&fs.ModeCharDevice != 0 && info.Rdev == 10<<8|200
		},
		useBootConfig: true,
	}
}

func (s source) tool(name string) (string, error) {
	var incomplete bool
	for _, dir := range []string{"usr/sbin/", "usr/bin/", "sbin/", "bin/"} {
		st, e := fs.Stat(s.root, dir+name)
		if e == nil && st.Mode().IsRegular() && st.Mode().Perm()&0111 != 0 {
			return "/" + dir + name, nil
		}
		if !errors.Is(e, fs.ErrNotExist) {
			incomplete = true
		}
	}
	if incomplete {
		return "", fs.ErrPermission
	}
	return "", fs.ErrNotExist
}

const maxOVSBytes = 64 << 10

type commandOutput struct {
	buf    []byte
	cancel context.CancelFunc
}

func (b *commandOutput) Write(p []byte) (int, error) {
	if len(p) > maxOVSBytes-len(b.buf) {
		b.cancel()
		return 0, errors.New("OVS 输出超过限制")
	}
	b.buf = append(b.buf, p...)
	return len(p), nil
}

// Reject unexpected ownership, writable binaries, and executable paths
// escaping the four fixed system directories. Resolve merged /usr symlinks.
func trustedOVS(path string) (string, error) {
	resolved, e := filepath.EvalSymlinks(path)
	if e != nil {
		return "", e
	}
	if !slices.Contains([]string{"/bin/ovs-vsctl", "/sbin/ovs-vsctl", "/usr/bin/ovs-vsctl", "/usr/sbin/ovs-vsctl"}, resolved) {
		return "", fs.ErrPermission
	}
	for current := resolved; current != "/"; current = filepath.Dir(current) {
		st, e := os.Lstat(current)
		if e != nil {
			return "", e
		}
		info, ok := st.Sys().(*syscall.Stat_t)
		if !ok || info.Uid != 0 || st.Mode().Perm()&0022 != 0 {
			return "", fs.ErrPermission
		}
		if current == resolved {
			if !st.Mode().IsRegular() || st.Mode()&(fs.ModeSetuid|fs.ModeSetgid) != 0 || st.Mode().Perm()&0111 == 0 {
				return "", fs.ErrPermission
			}
		} else if !st.IsDir() {
			return "", fs.ErrPermission
		}
	}
	return resolved, nil
}

// listOVS is the probe's only subprocess. WaitDelay also bounds a pipe
// inherited by a descendant after the direct child has already exited.
func listOVS(ctx context.Context, path string) (string, error) {
	path, e := trustedOVS(path)
	if e != nil {
		return "", e
	}
	return runBridgeQuery(ctx, path, (*exec.Cmd).Run)
}

func runBridgeQuery(ctx context.Context, path string, run func(*exec.Cmd) error) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	// Even list-br can initialize an empty OVSDB. Abort any updates and
	// never wait for ovs-vswitchd to apply a transaction we did not commit.
	cmd := exec.CommandContext(ctx, path, "--timeout=4", "--dry-run", "--no-wait", "--real", "list-br")
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	cmd.WaitDelay = 500 * time.Millisecond
	out := &commandOutput{cancel: cancel}
	cmd.Stdout = out
	if e := run(cmd); e != nil {
		return "", e
	}
	return string(out.buf), nil
}

var (
	bridgeName  = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}$`)
	releaseName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.+-]{0,127}$`)
)

func (s source) bridges(ctx context.Context) ([]string, error) {
	if e := ctx.Err(); e != nil {
		return nil, e
	}
	path, e := s.tool("ovs-vsctl")
	if e != nil {
		return nil, fmt.Errorf("未找到可用的 ovs-vsctl: %w", e)
	}
	out, e := s.listOVS(ctx, path)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if e != nil {
		return nil, errors.New("无法读取现有 OVS 网桥，请检查 OVS 服务与访问权限")
	}
	bridges := []string{}
	// Bound the filesystem work as well as the subprocess output. Never
	// expose a truncated subset as the complete bridge inventory.
	seen := make(map[string]bool)
	for name := range strings.SplitSeq(out, "\n") {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if !bridgeName.MatchString(name) || name == "lo" || seen[name] {
			continue
		}
		if len(seen) >= maxBridgeCandidates {
			return nil, errors.New("OVS 网桥数量超过只读检查上限，未返回局部结果")
		}
		seen[name] = true
		// LXC identifies OVS by the absence of a Linux bridge sysfs node.
		// Require positive OVS DB membership and a visible netdev as well.
		path := "sys/class/net/" + name
		netdev, e := fs.Stat(s.root, path)
		if e != nil || !netdev.IsDir() {
			continue
		}
		if _, e = fs.Stat(s.root, path+"/bridge"); errors.Is(e, fs.ErrNotExist) {
			bridges = append(bridges, name)
		}
	}
	slices.Sort(bridges)
	return bridges, nil
}

func (s source) text(path string) (string, error) {
	return s.boundedText(path, 4<<20)
}

func (s source) boundedText(path string, max int64) (string, error) {
	st, e := fs.Stat(s.root, path)
	if e != nil {
		return "", e
	}
	if !st.Mode().IsRegular() {
		return "", fs.ErrInvalid
	}
	f, e := s.root.Open(path)
	if e != nil {
		return "", e
	}
	defer f.Close()
	var r io.Reader = f
	if path == "proc/config.gz" {
		gz, e := gzip.NewReader(f)
		if e != nil {
			return "", e
		}
		defer gz.Close()
		r = gz
	}
	data, e := io.ReadAll(io.LimitReader(r, max+1))
	if e != nil || int64(len(data)) > max {
		return "", errors.New("系统信息不可读或过大")
	}
	return strings.TrimSpace(string(data)), nil
}

func statusFor(e error) string {
	if e == nil {
		return available
	}
	if errors.Is(e, fs.ErrNotExist) {
		return missing
	}
	return unknown
}

func (r *Report) add(id, state, detail string) {
	r.Checks = append(r.Checks, Check{ID: id, OK: state == available, Status: state, Detail: detail})
	if state != available {
		r.Ready = false
	}
}
func (s source) probe(ctx context.Context) Report {
	r := Report{Arch: runtime.GOARCH, Ready: true, Bridges: []string{}, BridgeLinks: []BridgeLink{}}
	release, _ := s.text("proc/sys/kernel/osrelease")
	if releaseName.MatchString(release) {
		r.Kernel = release
	}
	for _, tool := range []string{"lxc-start", "lxc-stop", "lxc-info", "lxc-attach"} {
		path, e := s.tool(tool)
		detail := "已找到 " + path + "（未执行）"
		if e != nil {
			detail = "系统目录下未发现可核实的 " + tool
		}
		r.add(tool, statusFor(e), detail)
	}
	if r.Ready {
		r.Backend = "lxc"
	}
	client, clientErr := s.tool("incus")
	var apiErr error = fs.ErrPermission
	if s.incus != nil && clientErr == nil && ctx.Err() == nil {
		apiErr = s.incus(ctx)
	}
	clientDesc := "已找到 " + client + "（未执行）"
	if clientErr != nil {
		clientDesc = "标准系统目录下未找到可核实的 Incus 客户端"
	}
	apiDesc := "本地 Incus API 接受当前身份的只读查询；未验证管理授权或来宾启动"
	if s.incus == nil {
		apiDesc = incusNotProbed
	} else if apiErr != nil {
		apiDesc = "未核实本地 Incus API 的访问权限或服务身份；未连接远端"
		if clientErr != nil {
			apiDesc = "未核实 Incus 客户端，跳过高权限系统套接字查询"
		}
		if errors.Is(apiErr, fs.ErrNotExist) {
			apiDesc = "标准路径缺少 Incus 系统套接字"
		}
		if errors.Is(apiErr, errInsecureSocket) {
			apiDesc = "Incus 套接字权限过宽或身份异常，拒绝查询"
		}
	}
	if clientErr == nil && apiErr == nil {
		r.Backend = "incus"
		for i := range r.Checks {
			r.Checks[i].Optional = true
		}
	}
	r.Checks = append(r.Checks,
		Check{ID: "incus-client", Optional: r.Backend != "incus", OK: clientErr == nil, Status: statusFor(clientErr), Detail: clientDesc},
		Check{ID: "incus-api", Optional: r.Backend != "incus", OK: apiErr == nil, Status: statusFor(apiErr), Detail: apiDesc},
	)
	r.Ready = r.Backend != ""
	for _, ns := range []struct{ kind, label string }{{"user", "用户"}, {"net", "网络"}} {
		state, detail := s.namespace(ns.kind, ns.label)
		r.add(ns.kind+"ns", state, detail)
	}
	ctl, e := s.text("sys/fs/cgroup/cgroup.controllers")
	if e != nil {
		ctl, e = s.text("sys/fs/cgroup/unified/cgroup.controllers")
	}
	if e != nil {
		r.add("cgroup2", unknown, "标准挂载点的 cgroup v2 控制器不可见")
	} else if !slices.Contains(strings.Fields(ctl), "memory") {
		r.add("cgroup2", missing, "cgroup v2 可见，但当前层级未提供 memory 控制器")
	} else {
		r.add("cgroup2", available, "cgroup v2 可见并提供 memory；写权限与委派未测试")
	}
	if _, e := s.tool("ovs-vsctl"); e != nil {
		r.add("ovs", statusFor(e), "未找到可用的 ovs-vsctl")
	} else if s.noDirectOVS {
		r.add("ovs", unknown, "等待本机 root 助手核实 OVS 网桥")
	} else if bridges, e := s.bridges(ctx); e != nil {
		r.add("ovs", unknown, e.Error())
	} else if len(bridges) == 0 {
		r.add("ovs", unknown, "未找到同时可由 OVS 和当前网络命名空间核实的网桥")
	} else {
		r.Bridges = bridges
		for _, bridge := range bridges {
			if ctx.Err() != nil {
				break
			}
			r.BridgeLinks = append(r.BridgeLinks, s.bridgeLink(bridge))
		}
		r.add("ovs", available, fmt.Sprintf("可见 %d 个现有 OVS 网桥；未挂接端口", len(bridges)))
	}
	if st, e := fs.Stat(s.root, "dev/net/tun"); e != nil {
		r.add("tun", statusFor(e), "当前环境未发现可核实的 /dev/net/tun")
	} else if !s.isTun(st) {
		r.add("tun", missing, "/dev/net/tun 不是预期的字符设备")
	} else {
		r.add("tun", available, "TUN 设备节点可见；未打开或测试容器授权")
	}
	loaded, _ := s.text("proc/modules")
	boot, builtin := "", ""
	if r.Kernel != "" {
		boot, _ = s.text("boot/config-" + r.Kernel)
		builtin, _ = s.text("lib/modules/" + r.Kernel + "/modules.builtin")
	}
	active, _ := s.text("proc/config.gz")
	// fnOS ships the matching /boot/config-<running release> without
	// exposing /proc/config.gz. Only use it for the exact running kernel.
	if active == "" && r.Kernel != "" && s.useBootConfig {
		active = boot
	}
	for _, id := range []string{"veth", "nf_tables", "nft_tproxy", "nft_socket"} {
		state, detail := s.feature(id, active, loaded, boot, builtin)
		r.add(id, state, detail)
	}
	s.firewall4(&r, active, loaded)
	if ctx.Err() != nil {
		r.add("probe", unknown, "检查被取消或超时，结果不完整")
	}
	return r
}

func (s source) namespace(kind, label string) (string, string) {
	if _, e := fs.Stat(s.root, "proc/self/ns/"+kind); e != nil {
		return unknown, label + "命名空间不可见，可能是 procfs 被限制"
	}
	if raw, e := s.text("proc/sys/user/max_" + kind + "_namespaces"); e == nil {
		cap, e := strconv.ParseUint(raw, 10, 64)
		if e != nil {
			return unknown, label + "命名空间上限无法解析"
		}
		if cap == 0 {
			return missing, label + "命名空间数量上限为 0，不可新建"
		}
		return available, label + "命名空间可见且上限非零；未验证剩余配额或创建权限"
	}
	return available, label + "命名空间可见；无法核实配额，未尝试创建"
}

func (s source) feature(id, active, loaded, boot, builtin string) (string, string) {
	key := "CONFIG_" + strings.ToUpper(id)
	has := func(body, line string) bool { return strings.Contains("\n"+body+"\n", "\n"+line+"\n") }
	if has(active, key+"=y") {
		return available, key + " 已内置于运行中的内核"
	}
	if has(active, "# "+key+" is not set") {
		return missing, key + " 在运行内核中明确禁用"
	}
	if state, detail := s.liveModule(id, loaded); detail != "" {
		return state, detail
	}
	if has(active, key+"=m") {
		return unknown, key + " 编译为模块，未确认已加载；本次未加载模块"
	}
	// Files in /boot or /lib may belong to a different system than the
	// current kernel namespace. Treat their positive claims as hints only.
	if has(boot, key+"=y") || strings.Contains(builtin, "/"+id+".ko\n") || strings.HasSuffix(builtin, "/"+id+".ko") {
		return unknown, key + " 在磁盘记录中为内置，运行内核尚未核实"
	}
	if has(boot, key+"=m") {
		return unknown, key + " 在磁盘记录中为模块，未确认加载"
	}
	return unknown, key + " 的运行状态不明，不能据此断言内核缺少支持"
}

// An empty detail means no live module observation, not a missing capability.
func (s source) liveModule(id, loaded string) (string, string) {
	found := false
	for line := range strings.SplitSeq(loaded, "\n") {
		if !strings.HasPrefix(line, id) {
			continue
		}
		fields := strings.Fields(line)
		if fields[0] != id {
			continue
		}
		if found || len(fields) < 6 {
			return unknown, id + " 模块记录重复或不完整"
		}
		if fields[4] != "Live" {
			return unknown, id + " 模块状态正在变化"
		}
		found = true
	}
	if found {
		return available, id + " 已加载（/proc/modules）"
	}
	if st, e := fs.Stat(s.root, "sys/module/"+id); e == nil && st.IsDir() {
		if phase, e := s.text("sys/module/" + id + "/initstate"); e == nil {
			if phase == "live" {
				return available, id + " 已加载（sysfs initstate）"
			}
			return unknown, id + " 尚未确认处于运行状态"
		}
		return unknown, id + " 有 sysfs 目录，缺少内置或加载完成的证据"
	}
	return unknown, ""
}

// OverlayBridges replaces the OVS observation when the unprivileged panel
// account cannot open the local OVS database but the root service can. It
// only re-derives bridge links from sysfs and never invents a bridge.
func OverlayBridges(r Report, bridges []string) Report {
	if len(bridges) == 0 || len(bridges) > maxBridgeCandidates {
		return r
	}
	s := host()
	out := r
	out.Bridges = []string{}
	out.BridgeLinks = []BridgeLink{}
	for _, bridge := range bridges {
		if !bridgeName.MatchString(bridge) || bridge == "lo" {
			continue
		}
		out.Bridges = append(out.Bridges, bridge)
		out.BridgeLinks = append(out.BridgeLinks, s.bridgeLink(bridge))
	}
	if len(out.Bridges) == 0 {
		return r
	}
	slices.Sort(out.Bridges)
	found := false
	for i := range out.Checks {
		if out.Checks[i].ID != "ovs" {
			continue
		}
		found = true
		out.Checks[i].OK = true
		out.Checks[i].Status = available
		out.Checks[i].Detail = fmt.Sprintf("可见 %d 个现有 OVS 网桥；未挂接端口", len(out.Bridges))
	}
	if !found {
		out.Checks = append(out.Checks, Check{ID: "ovs", OK: true, Status: available,
			Detail: fmt.Sprintf("可见 %d 个现有 OVS 网桥；未挂接端口", len(out.Bridges))})
	}
	out.Ready = out.Backend != ""
	for _, c := range out.Checks {
		if !c.Optional && !c.OK {
			out.Ready = false
		}
	}
	return out
}
