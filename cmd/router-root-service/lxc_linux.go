package main

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"fnos-router/internal/guest"
	"fnos-router/internal/lxcroot"
)

const (
	// Containers live outside /var/lib/<appname>: fnOS removes that directory on
	// uninstall, which would silently destroy every guest.
	lxcStore     = "/var/lib/fnos-router-lxc/instances"
	appVar       = "/var/apps/fnos-router/var"
	maxLXCResult = 2 << 10
	oPathLinux   = 0x200000
)

// Fixed system directories only; never accept a path from the package
// account, PATH lookup or environment. Files must be root-owned, regular,
// executable and without setuid/setgid bits.
func toolPath(name string) string {
	if strings.Contains(name, "/") || name == "" || name == "." || name == ".." {
		return ""
	}
	for _, dir := range []string{"/usr/sbin/", "/usr/bin/", "/sbin/", "/bin/"} {
		candidate := dir + name
		info, err := os.Lstat(candidate)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 ||
			info.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0 {
			continue
		}
		raw, ok := info.Sys().(*syscall.Stat_t)
		if !ok || raw.Uid != 0 {
			continue
		}
		return candidate
	}
	return ""
}

var (
	lxcID      = regexp.MustCompile(`^router-[a-f0-9]{10}$`)
	lxcBridge  = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}$`)
	lxcImageID = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,40}$`)
)

// rootBridges enumerates OVS bridges as root using the same fixed, aborting
// read-only query as the panel probe. It is used by the helper's own fixed
// commands (bridges, create, start) so no net/http or Incus code is linked.
func rootBridges(ctx context.Context) ([]string, error) {
	ovs := toolPath("ovs-vsctl")
	if ovs == "" {
		return nil, errors.New("未找到 ovs-vsctl")
	}
	out, err := runFixed(ctx, ovs, "--timeout=4", "--dry-run", "--no-wait", "--real", "list-br")
	if err != nil {
		return nil, errors.New("无法读取 OVS 网桥")
	}
	seen := map[string]bool{}
	items := []string{}
	for _, name := range strings.Split(out, "\n") {
		if !lxcBridge.MatchString(name) || name == "lo" || seen[name] {
			continue
		}
		if _, err := os.Stat(filepath.Join("/sys/class/net", name)); err != nil {
			continue
		}
		if _, err := os.Stat(filepath.Join("/sys/class/net", name, "bridge")); err == nil {
			continue
		}
		seen[name] = true
		items = append(items, name)
		if len(items) > 256 {
			return nil, errors.New("OVS 网桥过多")
		}
	}
	slices.Sort(items)
	return items, nil
}

func commandContext(parent context.Context, cmd lxcroot.Command) (context.Context, context.CancelFunc) {
	limit := 120 * time.Second
	switch cmd.Op {
	case "create", "export", "snapshot", "restore", "import":
		limit = lxcroot.ArchiveTimeout
	case "install", "action":
		limit = 300 * time.Second
	}
	deadline := time.UnixMilli(cmd.DeadlineMS)
	// A queued command cannot outlive its caller. Reserve a margin for
	// final sync, reporting and the last identity check.
	margin := min(lxcroot.ReplyMargin, max(0, time.Until(deadline)/10))
	if limit == lxcroot.ArchiveTimeout {
		margin = lxcroot.ReplyMargin
	}
	return context.WithTimeout(parent, min(limit, time.Until(deadline)-margin))
}

func commandResult(parent context.Context, cmd lxcroot.Command, gid int) lxcroot.Result {
	ctx, cancel := commandContext(parent, cmd)
	defer cancel()
	if ctx.Err() != nil {
		return lxcroot.Result{Error: "操作已过期，未执行，请刷新核实"}
	}
	lease, err := lxcroot.BeginOperation(lxcroot.LifecycleDirectory)
	if err != nil {
		return lxcroot.Result{Error: "应用正在维护或无法核实维护状态，未执行操作，请稍后刷新"}
	}
	defer lease.Close()
	var res lxcroot.Result
	switch cmd.Op {
	case "bridges":
		names, err := rootBridges(ctx)
		if err != nil {
			res.Error = "无法读取 OVS 网桥，请检查 openvswitch 服务"
			return res
		}
		res.OK, res.Bridges = true, names
	case "list":
		items, err := listLXC(ctx)
		if err != nil {
			res.Error = err.Error()
			return res
		}
		res.OK, res.Instances, res.Storage = true, items, storageReport()
	case "create":
		if cmd.Instance == nil {
			res.Error = "缺少容器配置"
			return res
		}
		if err := createLXC(ctx, *cmd.Instance); err != nil {
			res.Error = err.Error()
			return res
		}
		res.OK, res.State = true, "stopped"
	case "configure":
		if err := configureLXC(ctx, cmd.ID, cmd.Settings); err != nil {
			res.Error = err.Error()
			return res
		}
		res.OK, res.State = true, "stopped"
	case "action":
		state, err := actLXC(ctx, cmd.ID, cmd.Action)
		if err != nil {
			res.Error = err.Error()
			var failure *startFailure
			if errors.As(err, &failure) {
				res.StartFailure = failure.stage
			}
			return res
		}
		res.OK, res.State = true, state
		res.NetworkReady = cmd.Action == "start" && state == "running"
	case "install":
		out, err := installGuestPackage(ctx, cmd.ID, cmd.Package)
		if err != nil {
			res.Error = err.Error()
			return res
		}
		res.OK, res.Install = true, &out
	case "export":
		return archiveResult(writeArchive(ctx, cmd.ID, exportDir, gid))
	case "snapshot":
		return archiveResult(writeArchive(ctx, cmd.ID, snapshotDir, gid))
	case "archives":
		dir := exportDir
		if cmd.Action == "snapshots" {
			dir = snapshotDir
		}
		if cmd.Action != "exports" && cmd.Action != "snapshots" {
			res.Error = "归档类型无效"
			return res
		}
		page, err := listArchivePage(ctx, dir, cmd.ID, cmd.Page)
		if err != nil {
			res.Error = err.Error()
			return res
		}
		res.OK, res.Page = true, &page
	case "snapshot-delete", "export-delete":
		dir := snapshotDir
		if cmd.Op == "export-delete" {
			dir = exportDir
		}
		if err := deleteArchive(ctx, dir, cmd.Action, cmd.SHA256); err != nil {
			res.Error = err.Error()
			return res
		}
		res.OK = true
	case "restore":
		return archiveResult(restoreSnapshot(ctx, cmd.ID, cmd.Action, cmd.SHA256, gid))
	case "import":
		opts := lxcroot.ImportOptions{}
		if cmd.Options != nil {
			opts = *cmd.Options
		}
		spec, err := importContainer(ctx, cmd.Action, opts)
		if err != nil {
			res.Error = err.Error()
			return res
		}
		res.OK, res.State = true, "stopped"
		res.Instances = []lxcroot.InstanceView{{Config: spec, State: "stopped"}}
	case "ovsinfo":
		items, err := ovsInfo(ctx)
		if err != nil {
			res.Error = err.Error()
			return res
		}
		res.OK, res.OVS = true, items
	case "diagnose":
		d, err := diagnoseLXC(ctx, cmd.ID)
		if err != nil {
			res.Error = err.Error()
			return res
		}
		res.OK, res.Diagnose = true, &d
	default:
		res.Error = "不支持的本机操作"
	}
	return res
}

type limitedBuffer struct{ b []byte }

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if len(p) > 64<<10-len(l.b) {
		return 0, errors.New("output limit")
	}
	l.b = append(l.b, p...)
	return len(p), nil
}

func runFixed(ctx context.Context, name string, args ...string) (string, error) {
	return runFixedInput(ctx, nil, name, args...)
}

func runFixedInput(ctx context.Context, input *os.File, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	if input != nil {
		cmd.Stdin = input
	}
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	cmd.WaitDelay = 2 * time.Second
	var out limitedBuffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	if len(out.b) > 2048 {
		out.b = out.b[:2048]
	}
	return strings.TrimSpace(string(out.b)), err
}

func validLXCNetwork(s lxcroot.InstanceSpec) (guest.Network, error) {
	if !lxcBridge.MatchString(s.Bridge) || s.Bridge == "lo" {
		return guest.Network{}, errors.New("请选择有效的 OVS 网桥")
	}
	if !lxcImageID.MatchString(s.ImageID) {
		return guest.Network{}, errors.New("请选择已校验的 rootfs 依赖")
	}
	if strings.TrimSpace(s.Name) == "" || utf8.RuneCountInString(s.Name) > 60 {
		return guest.Network{}, errors.New("名称不能为空且不超过 60 个字符")
	}
	if s.MemoryMiB < 128 || s.MemoryMiB > 8192 || s.VCPUs < 1 || s.VCPUs > 8 {
		return guest.Network{}, errors.New("内存应为 128–8192 MiB，CPU 为 1–8")
	}
	n := guest.Network{MAC: strings.ToLower(strings.TrimSpace(s.MAC)), AddressMode: s.AddressMode,
		Address: s.Address, Gateway: s.Gateway, DNS: append([]string(nil), s.DNS...)}
	if err := guest.Validate(n); err != nil {
		return guest.Network{}, err
	}
	return n, nil
}

func downloadsPath() (string, error) {
	resolved, err := filepath.EvalSymlinks(appVar)
	if err != nil || !filepath.IsAbs(resolved) {
		return "", errors.New("应用数据目录不可用")
	}
	return filepath.Join(resolved, "downloads"), nil
}

const openWrtRootFSPin = "55e52bb34de582a1ebe56bd50f94ff54ac7c77f5bca9cae807656d1930456da4"

// The official OpenWrt container rootfs ships neither /etc/init.d/rcS nor a
// working ubus bootstrap for procd, and procd runs with a 0077 umask in this
// environment. These three small files make the stock rootfs boot as a
// managed side router. They are written into the guest rootfs only.
//
//go:embed guest/rcS.sh
var guestRCS string

const guestInit = `#!/bin/sh
# Container PID 1 wrapper: use the default umask so services create readable
# runtime files, then hand over to the stock OpenWrt init (preinit + procd).
umask 022
exec /sbin/init
`

//go:embed guest/boot.sh
var guestBoot string

func listLXC(ctx context.Context) ([]lxcroot.InstanceView, error) {
	entries, err := os.ReadDir(lxcStore)
	if errors.Is(err, os.ErrNotExist) {
		return []lxcroot.InstanceView{}, nil
	}
	if err != nil {
		return nil, errors.New("无法读取 LXC 容器目录")
	}
	items := []lxcroot.InstanceView{}
	for _, entry := range entries {
		if !entry.IsDir() || !lxcID.MatchString(entry.Name()) {
			continue
		}
		id := entry.Name()
		meta, err := os.ReadFile(filepath.Join(lxcStore, id, "meta.json"))
		if err != nil || len(meta) > 8192 {
			continue
		}
		var spec lxcroot.InstanceSpec
		if json.Unmarshal(meta, &spec) != nil || spec.ID != id {
			continue
		}
		state, pid := lxcStatePID(ctx, id)
		port, link := ovsPort(ctx, id)
		root := filepath.Join(lxcStore, id, "rootfs")
		plugin := openClashState(root)
		var core, setting string
		if plugin == "installed" {
			core, setting = openClashDetails(root)
		}
		addresses, lan, gateway := lxcAddresses(ctx, id, spec, pid)
		items = append(items, lxcroot.InstanceView{
			Revision: configRevision(meta), OpenClash: plugin, OpenClashCore: core, OpenClashSetting: setting,
			LimitsConfigured: limitsConfigured(filepath.Join(lxcStore, id), spec),
			Config:           spec, State: state, Connected: state == "running" && link == "up",
			Veth: vethName(id), OVSPort: port, OVSLink: link,
			Addresses: addresses, LANIPv4: lan, Gateway: gateway, PID: pid,
		})
	}
	slices.SortFunc(items, func(a, b lxcroot.InstanceView) int { return strings.Compare(a.Config.ID, b.Config.ID) })
	return items, nil
}

func lxcInfo(ctx context.Context, id string, flags ...string) string {
	info := toolPath("lxc-info")
	if info == "" || !lxcID.MatchString(id) {
		return ""
	}
	args := append([]string{"-P", lxcStore, "-n", id}, flags...)
	out, err := runFixed(ctx, info, args...)
	if err != nil {
		return ""
	}
	return out
}

func lxcState(ctx context.Context, id string) string {
	state, _ := parseStatePID(lxcInfo(ctx, id, "-s"))
	return state
}

func lxcStatePID(ctx context.Context, id string) (string, int) {
	return parseStatePID(lxcInfo(ctx, id, "-s", "-p"))
}

func parseStatePID(out string) (string, int) {
	state, pid := "unknown", 0
	for _, line := range strings.Split(out, "\n") {
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		switch strings.TrimSpace(key) {
		case "State":
			switch strings.ToUpper(value) {
			case "RUNNING":
				state = "running"
			case "STOPPED":
				state = "stopped"
			case "STARTING":
				state = "starting"
			case "STOPPING":
				state = "stopping"
			}
		case "PID":
			if n, err := strconv.Atoi(value); err == nil && n > 1 {
				pid = n
			}
		}
	}
	if state != "running" {
		pid = 0
	}
	return state, pid
}

func lxcAddresses(ctx context.Context, id string, spec lxcroot.InstanceSpec, pid int) (addresses []string, lan, gateway string) {
	if pid <= 1 {
		return nil, "", ""
	}
	if spec.AddressMode == "static" {
		lan, gateway = guestIP(spec.Address), spec.Gateway
	} else if spec.AddressMode == "dhcp" {
		lan, gateway = dhcpLAN(ctx, pid)
	}
	addresses = observedAddresses(lxcInfo(ctx, id, "-i"), lan)
	// A lease can change between observations. Never promote an address
	// which LXC no longer lists, or a secondary Docker/TUN address.
	if lan == "" || !slices.Contains(addresses, lan) {
		return addresses, "", ""
	}
	return addresses, lan, gateway
}

func observedAddresses(out, planned string) []string {
	if out == "" {
		return nil
	}
	addresses := []string{}
	for _, line := range strings.Split(out, "\n") {
		key, value, ok := strings.Cut(line, ":")
		if !ok || strings.TrimSpace(key) != "IP" {
			continue
		}
		value = strings.TrimSpace(value)
		if net.ParseIP(value) != nil && !slices.Contains(addresses, value) {
			addresses = append(addresses, value)
		}
	}
	// lxc-info also lists Docker bridges and TUN endpoints. Prioritize
	// the configured LAN address only when the guest actually owns it.
	if i := slices.Index(addresses, planned); i > 0 {
		copy(addresses[1:i+1], addresses[:i])
		addresses[0] = planned
	}
	return addresses
}

// ovsPort reports the OpenFlow port number and link state of the container
// veth on its bridge. A missing port reports -1 and an empty link state.
func ovsPort(ctx context.Context, id string) (int, string) {
	ovs := toolPath("ovs-vsctl")
	veth := vethName(id)
	if ovs == "" || !lxcID.MatchString(id) {
		return -1, ""
	}
	if _, err := os.Lstat(filepath.Join("/sys/class/net", veth)); err != nil {
		return -1, ""
	}
	out, err := runFixed(ctx, ovs, "--timeout=4", "get", "Interface", veth, "ofport", "link_state")
	if err != nil {
		return -1, ""
	}
	fields := strings.Fields(out)
	if len(fields) != 2 {
		return -1, ""
	}
	port := -1
	if n, err := strconv.Atoi(fields[0]); err == nil {
		port = n
	}
	return port, strings.Trim(fields[1], `"`)
}

func vethState(veth string) string {
	raw, err := os.ReadFile(filepath.Join("/sys/class/net", veth, "operstate"))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(raw))
}

func pingSummary(ctx context.Context, bin string, args ...string) string {
	if bin == "" {
		return "unavailable"
	}
	out, err := runFixed(ctx, bin, args...)
	if err == nil && strings.Contains(out, " 0% packet loss") {
		return "ok"
	}
	if strings.Contains(out, "100% packet loss") || err != nil {
		return "failed"
	}
	return "unknown"
}

// Never follow guest-provided links when reading or clearing the boot marker.
func guestBootDone(dir string) bool {
	done, _ := bootStatus(dir)
	return done
}

func clearBootLog(dir string) error { return removeGuestEtc(dir, "fnos-boot.log") }

func removeGuestEtc(dir, name string) error {
	fd, err := openInRoot(dir, "rootfs/etc", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0, false)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	err = syscall.Unlinkat(fd, name)
	if errors.Is(err, syscall.ENOENT) {
		return nil
	}
	return err
}

// Startup polls only host observations. A stopped instance gets the full
// preflight only when the user explicitly requests diagnostics.
func inspectNetwork(ctx context.Context, id string, explicit bool) (lxcroot.Diagnose, error) {
	if !lxcID.MatchString(id) {
		return lxcroot.Diagnose{}, errors.New("实例标识无效")
	}
	dir := filepath.Join(lxcStore, id)
	var meta lxcroot.InstanceSpec
	raw, err := readGuestFile(dir, "meta.json", 8192)
	if err != nil || json.Unmarshal(raw, &meta) != nil || meta.ID != id {
		return lxcroot.Diagnose{}, errors.New("实例记录缺失")
	}
	d := lxcroot.Diagnose{ID: id, Bridge: meta.Bridge, Veth: vethName(id), OVSPort: -1, Problems: []string{}}
	d.State, d.PID = lxcStatePID(ctx, id)
	if meta.AddressMode == "static" {
		d.Gateway = meta.Gateway
	}
	if d.State == "stopped" && explicit {
		checks := &lxcroot.StartChecks{Address: meta.Address}
		d.StartChecks = checks
		if err := checkManagedTree(dir, dir, meta); err != nil {
			d.Problems = append(d.Problems, err.Error())
			return d, nil
		}
		raw, next, err := planConsoleConfig(dir)
		switch {
		case err != nil:
			checks.Console = "blocked"
			d.Problems = append(d.Problems, err.Error())
		case next != string(raw):
			checks.Console = "migrate"
		case strings.Contains(next, managedConsole):
			checks.Console = "headless"
		default:
			checks.Console = "custom"
		}
		checks.Probe, err = checkStartNetwork(ctx, meta)
		if err != nil {
			d.Problems = append(d.Problems, err.Error())
		}
		return d, nil
	}
	if d.State != "running" {
		d.Problems = append(d.Problems, "容器未运行（当前状态："+d.State+"）")
		return d, nil
	}
	d.OVSPort, d.OVSLink = ovsPort(ctx, id)
	d.VethState = vethState(d.Veth)
	d.Addresses, d.LANIPv4, d.Gateway = lxcAddresses(ctx, id, meta, d.PID)
	if done, reason := bootStatus(dir); reason != "" {
		d.BootError = reason
		d.Problems = append(d.Problems, reason)
	} else if !done {
		d.Problems = append(d.Problems, "来宾启动脚本尚未完成（ubusd/netifd/DNS 可能仍在启动）")
	}
	if d.VethState == "" {
		d.Problems = append(d.Problems, "宿主侧虚拟网卡 "+d.Veth+" 不存在，容器网络未建立")
	}
	if d.OVSPort < 0 {
		d.Problems = append(d.Problems, "虚拟网卡未接入 OVS 网桥 "+meta.Bridge)
	} else if d.OVSLink != "up" {
		d.Problems = append(d.Problems, "OVS 端口链路为 "+d.OVSLink+"，容器内网卡可能未启用")
	}
	if d.LANIPv4 == "" {
		if meta.AddressMode == "static" {
			d.Gateway = meta.Gateway
			d.Problems = append(d.Problems, "容器未使用规划的静态地址 "+guestIP(meta.Address)+"（当前："+strings.Join(d.Addresses, "、")+"）")
		} else {
			d.Problems = append(d.Problems, "尚未确认 eth0 的 DHCP 地址，请检查租约、网卡和宿主 nsenter、ip 工具。")
		}
	} else {
		d.HostToGuest = pingSummary(ctx, toolPath("ping"), "-c", "1", "-W", "2", d.LANIPv4)
		if d.HostToGuest != "ok" {
			d.Problems = append(d.Problems, "宿主无法 ping 通容器地址 "+d.LANIPv4)
		}
		if explicit {
			if err := runningAddressConflict(ctx, meta, d.LANIPv4); err != nil {
				d.HostToGuest = "unavailable"
				d.Problems = append(d.Problems, err.Error())
			}
		}
	}
	return d, nil
}

func pathInside(base, name string) bool {
	return filepath.IsLocal(name) && filepath.Clean(name) == name && name != "."
}

func ensureParents(base, name string) error {
	parts := strings.Split(name, "/")
	dir := base
	for _, part := range parts[:len(parts)-1] {
		dir = filepath.Join(dir, part)
		info, err := os.Lstat(dir)
		if errors.Is(err, os.ErrNotExist) {
			if err := os.Mkdir(dir, 0755); err != nil {
				return err
			}
			continue
		}
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return errors.New("rootfs 路径不安全")
		}
	}
	return nil
}

func extractRootFS(ctx context.Context, f *os.File, dest string) error {
	gz, err := gzip.NewReader(f)
	if err != nil {
		return errors.New("rootfs 解压失败")
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	count := 0
	budget, err := spaceBudget(dest)
	if err != nil {
		return err
	}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		h, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil || h == nil {
			return errors.New("rootfs 归档损坏")
		}
		count++
		if h.Size < 0 || h.Size > budget-4096 {
			return errors.New("rootfs 解压空间不足，需保留 1 GiB")
		}
		budget -= h.Size + 4096
		if count > 65536 {
			return errors.New("rootfs 条目过多")
		}
		name := filepath.Clean(strings.TrimPrefix(h.Name, "./"))
		if name == "." {
			continue
		}
		if !pathInside(dest, name) || h.Name != "./"+name && h.Name != name && h.Name != "./"+name+"/" && h.Name != name+"/" {
			return errors.New("rootfs 包含不安全路径")
		}
		target := filepath.Join(dest, name)
		if err := ensureParents(dest, name); err != nil {
			return err
		}
		mode := os.FileMode(h.Mode) & 0777
		switch h.Typeflag {
		case tar.TypeDir:
			if info, statErr := os.Lstat(target); statErr == nil {
				if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
					return errors.New("rootfs 目录与已有条目冲突")
				}
			} else if errors.Is(statErr, os.ErrNotExist) {
				if err := os.Mkdir(target, 0755); err != nil {
					return errors.New("无法创建 rootfs 目录")
				}
			} else {
				return errors.New("无法检查 rootfs 目录")
			}
			if err := os.Chmod(target, 0755); err != nil {
				return errors.New("无法设置 rootfs 目录权限")
			}
		case tar.TypeReg:
			out, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode&0600|0200)
			if err != nil {
				return errors.New("无法写入 rootfs 文件")
			}
			hdr := h
			if hdr.Size < 0 || hdr.Size > 512<<20 {
				out.Close()
				return errors.New("rootfs 文件过大")
			}
			_, cpErr := io.CopyN(out, tr, hdr.Size)
			closeErr := out.Close()
			if cpErr != nil || closeErr != nil {
				return errors.New("rootfs 文件复制失败")
			}
			if err := os.Chmod(target, mode); err != nil {
				return errors.New("无法设置 rootfs 文件权限")
			}
		case tar.TypeSymlink:
			if strings.Contains(h.Linkname, "\x00") || len(h.Linkname) > 4096 {
				return errors.New("rootfs 链接无效")
			}
			if err := os.Symlink(h.Linkname, target); err != nil {
				return errors.New("无法创建 rootfs 链接")
			}
		case tar.TypeLink:
			link := filepath.Clean(strings.TrimPrefix(h.Linkname, "./"))
			if !pathInside(dest, link) {
				return errors.New("rootfs 硬链接无效")
			}
			if err := os.Link(filepath.Join(dest, link), target); err != nil {
				return errors.New("无法创建 rootfs 硬链接")
			}
		default:
			return errors.New("rootfs 包含不支持的文件类型")
		}
	}
}

func vethName(id string) string {
	sum := sha256.Sum256([]byte(id))
	return "fr" + hex.EncodeToString(sum[:5])
}

func vethAttached(ctx context.Context, id, bridge string) bool {
	ovs := toolPath("ovs-vsctl")
	if ovs == "" || !lxcBridge.MatchString(bridge) {
		return false
	}
	veth := vethName(id)
	if _, err := os.Lstat(filepath.Join("/sys/class/net", veth)); err != nil {
		return false
	}
	out, err := runFixed(ctx, ovs, "--timeout=4", "port-to-br", veth)
	return err == nil && strings.TrimSpace(out) == bridge
}

func cleanupVeth(ctx context.Context, id, bridge string) {
	if !lxcID.MatchString(id) || !lxcBridge.MatchString(bridge) {
		return
	}
	veth := vethName(id)
	// Drop the host neighbour entry of this container so a later create with
	// the same address is not rejected by our own stale ARP record.
	if raw, err := os.ReadFile(filepath.Join(lxcStore, id, "meta.json")); err == nil && len(raw) <= 8192 {
		var meta lxcroot.InstanceSpec
		if json.Unmarshal(raw, &meta) == nil && meta.AddressMode == "static" {
			if ip := guestIP(meta.Address); ip != "" {
				if tool := toolPath("ip"); tool != "" {
					_, _ = runFixed(ctx, tool, "neigh", "del", ip, "dev", bridge)
				}
			}
		}
	}
	if ovs := toolPath("ovs-vsctl"); ovs != "" {
		_, _ = runFixed(ctx, ovs, "--timeout=4", "--if-exists", "del-port", bridge, veth)
	}
	if ip := toolPath("ip"); ip != "" {
		if _, err := os.Lstat(filepath.Join("/sys/class/net", veth)); err == nil {
			_, _ = runFixed(ctx, ip, "link", "del", veth)
		}
	}
}

// openInRoot resolves a relative path without following any symlink component.
// It never accepts ".", "..", absolute paths or path separators inside a part.
// When mkdirs is true, missing intermediate directories are created 0755.
func openInRoot(root, rel string, finalFlags int, perm uint32, mkdirs bool) (int, error) {
	if !filepath.IsLocal(rel) || filepath.Clean(rel) != rel || rel == "." {
		return -1, errors.New("路径无效")
	}
	parts := strings.Split(rel, "/")
	for _, part := range parts {
		if part == "" || part == "." || part == ".." || strings.ContainsRune(part, '/') {
			return -1, errors.New("路径无效")
		}
	}
	fd, err := syscall.Open(root, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	for i, part := range parts {
		if i == len(parts)-1 {
			out, err := syscall.Openat(fd, part, finalFlags|syscall.O_CLOEXEC, perm)
			_ = syscall.Close(fd)
			return out, err
		}
		next, err := syscall.Openat(fd, part, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if errors.Is(err, syscall.ENOENT) && mkdirs {
			if mkErr := syscall.Mkdirat(fd, part, 0755); mkErr != nil && !errors.Is(mkErr, syscall.EEXIST) {
				_ = syscall.Close(fd)
				return -1, mkErr
			}
			next, err = syscall.Openat(fd, part, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		}
		_ = syscall.Close(fd)
		if err != nil {
			return -1, err
		}
		fd = next
	}
	_ = syscall.Close(fd)
	return -1, errors.New("路径无效")
}

func writeGuestFile(root, rel string, data []byte) error {
	return writeGuest(root, rel, data, 0600)
}

func writeGuestScript(root, rel string, data []byte) error {
	return writeGuest(root, rel, data, 0755)
}

func writeGuest(root, rel string, data []byte, mode uint32) error {
	fd, err := openInRoot(root, rel, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600, true)
	if err != nil {
		return errors.New("来宾配置路径不安全")
	}
	f := os.NewFile(uintptr(fd), rel)
	defer f.Close()
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Nlink != 1 {
		return errors.New("来宾配置文件类型异常")
	}
	if err := syscall.Ftruncate(fd, 0); err != nil {
		return errors.New("无法截断来宾配置")
	}
	for written := 0; written < len(data); {
		n, err := f.Write(data[written:])
		if err != nil {
			return errors.New("无法写入来宾配置")
		}
		written += n
	}
	if err := syscall.Fchmod(fd, mode); err != nil {
		return errors.New("无法设置来宾配置权限")
	}
	if err := syscall.Fsync(fd); err != nil {
		return errors.New("无法同步来宾配置")
	}
	return nil
}

func readGuestFile(root, rel string, limit int64) ([]byte, error) {
	fd, err := openInRoot(root, rel, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0, false)
	if err != nil {
		return nil, errors.New("来宾文件不可读")
	}
	f := os.NewFile(uintptr(fd), rel)
	defer f.Close()
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Size < 0 || st.Size > limit {
		return nil, errors.New("来宾文件类型或大小异常")
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, errors.New("来宾文件读取失败")
	}
	return data, nil
}

func x86Release(data []byte) bool {
	if strings.IndexByte(string(data), 0) >= 0 {
		return false
	}
	var id, arch, target bool
	for _, line := range strings.Split(string(data), "\n") {
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		if len(val) >= 2 && (val[0] == '\'' || val[0] == '"') && val[0] == val[len(val)-1] {
			val = val[1 : len(val)-1]
		}
		switch key {
		case "DISTRIB_ID":
			if id || !strings.EqualFold(val, "OpenWrt") && !strings.EqualFold(val, "iStoreOS") {
				return false
			}
			id = true
		case "DISTRIB_ARCH":
			if arch || val != "x86_64" {
				return false
			}
			arch = true
		case "DISTRIB_TARGET":
			if target || val != "x86/64" {
				return false
			}
			target = true
		}
	}
	return id && arch && target
}

func verifyExtractedRootFS(root string) error {
	data, err := readGuestFile(root, "etc/openwrt_release", 16<<10)
	if err != nil || !x86Release(data) {
		return errors.New("rootfs 缺少有效的 x86_64 OpenWrt/iStoreOS 发行标识")
	}
	for _, rel := range []string{"bin/sh", "sbin/init"} {
		if !executableIn(root, rel, true) {
			return errors.New("rootfs 缺少可执行的 Shell 或启动文件")
		}
	}
	return nil
}

var errCachedARP = errors.New("ARP 缓存中存在其他设备的记录")

// The cache is evidence of a possible conflict, not a fresh ARP reply.
func checkAddressAt(store, bridge, ip, exceptID string) error {
	if net.ParseIP(ip) == nil {
		return errors.New("静态地址格式无效")
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return errors.New("无法核实宿主网络地址")
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP != nil && n.IP.String() == ip {
			return fmt.Errorf("宿主已使用 %s，请改用空闲地址", ip)
		}
	}
	own := map[string]bool{}
	entries, err := os.ReadDir(store)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return errors.New("无法读取受管实例目录，未能核实地址占用")
	}
	for _, entry := range entries {
		if !entry.IsDir() || !lxcID.MatchString(entry.Name()) {
			continue
		}
		raw, err := readGuestFile(filepath.Join(store, entry.Name()), "meta.json", 8192)
		var other lxcroot.InstanceSpec
		if err != nil || json.Unmarshal(raw, &other) != nil || other.ID != entry.Name() {
			return errors.New("受管实例记录不可读或不一致，未能核实地址占用")
		}
		if entry.Name() != exceptID && other.AddressMode == "static" && guestIP(other.Address) == ip {
			return fmt.Errorf("静态地址 %s 已被其他受管实例占用，请改用空闲地址", ip)
		}
		own[strings.ToLower(other.MAC)] = true
	}
	raw, err := os.ReadFile("/proc/net/arp")
	if err != nil {
		return errors.New("无法读取宿主 ARP 缓存，未能核实地址占用")
	}
	for line := range strings.SplitSeq(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 6 || fields[0] != ip || fields[5] != bridge {
			continue
		}
		flags, err := strconv.ParseUint(fields[2], 0, 32)
		if err == nil && flags&0x2 != 0 && !own[strings.ToLower(fields[3])] {
			return fmt.Errorf("网桥 %s 上 %s 的 %w。请核对地址占用和代理 ARP，等待缓存更新后重试，或改用空闲地址", bridge, ip, errCachedARP)
		}
	}
	return nil
}

func createLXC(ctx context.Context, spec lxcroot.InstanceSpec) error {
	if !lxcID.MatchString(spec.ID) {
		return errors.New("实例标识无效")
	}
	net, err := validLXCNetwork(spec)
	if err != nil {
		return err
	}
	bridges, err := rootBridges(ctx)
	if err != nil || !slices.Contains(bridges, spec.Bridge) {
		return errors.New("所选 OVS 网桥当前不可见")
	}
	if toolPath("lxc-start") == "" {
		return errors.New("LXC 尚未安装，请重新安装或启动应用以完成依赖安装")
	}
	if net.AddressMode == "static" {
		ip := guestIP(net.Address)
		if ip == "" {
			return errors.New("静态地址格式无效")
		}
		if err := checkAddressAt(lxcStore, spec.Bridge, ip, ""); err != nil {
			return err
		}
	}
	if err := os.MkdirAll(lxcStore, 0700); err != nil {
		return errors.New("无法准备 LXC 存储目录")
	}
	target := filepath.Join(lxcStore, spec.ID)
	if _, err := os.Lstat(target); err == nil {
		return errors.New("容器已存在")
	} else if !errors.Is(err, os.ErrNotExist) {
		return errors.New("容器路径状态异常")
	}
	tmp, err := os.MkdirTemp(lxcStore, ".create-")
	if err != nil {
		return errors.New("无法创建临时容器目录")
	}
	defer os.RemoveAll(tmp)
	root := filepath.Join(tmp, "rootfs")
	if err := materialiseRootFS(ctx, spec, root); err != nil {
		return err
	}
	if err := verifyExtractedRootFS(root); err != nil {
		return err
	}
	network, dhcp, err := guest.InitialLAN(net)
	if err != nil {
		return err
	}
	if err := writeGuestFile(root, "etc/config/network", []byte(network)); err != nil {
		return err
	}
	if err := writeGuestFile(root, "etc/config/dhcp", []byte(dhcp)); err != nil {
		return err
	}
	// Kept outside /etc/config so a first-boot generator cannot replace them.
	if err := writeGuestFile(root, "etc/fnos-router-network", []byte(network)); err != nil {
		return err
	}
	if err := writeGuestFile(root, "etc/fnos-router-dhcp", []byte(dhcp)); err != nil {
		return err
	}
	if err := writeGuestFile(root, "etc/fnos-router-first-boot", []byte("pending\n")); err != nil {
		return err
	}
	// Only supply the missing sysinit runner; a distribution that ships its
	// own /etc/init.d/rcS keeps it.
	if _, err := os.Lstat(filepath.Join(root, "etc", "init.d", "rcS")); errors.Is(err, os.ErrNotExist) {
		if err := writeGuestScript(root, "etc/init.d/rcS", []byte(guestRCS)); err != nil {
			return err
		}
	}
	for name, body := range map[string]string{
		"etc/fnos-router-init": guestInit,
		"etc/fnos-router-boot": guestBoot,
	} {
		if err := writeGuestScript(root, name, []byte(body)); err != nil {
			return err
		}
	}
	final := filepath.Join(lxcStore, spec.ID)
	if err := writeContainerFiles(tmp, final, spec, net); err != nil {
		return err
	}
	if err := checkManagedTree(tmp, final, spec); err != nil {
		return err
	}
	if err := os.Rename(tmp, final); err != nil {
		return errors.New("无法发布容器目录")
	}
	return nil
}

func randomSuffix() string {
	var b [5]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "0000000000"
	}
	return hex.EncodeToString(b[:])
}

func randomMAC() string {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "02:7f:00:00:00:01"
	}
	parts := []string{"02", "7f"}
	for _, v := range b {
		parts = append(parts, hex.EncodeToString([]byte{v}))
	}
	return strings.Join(parts, ":")
}

func mustNetwork(n guest.Network) string {
	body, _, err := guest.InitialLAN(n)
	if err != nil {
		return ""
	}
	return body
}

func mustDHCP(n guest.Network) string {
	_, body, err := guest.InitialLAN(n)
	if err != nil {
		return ""
	}
	return body
}

// writeContainerFiles regenerates the LXC configuration, OVS hooks and the
// instance record for a container directory that already holds a rootfs.
func managedOVSHooks(spec lxcroot.InstanceSpec) (string, string) {
	veth := vethName(spec.ID)
	up := fmt.Sprintf(`#!/bin/bash -p
set -eu
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
ovs-vsctl --timeout=4 --if-exists del-port %q %q >/dev/null 2>&1 || true
ovs-vsctl --timeout=4 add-port %q %q >/dev/null
ip link set dev %q up
`, spec.Bridge, veth, spec.Bridge, veth, veth)
	down := fmt.Sprintf(`#!/bin/bash -p
set -eu
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
ovs-vsctl --timeout=4 --if-exists del-port %q %q >/dev/null 2>&1 || true
`, spec.Bridge, veth)
	return up, down
}

func writeContainerFiles(dir, final string, spec lxcroot.InstanceSpec, net guest.Network) error {
	veth := vethName(spec.ID)
	up, down := managedOVSHooks(spec)
	if err := os.WriteFile(filepath.Join(dir, "ovs-up"), []byte(up), 0700); err != nil {
		return errors.New("无法写入 OVS 接入钩子")
	}
	if err := os.WriteFile(filepath.Join(dir, "ovs-down"), []byte(down), 0700); err != nil {
		return errors.New("无法写入 OVS 撤回钩子")
	}
	var cfg strings.Builder
	fmt.Fprintf(&cfg, `lxc.uts.name = %s
lxc.arch = linux64
lxc.rootfs.path = dir:%s
lxc.apparmor.profile = unconfined
lxc.cgroup2.devices.allow = a
lxc.cap.drop =
lxc.mount.auto = proc:mixed sys:mixed cgroup:mixed
`+managedConsole+`lxc.init.cmd = /etc/fnos-router-init
lxc.net.0.type = veth
lxc.net.0.name = eth0
lxc.net.0.hwaddr = %s
lxc.net.0.flags = up
lxc.net.0.veth.pair = %s
`, spec.ID, filepath.Join(final, "rootfs"), spec.MAC, veth)
	cfg.WriteString(resourceDirectives(spec))
	if net.AddressMode == "static" {
		fmt.Fprintf(&cfg, "lxc.net.0.ipv4.address = %s\nlxc.net.0.ipv4.gateway = %s\n", net.Address, net.Gateway)
	}
	fmt.Fprintf(&cfg, `lxc.hook.start = /etc/fnos-router-boot
lxc.hook.start-host = %s
lxc.hook.post-stop = %s
`, filepath.Join(final, "ovs-up"), filepath.Join(final, "ovs-down"))
	if err := os.WriteFile(filepath.Join(dir, "config"), []byte(cfg.String()), 0600); err != nil {
		return errors.New("无法写入 LXC 配置")
	}
	meta, _ := json.Marshal(spec)
	if err := os.WriteFile(filepath.Join(dir, "meta.json"), meta, 0600); err != nil {
		return errors.New("无法写入实例记录")
	}
	return nil
}

// guestIP returns the plain address of a static guest CIDR.
func guestIP(cidr string) string {
	ip, _, err := net.ParseCIDR(cidr)
	if err != nil || ip == nil {
		return ""
	}
	return ip.String()
}

func runningNetworkResult(d lxcroot.Diagnose, err error) (string, error) {
	if err != nil || d.State != "running" {
		return "", errors.New("无法确认容器运行和网络状态，请刷新诊断")
	}
	if len(d.Problems) > 0 {
		return "", errors.New("容器已运行但网络未就绪：" + strings.Join(d.Problems, "；"))
	}
	return "running", nil
}

type startFailure struct {
	stage string
	error
}

func actLXC(ctx context.Context, id, action string) (string, error) {
	if !lxcID.MatchString(id) {
		return "", errors.New("实例标识无效")
	}
	dir := filepath.Join(lxcStore, id)
	if st, err := os.Lstat(dir); err != nil || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("实例不存在")
	}
	if _, err := os.Stat(filepath.Join(dir, "meta.json")); err != nil {
		return "", errors.New("实例记录缺失")
	}
	if toolPath("lxc-start") == "" || toolPath("lxc-stop") == "" || toolPath("lxc-info") == "" {
		return "", errors.New("LXC 尚未安装")
	}
	var meta lxcroot.InstanceSpec
	raw, err := readGuestFile(dir, "meta.json", 8192)
	if err != nil || json.Unmarshal(raw, &meta) != nil || meta.ID != id {
		return "", errors.New("实例配置不可读")
	}
	switch action {
	case "start":
		if err := configurationComplete(dir); err != nil {
			return "", err
		}
		state := lxcState(ctx, id)
		if state == "running" {
			return runningNetworkResult(inspectNetwork(ctx, id, true))
		}
		if err := checkManagedTree(dir, dir, meta); err != nil {
			return "", err
		}
		if state != "stopped" {
			return "", errors.New("无法确认容器已停止")
		}
		if _, err := checkStartNetwork(ctx, meta); err != nil {
			return "", &startFailure{"network-preflight", fmt.Errorf("未启动容器。%w", err)}
		}
		stopped := func() bool { return ctx.Err() == nil && lxcState(ctx, id) == "stopped" }
		if !stopped() {
			return "", errors.New("容器状态已变化，已取消启动")
		}
		if err := ensureHeadlessConsoleConfig(dir, stopped); err != nil {
			return "", &startFailure{"console-config", err}
		}
		if err := prepareGuestBoot(dir); err != nil {
			return "", err
		}
		// The boot marker is per boot: drop the previous run's log so the
		// readiness check cannot be satisfied by a stale "rcS finished".
		if err := clearBootLog(dir); err != nil {
			return "", errors.New("无法清理来宾启动记录")
		}
		out, err := runFixed(ctx, toolPath("lxc-start"), "-P", lxcStore, "-n", id,
			"-o", filepath.Join(dir, "lxc.log"), "-l", "WARN", "-d")
		if err != nil {
			return "", &startFailure{"lxc-start-failed", fmt.Errorf("启动 LXC 失败，请核对实例目录中的 lxc.log。%s", firstLine(out))}
		}
		// The guest needs procd, ubus and netifd before the NIC carries an
		// address. Report the concrete reason instead of a bare "running".
		deadline := time.Now().Add(240 * time.Second)
		for {
			d, derr := inspectNetwork(ctx, id, false)
			if derr == nil && d.State == "stopped" {
				return "", &startFailure{"guest-exited", errors.New("容器在网络就绪前已退出，请检查实例的 lxc.log 和来宾 /etc/fnos-boot.log")}
			}
			if derr == nil && d.BootError != "" {
				return "", errors.New("容器运行中，" + d.BootError)
			}
			if derr == nil && d.State == "running" && len(d.Problems) == 0 {
				if err := runningAddressConflict(ctx, meta, d.LANIPv4); err != nil {
					return "", &startFailure{"network-readiness", fmt.Errorf("容器已运行，网络未就绪。%w", err)}
				}
				return runningNetworkResult(d, nil)
			}
			if time.Now().After(deadline) {
				if derr == nil && len(d.Problems) > 0 {
					return "", errors.New("容器已启动但网络未就绪：" + strings.Join(d.Problems, "；"))
				}
				return "", errors.New("容器已启动但网络未就绪，请运行网络诊断")
			}
			select {
			case <-ctx.Done():
				return "", ctx.Err()
			case <-time.After(2 * time.Second):
			}
		}
	case "stop":
		if err := lxcroot.GracefulStop(ctx, lxcStore, id, func() string { return lxcState(ctx, id) }, func(ctx context.Context, args ...string) error {
			_, err := runFixed(ctx, toolPath("lxc-stop"), args...)
			return err
		}); err != nil {
			return "", err
		}
		cleanupVeth(ctx, id, meta.Bridge)
		return "stopped", nil
	case "remove":
		if lxcState(ctx, id) != "stopped" {
			return "", errors.New("请先停止容器再删除")
		}
		if err := configurationComplete(dir); err != nil {
			return "", err
		}
		cleanupVeth(ctx, id, meta.Bridge)
		if err := os.RemoveAll(dir); err != nil {
			return "", errors.New("删除容器目录失败")
		}
		return "removed", nil
	default:
		return "", errors.New("不支持的实例操作")
	}
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 160 {
		s = s[:160]
	}
	return s
}
