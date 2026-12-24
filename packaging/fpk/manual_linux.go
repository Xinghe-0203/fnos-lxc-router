// The manual install profile only. The stock package never builds, installs
// or invokes this controller. Only fixed host dependency actions live here.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"fnos-router/internal/lxcreview"
	"fnos-router/internal/lxcroot"
)

//go:embed src/cmd/main
var packageScript string

// Set only from matching offline rebuilds, never read from the target or a wizard.
var managerDigest, serviceDigest, version string

const (
	outer    = "/var/apps/fnos-router/cmd"
	binary   = outer + "/router-root-service"
	stateDir = lxcroot.LifecycleDirectory
	safePath = "PATH=/usr/sbin:/usr/bin:/sbin:/bin"
)

var (
	refused = errors.New("手动安装配置、权限、服务状态或停机回执不符，已保留现场")
	pin     = regexp.MustCompile("^[a-f0-9]{64}$")
	ver     = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)
	target  = regexp.MustCompile(`^(/vol[0-9]+/@appcenter/fnos-router|/var/apps/fnos-router/target)$`)
	data    = regexp.MustCompile(`^(/vol[0-9]+/@appdata/fnos-router|/var/apps/fnos-router/var)$`)
)

type identity struct {
	UID, GID, Dest, Data, Version, Manager, Service string
}

func number(s string) bool {
	n, err := strconv.ParseUint(s, 10, 32)
	return err == nil && n > 0 && n < 1<<32-1 && strconv.FormatUint(n, 10) == s
}

func (i identity) valid() bool {
	return number(i.UID) && number(i.GID) && target.MatchString(i.Dest) && data.MatchString(i.Data) &&
		ver.MatchString(i.Version) && pin.MatchString(i.Manager) && pin.MatchString(i.Service) && i.Service != i.Manager
}

type call struct {
	identity
	action, previous string
}

func parse(args []string) (call, error) {
	if len(args) != 8 || args[3] != "fnos-router" || args[4] != "fnos-router" {
		return call{}, refused
	}
	c := call{identity: identity{args[1], args[2], args[5], args[6], version, managerDigest, serviceDigest}, action: args[0], previous: args[7]}
	if !c.valid() || (c.previous != "" && !ver.MatchString(c.previous)) {
		return call{}, refused
	}
	switch c.action {
	case "setup", "upgrade_callback", "start", "stop", "restart", "status", "seal-upgrade", "retire":
	default:
		return call{}, refused
	}
	return c, nil
}

func (c call) account() bool {
	u, e := user.Lookup("fnos-router")
	g, f := user.LookupGroup("fnos-router")
	if e != nil || f != nil || u.Uid != c.UID || g.Gid != c.GID {
		return false
	}
	// fnOS gives package accounts the shared AppUsers primary group and
	// lists the per-application group as a supplementary group. Accept both
	// that layout and an account whose primary group is the application group.
	if u.Gid == c.GID {
		return true
	}
	ids, err := u.GroupIds()
	if err != nil {
		return false
	}
	for _, id := range ids {
		if id == c.GID {
			return true
		}
	}
	return false
}

// Transform only the reviewed locations in the stock, embedded
// launcher. It still owns the package-user lock, startup and stop receipts.
func managerScript(digest string) (string, error) {
	const label = `FNOS_MANAGER_INSTANCE="$instance"`
	const status = "    status) running && ready || exit 3 ;;"
	const check = "start() {"
	if !pin.MatchString(digest) || strings.Count(packageScript, label) != 1 || strings.Count(packageScript, status) != 1 ||
		strings.Count(packageScript, "\n"+check) != 1 {
		return "", refused
	}
	script := strings.Replace(packageScript, label, "FNOS_MANAGER_PROFILE=manual-admin "+label, 1)
	// The target can be package-writable. Check before exec as the package
	// account; the observer additionally hashes the actual live process.
	script = strings.Replace(script, "\n"+check, "\n"+check+`
    local fmode fown
    fmode=$(stat -c '%a' -- "$bin") && fown=$(stat -c '%u:%g:%h' -- "$bin") &&
        [[ $fown == 0:0:1 && $fmode =~ ^[0-7]{3}$ ]] &&
        (( (8#$fmode & 8#6002) == 0 && (8#$fmode & 8#700) == 8#700 )) ||
        fail '管理器文件权限异常。'
    [[ -f $bin && -x $bin && ! -L $bin && ! -L $dest/server &&
       $(sha256sum -- "$bin") == "`+digest+`  $bin" ]] ||
        fail '管理器文件与安装包不一致。'`, 1)
	return strings.Replace(script, status, `    manager-pid) running && ready || exit 3; printf '%s\n' "$owner" ;;`, 1), nil
}

func (c call) managerCommand(ctx context.Context, action string) (*exec.Cmd, error) {
	switch action {
	case "start", "stop", "setup", "manager-pid":
	default:
		return nil, refused
	}
	script, err := managerScript(c.Manager)
	if err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, "/usr/bin/setpriv", "--reuid="+c.UID, "--regid="+c.GID,
		"--clear-groups", "--bounding-set=-all", "--inh-caps=-all", "--ambient-caps=-all", "--no-new-privs",
		"/bin/bash", "-p", "-c", script, "fnos-router", action)
	cmd.Dir = "/"
	cmd.Env = []string{safePath, "LC_ALL=C", "TRIM_APPNAME=fnos-router", "TRIM_APPDEST=" + c.Dest, "TRIM_PKGVAR=" + c.Data}
	if action == "setup" {
		cmd.Env = append(cmd.Env, "TRIM_APP_STATUS=INSTALL")
	}
	cmd.WaitDelay = 2 * time.Second
	return cmd, nil
}

// Bounded capture of the unprivileged peer's *numeric hint*, never a root
// signal target. The service verifies the live manager independently.
type bounded []byte

func (b *bounded) Write(p []byte) (int, error) {
	if len(*b)+len(p) > 12 {
		return 0, refused
	}
	*b = append(*b, p...)
	return len(p), nil
}

func (c call) manager(action string) (string, error) {
	limit := 55 * time.Second
	if c.action == "status" {
		limit = 2500 * time.Millisecond
	}
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	cmd, err := c.managerCommand(ctx, action)
	if err != nil {
		return "", err
	}
	var out bounded
	if action == "manager-pid" {
		cmd.Stdout = &out
	}
	if cmd.Run() != nil {
		return "", refused
	}
	if action != "manager-pid" {
		return "", nil
	}
	pid, ok := strings.CutSuffix(string(out), "\n")
	if !ok || !number(pid) || pid == "1" {
		return "", refused
	}
	return pid, nil
}

func protected(path string, mode os.FileMode) bool {
	st, err := os.Lstat(path)
	if err != nil || st.Mode() != mode {
		return false
	}
	u := st.Sys().(*syscall.Stat_t)
	n, err := syscall.Listxattr(path, nil)
	return err == nil && n == 0 && u.Uid == 0 && u.Gid == 0 && (st.IsDir() || u.Nlink == 1)
}

func ancestors(path string) bool {
	for {
		st, err := os.Lstat(path)
		if err != nil || !st.IsDir() || st.Mode()&(os.ModeSetgid|os.ModeSetuid|os.ModeSticky|0022) != 0 {
			return false
		}
		u := st.Sys().(*syscall.Stat_t)
		if u.Uid != 0 || u.Gid != 0 {
			return false
		}
		if path == "/" {
			return true
		}
		path = filepath.Dir(path)
	}
}

func verifiedService() bool {
	if !ancestors(outer) || !protected(outer+"/router-root-ctl", 0755) || !protected(binary, 0755) {
		return false
	}
	st, err := os.Stat("/proc/self/exe")
	installed, other := os.Stat(outer + "/router-root-ctl")
	if err != nil || other != nil || !os.SameFile(st, installed) {
		return false
	}
	f, err := os.Open(binary)
	if err != nil {
		return false
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, (32<<20)+1))
	return err == nil && n > 0 && n <= 32<<20 && fmt.Sprintf("%x", h.Sum(nil)) == serviceDigest
}

// Flock the private directory itself so no lock file is created in an
// untrusted tree. Never create missing storage outside explicit enrollment.
func lock(action string) (*os.File, error) {
	setup := action == "setup"
	if !ancestors("/var/lib") {
		return nil, refused
	}
	for _, d := range []string{filepath.Dir(stateDir), stateDir} {
		if setup {
			if err := os.Mkdir(d, 0700); err != nil && !os.IsExist(err) {
				return nil, refused
			}
		}
		if !protected(d, os.ModeDir|0700) {
			return nil, refused
		}
	}
	f, err := os.Open(stateDir)
	if err != nil {
		return nil, refused
	}
	if err := lifecycleLock(f, action, time.Second); err != nil {
		f.Close()
		if action != "status" && errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, errors.New("容器操作或其他维护正在进行，请等待完成后重试")
		}
		return nil, refused
	}
	return f, nil
}

// Independent status readers must not make one another report a crash.
// Keep all lifecycle mutations exclusive and tolerate short contention.
func lifecycleLock(f *os.File, action string, budget time.Duration) error {
	mode := syscall.LOCK_EX
	if action == "status" {
		mode = syscall.LOCK_SH
	}
	deadline := time.Now().Add(budget)
	for {
		err := syscall.Flock(int(f.Fd()), mode|syscall.LOCK_NB)
		if err != syscall.EWOULDBLOCK || !time.Now().Before(deadline) {
			return err
		}
		time.Sleep(25 * time.Millisecond)
	}
}

type record struct {
	identity
	Phase         string
	Peer, Receipt string
	PID           int
}

func decode(raw []byte) (record, error) {
	var s record
	if len(raw) > 2048 || json.Unmarshal(raw, &s) != nil || !s.valid() {
		return record{}, refused
	}
	canonical, _ := json.Marshal(s)
	if !bytes.Equal(raw, canonical) {
		return record{}, refused
	}
	switch s.Phase {
	case "active", "drained":
		if !number(s.Peer) || s.Peer == "1" || s.PID < 2 || !regexp.MustCompile(`^reply\.[0-9]+$`).MatchString(s.Receipt) {
			return record{}, refused
		}
	case "idle", "upgrade", "retired", "launching":
		if s.Peer != "" || s.Receipt != "" || s.PID != 0 {
			return record{}, refused
		}
	default:
		return record{}, refused
	}
	return s, nil
}

func readPrivate(path string, limit int64) ([]byte, error) {
	if !protected(path, 0600) {
		return nil, refused
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, refused
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(b)) > limit {
		return nil, refused
	}
	return b, nil
}

func missing(path string) bool { _, e := os.Lstat(path); return os.IsNotExist(e) }

// fnOS application volumes may return pre-existing application data to root
// ownership before an install or update callback. Repair only root-owned
// entries under the verified data path, never following links or touching
// hard-linked, special or foreign-owned files. A clean install has no entries.
func repairOwned(root string, uid, gid uint32) error {
	return filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return refused
		}
		if path == root {
			return nil
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || info.Mode()&os.ModeSymlink != 0 ||
			(info.Mode()&os.ModeType != 0 && !info.IsDir()) ||
			(info.Mode().IsRegular() && st.Nlink != 1) {
			return refused
		}
		switch st.Uid {
		case 0:
			if os.Lchown(path, int(uid), int(gid)) != nil {
				return refused
			}
		case uid:
			if st.Gid != gid {
				return refused
			}
		default:
			return refused
		}
		// fnOS may also normalize installed data files to 0700 for root.
		// Package data is private: directories 0700, regular files 0600.
		want := os.FileMode(0700)
		if info.Mode().IsRegular() {
			want = 0600
		}
		if info.Mode().Perm() != want {
			if os.Chmod(path, want) != nil {
				return refused
			}
		}
		return nil
	})
}

// fnOS application installers are expected to provision their fixed host
// dependencies. This package uses the system Debian repositories only for
// LXC/OVS userland packages when they are absent; no user-supplied package
// names or URLs are accepted. Offline installs keep the already present set.
func toolPresent(path string) bool {
	st, err := os.Stat(path)
	return err == nil && st.Mode().IsRegular() && st.Mode().Perm()&0111 != 0
}

func ensureStorageLayout() bool {
	if !ancestors("/var/lib") {
		return false
	}
	const store = "/var/lib/fnos-router-lxc"
	for _, d := range []string{store, store + "/prepared", store + "/records", store + "/instances", store + "/reviews"} {
		if err := os.Mkdir(d, 0700); err != nil && !os.IsExist(err) {
			return false
		}
		if !protected(d, os.ModeDir|0700) {
			return false
		}
	}
	lock := store + "/.lock"
	if _, err := os.Lstat(lock); os.IsNotExist(err) {
		f, err := os.OpenFile(lock, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return false
		}
		_ = f.Close()
	}
	st, err := os.Lstat(lock)
	return err == nil && st.Mode() == 0600 && st.Size() == 0 && protected(lock, 0600)
}

type aptLog struct{ b []byte }

func (l *aptLog) Write(p []byte) (int, error) {
	if len(l.b) < 2048 {
		l.b = append(l.b, p[:min(len(p), 2048-len(l.b))]...)
	}
	return len(p), nil
}

func loadKernelModules() {
	modprobe := "/usr/sbin/modprobe"
	if !toolPresent(modprobe) {
		modprobe = "/sbin/modprobe"
	}
	if !toolPresent(modprobe) {
		return
	}
	for _, module := range []string{"veth", "nf_tables", "nf_conntrack", "nft_ct", "nf_nat", "nft_nat", "nft_chain_nat", "nft_redir", "nft_fib_inet", "nft_tproxy", "nft_socket",
		"inet_diag", "tcp_diag", "udp_diag", "raw_diag"} {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		cmd := exec.CommandContext(ctx, modprobe, module)
		cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
		_ = cmd.Run()
		cancel()
	}
}

func hostPathInUse(path string) bool {
	_, err := os.Lstat(path)
	// Ambiguous observations must not authorize changing an existing service.
	return !errors.Is(err, os.ErrNotExist)
}

func disableNewLXCNet() error {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/systemctl", "disable", "--now", "lxc-net.service")
	cmd.Env = []string{safePath, "LC_ALL=C"}
	return cmd.Run()
}

func provisionHost() error {
	if !ensureStorageLayout() {
		return refused
	}
	loadKernelModules()
	return ensureDependencies(toolPresent, hostPathInUse, runApt, disableNewLXCNet)
}

func runApt(args ...string) error {
	apt := "/usr/bin/apt-get"
	if !toolPresent(apt) {
		return errors.New("系统缺少 apt-get，无法安装运行依赖")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 240*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, apt, args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C", "DEBIAN_FRONTEND=noninteractive"}
	var out aptLog
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); err != nil {
		tail := strings.TrimSpace(string(out.b))
		if len(tail) > 300 {
			tail = tail[len(tail)-300:]
		}
		if tail != "" {
			return fmt.Errorf("安装系统依赖失败: %v (%s)", err, tail)
		}
		return fmt.Errorf("安装系统依赖失败: %v", err)
	}
	return nil
}

// A partial LXC installation can belong to other applications. Let its
// administrator repair it without running package scripts that might restart
// their DHCP service. Only manage lxc-net when LXC was installed here.
func ensureDependencies(present, inUse func(string) bool, run func(...string) error, disable func() error) error {
	lxcTools := []string{"/usr/bin/lxc-start", "/usr/bin/lxc-stop", "/usr/bin/lxc-info", "/usr/bin/lxc-attach"}
	needLXC := false
	for _, path := range lxcTools {
		if !present(path) {
			needLXC = true
		}
	}
	needOVS := !present("/usr/bin/ovs-vsctl")
	needSquash := !present("/usr/bin/unsquashfs")
	if !needLXC && !needOVS && !needSquash {
		return nil
	}
	units := []string{
		"/etc/init.d/lxc-net", "/etc/systemd/system/lxc-net.service",
		"/run/systemd/system/lxc-net.service", "/usr/lib/systemd/system/lxc-net.service",
		"/lib/systemd/system/lxc-net.service",
	}
	hasLXCNetUnit := func() bool {
		for _, path := range units {
			if inUse(path) {
				return true
			}
		}
		return false
	}
	const bridge = "/sys/class/net/lxcbr0"
	checkLXC := func() error {
		if hasLXCNetUnit() || inUse(bridge) || inUse("/etc/default/lxc-net") ||
			inUse("/etc/systemd/system/lxc-net.service.d") || inUse("/run/lxc/network_up") {
			return errors.New("LXC 工具不完整，检测到已有或状态不明的 lxc-net 配置或网桥，已保留。请先在宿主补齐 lxc-start、lxc-stop、lxc-info 和 lxc-attach 后重试")
		}
		return nil
	}
	if needLXC {
		if err := checkLXC(); err != nil {
			return err
		}
	}
	if err := run("update"); err != nil {
		return err
	}
	if needLXC {
		// Updating package indexes can be slow. Check again before install.
		if err := checkLXC(); err != nil {
			return err
		}
		if err := run("-y", "--no-install-recommends", "install", "lxc", "lxc-templates", "uidmap"); err != nil {
			return err
		}
		if hasLXCNetUnit() && disable() != nil {
			return errors.New("无法停用本次安装新增的 lxc-net 服务，请核对服务与网桥状态")
		}
		if inUse(bridge) {
			return errors.New("安装后仍有 lxcbr0，已保留网桥，请核实其归属与 DHCP 状态")
		}
	}
	if needOVS {
		if err := run("-y", "--no-install-recommends", "install", "openvswitch-switch"); err != nil {
			return err
		}
	}
	if needSquash {
		if err := run("-y", "--no-install-recommends", "install", "squashfs-tools"); err != nil {
			return err
		}
	}
	for _, path := range append(lxcTools, "/usr/bin/ovs-vsctl", "/usr/bin/unsquashfs") {
		if !present(path) {
			return fmt.Errorf("系统依赖安装后仍无法核实 %s，请检查宿主软件包", filepath.Base(path))
		}
	}
	return nil
}

func (c call) repairData() error {
	st, err := os.Lstat(c.Data)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
		return refused
	}
	uid, err := strconv.ParseUint(c.UID, 10, 32)
	if err != nil || uid == 0 {
		return refused
	}
	gid, err := strconv.ParseUint(c.GID, 10, 32)
	if err != nil || gid == 0 {
		return refused
	}
	entries, err := os.ReadDir(c.Data)
	if err != nil {
		return refused
	}
	need := false
	for _, entry := range entries {
		info, err := os.Lstat(filepath.Join(c.Data, entry.Name()))
		if err != nil || info.Mode()&os.ModeSymlink != 0 ||
			(info.Mode()&os.ModeType != 0 && !info.IsDir()) {
			return refused
		}
		body, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return refused
		}
		switch body.Uid {
		case 0:
			need = true
		case uint32(uid):
			if body.Gid != uint32(gid) {
				return refused
			}
		default:
			return refused
		}
		want := os.FileMode(0700)
		if info.Mode().IsRegular() {
			want = 0600
		}
		if info.Mode().Perm() != want {
			need = true
		}
		if info.Mode().IsRegular() && body.Nlink != 1 {
			return refused
		}
	}
	if !need {
		return nil
	}
	return repairOwned(c.Data, uint32(uid), uint32(gid))
}
func load(setup bool) (record, error) {
	path := stateDir + "/enrollment"
	if setup && missing(path) {
		f, err := os.Open(stateDir)
		if err != nil {
			return record{}, refused
		}
		defer f.Close()
		_, err = f.Readdirnames(1)
		if err != io.EOF {
			return record{}, refused
		}
		return record{}, nil
	}
	b, err := readPrivate(path, 2048)
	if err != nil {
		return record{}, refused
	}
	return decode(b)
}

type machine struct {
	call
	dir *os.File
}

func (m machine) save(s record) error {
	b, err := json.Marshal(s)
	if err != nil {
		return refused
	}
	if _, err = decode(b); err != nil {
		return refused
	}
	tmp, err := os.CreateTemp(stateDir, ".enrollment.")
	if err != nil {
		return refused
	}
	defer os.Remove(tmp.Name())
	_, w := tmp.Write(b)
	fs := tmp.Sync()
	cl := tmp.Close()
	if w != nil || fs != nil || cl != nil || !protected(tmp.Name(), 0600) || os.Rename(tmp.Name(), stateDir+"/enrollment") != nil || m.dir.Sync() != nil {
		return refused
	}
	return nil
}

func main() {
	syscall.Umask(0077)
	action := ""
	if len(os.Args) > 1 {
		action = os.Args[1]
	}
	if err := run(); err != nil {
		if action == "status" {
			// A stopped or unavailable service is a normal status result (3);
			// do not fill the application log with a configuration warning.
			os.Exit(3)
		}
		fmt.Fprintln(os.Stderr, action, err)
		os.Exit(1)
	}
}

func hostProcess() bool {
	for _, leaf := range []string{"uid_map", "gid_map"} {
		raw, e := os.ReadFile("/proc/self/" + leaf)
		if e != nil || strings.Join(strings.Fields(string(raw)), " ") != "0 0 4294967295" {
			return false
		}
	}
	for _, ns := range []string{"user", "mnt", "pid", "net"} {
		a, e := os.Stat("/proc/self/ns/" + ns)
		b, f := os.Stat("/proc/1/ns/" + ns)
		if e != nil || f != nil || !os.SameFile(a, b) {
			return false
		}
	}
	return true
}

func run() error {
	if os.Getuid() != 0 || os.Geteuid() != 0 || os.Getgid() != 0 || os.Getegid() != 0 {
		return refused
	}
	st, err := os.ReadFile("/proc/self/status")
	if err != nil || !lxcreview.RootAccount(string(st)) || !hostProcess() || !verifiedService() {
		return refused
	}
	// An inherited framework descriptor must not cross into either process.
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return refused
	}
	for _, e := range entries {
		fd, err := strconv.Atoi(e.Name())
		if err != nil {
			return refused
		}
		if fd > 2 {
			syscall.CloseOnExec(fd)
		}
	}
	c, err := parse(os.Args[1:])
	if err != nil || !c.account() {
		return refused
	}
	setup := c.action == "setup"
	dir, err := lock(c.action)
	if err != nil {
		if c.action == "status" {
			statusLog("lifecycle-lock", "unavailable")
		}
		return err
	}
	defer dir.Close()
	s, err := load(setup)
	if err != nil {
		return refused
	}
	m := machine{c, dir}
	if !setup && c.action != "upgrade_callback" && c.action != "status" && !(c.action == "start" && s.Phase == "active") {
		if err := m.prepareHost(); err != nil {
			return err
		}
	}
	return transition(c, s, m)
}

func (m machine) prepareHost() error {
	if err := m.repairData(); err != nil {
		return errors.New("无法核实应用数据目录权限或文件类型")
	}
	if m.action == "setup" || m.action == "start" || m.action == "upgrade_callback" {
		return provisionHost()
	}
	return nil
}
