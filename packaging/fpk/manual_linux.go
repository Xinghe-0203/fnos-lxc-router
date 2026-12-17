// The manual install profile only. The stock package never builds, installs
// or invokes this controller. No HTTP handlers or network changes live here.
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
)

//go:embed src/cmd/main
var packageScript string

// Set only from matching offline rebuilds, never read from the target or a wizard.
var managerDigest, serviceDigest, version string

const (
	outer    = "/var/apps/fnos-router/cmd"
	binary   = outer + "/router-root-service"
	stateDir = "/var/lib/fnos-router/service"
	safePath = "PATH=/usr/sbin:/usr/bin:/sbin:/bin"
)

var (
	refused   = errors.New("手动安装配置、权限、服务状态或停机回执不符，已保留现场")
	pin       = regexp.MustCompile("^[a-f0-9]{64}$")
	ver       = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)
	target    = regexp.MustCompile(`^(/vol[0-9]+/@appcenter/fnos-router|/var/apps/fnos-router/target)$`)
	data      = regexp.MustCompile(`^(/vol[0-9]+/@appdata/fnos-router|/var/apps/fnos-router/var)$`)
	keyFormat = regexp.MustCompile(`^(?:[a-zA-Z0-9_-]{32,128})?\n$`)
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
	action, previous, key string
}

func parse(args []string, input io.Reader) (call, error) {
	if len(args) != 8 || args[3] != "fnos-router" || args[4] != "fnos-router" {
		return call{}, refused
	}
	c := call{identity: identity{args[1], args[2], args[5], args[6], version, managerDigest, serviceDigest}, action: args[0], previous: args[7]}
	if !c.valid() || (c.previous != "" && !ver.MatchString(c.previous)) {
		return call{}, refused
	}
	raw, err := io.ReadAll(io.LimitReader(input, 130))
	if err != nil || !keyFormat.Match(raw) {
		return call{}, refused
	}
	c.key = string(raw[:len(raw)-1])
	if c.key != "" && c.action != "setup" {
		return call{}, refused
	}
	return c, nil
}

func (c call) account() bool {
	u, e := user.Lookup("fnos-router")
	g, f := user.LookupGroup("fnos-router")
	return e == nil && f == nil && u.Uid == c.UID && u.Gid == c.GID && g.Gid == c.GID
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
    [[ -f $bin && -x $bin && ! -L $bin && ! -L $dest/server &&
       $(stat -c %a:%h -- "$bin") == 755:1 &&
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
		cmd.Env = append(cmd.Env, "TRIM_APP_STATUS=INSTALL", "wizard_control_key="+c.key)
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
	ctx, cancel := context.WithTimeout(context.Background(), 55*time.Second)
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
func lock(setup bool) (*os.File, error) {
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
	if syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		f.Close()
		return nil, refused
	}
	return f, nil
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
	if run() != nil {
		fmt.Fprintln(os.Stderr, refused)
		if action == "status" {
			os.Exit(3)
		}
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
	c, err := parse(os.Args[1:], os.Stdin)
	if err != nil || !c.account() {
		return refused
	}
	setup := c.action == "setup"
	dir, err := lock(setup)
	if err != nil {
		return refused
	}
	defer dir.Close()
	s, err := load(setup)
	if err != nil {
		return refused
	}
	return transition(c, s, machine{c, dir})
}
