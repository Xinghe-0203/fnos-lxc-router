package main

import (
	"context"
	"errors"
	goversion "go/version"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"fnos-router/internal/lxcroot"
)

// The controller verifies both layers independently. The manager's own
// launcher checks its boot, process birth and stop acknowledgement, but
// nothing in its writable tree authorizes a privileged operation.
type operations interface {
	manager(string) (string, error)
	containers() error
	containersStopped() bool
	installationStopped() bool
	prepareHost() error
	quiet() bool
	launch(record) (record, error)
	running(record) bool
	drained(record) bool
	save(record) error
	release(record) error
}

func (c call) sameInstallation(i identity) bool {
	return c.UID == i.UID && c.GID == i.GID && c.Dest == i.Dest && c.Data == i.Data
}

// Only a sealed upgrade proves both services were stopped and their
// receipts released. A fresh install has no TRIM_OLD_APPVER, so bind the
// recovery to the original account, both paths and a strictly newer build.
func (c call) acceptsSetup(s record) bool {
	if c.previous != "" {
		return false
	}
	switch s.Phase {
	case "upgrade":
		old, next := "go"+s.Version, "go"+c.Version
		return c.sameInstallation(s.identity) && goversion.IsValid(old) &&
			goversion.IsValid(next) && goversion.Compare(next, old) > 0
	case "retired":
		return true
	default:
		return s == (record{}) || s == (record{identity: c.identity, Phase: "idle"})
	}
}

func transition(c call, s record, h operations) error {
	idle := record{identity: c.identity, Phase: "idle"}
	switch c.action {
	case "setup":
		if !c.acceptsSetup(s) {
			return errors.New("安装记录不匹配。升级中断后请使用原账户、原存储空间和更高版本，保留原停机记录")
		}
		if !h.quiet() || !h.installationStopped() {
			return errors.New("无法确认服务和所有受管容器已停止，或有待核对的停机回执。已取消安装")
		}
		if err := h.prepareHost(); err != nil {
			return err
		}
		if _, err := h.manager("setup"); err != nil {
			return errors.New("管理器初始化失败，请核对应用数据权限和 .manager 停机记录")
		}
		return h.save(idle)
	case "upgrade_callback":
		if s.Phase != "upgrade" || s.Version != c.previous {
			return errors.New("未找到与升级前版本匹配的停机记录，请保留安装和备份")
		}
		if !c.sameInstallation(s.identity) {
			return errors.New("升级前后的应用账户或存储路径不一致")
		}
		if !h.quiet() || !h.installationStopped() {
			return errors.New("无法确认旧服务和所有受管容器已经停止，请保留停机记录")
		}
		if err := h.prepareHost(); err != nil {
			return err
		}
		return h.save(idle)
	}
	if s.identity != c.identity || s.Phase == "launching" || s.Phase == "retired" || s.Phase == "" {
		return refused
	}
	// A failed receipt cleanup must not look idle to the next hook.
	// Only an explicit stop may recheck both layers and retry cleanup.
	if s.Phase == "drained" && c.action != "stop" {
		return refused
	}
	if s.Phase == "upgrade" {
		if c.action == "retire" && h.quiet() && h.installationStopped() {
			idle.Phase = "retired"
			return h.save(idle)
		}
		if (c.action == "stop" || c.action == "seal-upgrade") && h.quiet() && h.installationStopped() {
			return nil
		}
		return refused
	}
	if c.action == "status" || (c.action == "start" && s.Phase == "active") {
		if s.Phase != "active" || !h.running(s) {
			return refused
		}
		return nil
	}
	switch c.action {
	case "stop", "restart", "seal-upgrade", "retire":
		if err := h.containers(); err != nil {
			return err
		}
		if _, err := h.manager("stop"); err != nil {
			return refused
		}
		if s.Phase == "active" || s.Phase == "drained" {
			sealed := s
			sealed.Phase = "drained"
			if !h.drained(s) || !h.quiet() || !h.containersStopped() || h.save(sealed) != nil ||
				h.release(s) != nil || h.save(idle) != nil {
				return refused
			}
		}
		if !h.quiet() || !h.containersStopped() {
			return refused
		}
		switch c.action {
		case "stop":
			return nil
		case "seal-upgrade":
			idle.Phase = "upgrade"
			return h.save(idle)
		case "retire":
			idle.Phase = "retired"
			return h.save(idle)
		}
	case "start":
	default:
		return refused
	}
	if !h.quiet() {
		return refused
	}
	if _, err := h.manager("start"); err != nil {
		return refused
	}
	peer, err := h.manager("manager-pid")
	// Persist the intent before spawning. A launcher crash, partial record
	// or uncertain drain is never silently reset by an update or restart.
	if err == nil && number(peer) && peer != "1" && h.save(record{identity: c.identity, Phase: "launching"}) == nil {
		running, err := h.launch(record{identity: c.identity, Phase: "active", Peer: peer})
		if err == nil && h.running(running) && h.save(running) == nil {
			return nil
		}
	}
	// Do not send a root signal to ANY manager-supplied process number.
	// The bound service closes and unlinks its own socket on manager exit.
	_, _ = h.manager("stop")
	return refused
}

func (m machine) group() uint32 {
	v, _ := strconv.ParseUint(m.GID, 10, 32)
	return uint32(v)
}

func (m machine) quiet() bool {
	return lxcroot.ProtectedRun() && (missing(lxcroot.Directory) || (lxcroot.DirectoryReady(m.group()) && missing(lxcroot.Socket)))
}

func processFile(pid int, leaf, expected string) bool {
	a, e := os.Stat("/proc/" + strconv.Itoa(pid) + "/" + leaf)
	b, f := os.Stat(expected)
	return e == nil && f == nil && os.SameFile(a, b)
}

func stopped(pid int) bool {
	dir := "/proc/" + strconv.Itoa(pid)
	raw, err := os.ReadFile(dir + "/stat")
	if err != nil {
		return missing(dir)
	}
	i := strings.LastIndex(string(raw), ") ")
	return i >= 0 && strings.HasPrefix(string(raw[i+2:]), "Z ")
}

func receipt(s record, want string, held bool) bool {
	path := stateDir + "/" + s.Receipt
	b, err := readPrivate(path, 32)
	if err != nil || string(b) != want {
		return false
	}
	f, e := os.Open(path)
	if e != nil {
		return false
	}
	defer f.Close()
	e = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	if held {
		return e == syscall.EWOULDBLOCK
	}
	return e == nil
}

func (m machine) ready(s record) bool {
	_, ok := lxcroot.Observe(m.group())
	return ok && processFile(s.PID, "exe", binary) && processFile(s.PID, "fd/1", stateDir+"/"+s.Receipt) && receipt(s, "ready\n", true)
}

// Log only fixed stage and result labels, never paths, PIDs or raw errors.
func statusLog(stage, result string) {
	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/logger", "-t", "fnos-router-status", "--", "check="+stage+" result="+result)
	cmd.Env = []string{safePath, "LC_ALL=C"}
	_ = cmd.Run()
}

func (m machine) running(s record) bool {
	if m.action != "status" {
		pid, err := m.manager("manager-pid")
		return err == nil && pid == s.Peer && m.ready(s)
	}
	return checkStatus(func(ctx context.Context) string {
		if stage := m.probeStatus(ctx, s.Peer); stage != "" {
			return stage
		}
		if !m.ready(s) {
			return "service-receipt"
		}
		return ""
	}, statusLog)
}

// Retry transient transport and scheduling failures only. Mismatches, stale
// records and an unexpected gateway authorization response fail immediately.
func checkStatus(check func(context.Context) string, report func(string, string)) bool {
	// Keep the former two 2s probes + 150ms delay as the overall budget.
	// A short disconnect can leave enough time for a third full check.
	ctx, cancel := context.WithTimeout(context.Background(), 4150*time.Millisecond)
	defer cancel()
	stage := check(ctx)
retry:
	for attempt, pause := range []time.Duration{150 * time.Millisecond, 400 * time.Millisecond} {
		switch stage {
		case "gateway-transport", "gateway-connect", "gateway-write", "gateway-timeout":
		case "manager-probe", "manager-timeout":
			if attempt != 0 {
				break retry
			}
		default:
			break retry
		}
		select {
		case <-ctx.Done():
			break retry
		case <-time.After(pause):
		}
		previous := stage
		if stage = check(ctx); stage == "" {
			report(previous, "recovered")
			return true
		}
	}
	if stage != "" {
		report(stage, "unavailable")
		return false
	}
	return true
}

func (m machine) serviceCommand(peer string) *exec.Cmd {
	cmd := exec.Command(binary, "serve", m.UID, m.GID, peer, m.Manager)
	cmd.Dir = "/"
	cmd.Env = []string{safePath, "LC_ALL=C"}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Credential: &syscall.Credential{Uid: 0, Gid: 0}}
	return cmd
}

func (m machine) launch(s record) (record, error) {
	f, err := os.CreateTemp(stateDir, "reply.")
	if err != nil {
		return record{}, refused
	}
	if !protected(f.Name(), 0600) || syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil || m.dir.Sync() != nil {
		f.Close()
		return record{}, refused
	}
	// The service inherits the lock via stdout, never a user-selected
	// output path. Only a fresh file can bind its ready/stopped transcript.
	cmd := m.serviceCommand(s.Peer)
	cmd.Stdout = f
	err = cmd.Start()
	f.Close()
	if err != nil {
		return record{}, refused
	}
	defer cmd.Process.Release()
	s.PID = cmd.Process.Pid
	s.Receipt = filepath.Base(f.Name())
	for i := 0; i < 100; i++ {
		if m.ready(s) {
			return s, nil
		}
		if stopped(s.PID) {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	return record{}, refused
}

func (m machine) drained(s record) bool {
	for i := 0; i < 120; i++ {
		if stopped(s.PID) {
			return m.quiet() && receipt(s, "ready\nstopped\n", false)
		}
		time.Sleep(100 * time.Millisecond)
	}
	return false
}

func (m machine) release(s record) error {
	if !receipt(s, "ready\nstopped\n", false) || os.Remove(stateDir+"/"+s.Receipt) != nil || m.dir.Sync() != nil {
		return refused
	}
	return nil
}
