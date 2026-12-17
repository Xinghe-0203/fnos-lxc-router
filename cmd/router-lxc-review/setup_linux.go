package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"time"

	"fnos-router/internal/lxclocal"
	"fnos-router/internal/lxcreview"
)

const setupUsage = "用法：router-lxc-review --check-setup <管理器PID> <专用UID> <专用GID> <管理器SHA256> <本机核对工具SHA256> <UID基址> <GID基址>。仅检查首次准备前的部署条件，不打开核对窗口。"

type setupRequest struct {
	manager managerRef
	helper  [32]byte
	ids     lxclocal.Mapping
}

func setupArgs(args []string) (setupRequest, error) {
	var s setupRequest
	if len(args) != 7 || !exactHex(args[4], 32) || args[4] == args[3] {
		return s, usage
	}
	m, err := parseManager(args[:4])
	if err != nil {
		return s, usage
	}
	ids, err := m.mapping(args[5], args[6])
	if err != nil {
		return s, usage
	}
	s.manager, s.ids = m, ids
	hex.Decode(s.helper[:], []byte(args[4]))
	return s, nil
}

func setupConsole() bool {
	if !rootTerminal() {
		return false
	}
	f, err := os.OpenFile("/dev/tty", os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NOCTTY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return false
	}
	defer f.Close()
	return isControlTTY(f) && f.SetReadDeadline(time.Now().Add(time.Second)) == nil
}

// /proc/self/exe, not argv[0], PATH, a transfer directory or the package,
// selects the running image. Its source must be vetted BEFORE execution.
// The administrator supplies both digests from the same reviewed inventory.
func setupImage(pin [32]byte) bool {
	name, err := os.Readlink("/proc/self/exe")
	if err != nil || filepath.Clean(name) != name || filepath.Base(name) != "router-lxc-review" ||
		!trustedDir(filepath.Dir(name), 0, false) {
		return false
	}
	f, err := os.Open("/proc/self/exe")
	if err != nil {
		return false
	}
	defer f.Close()
	return privateImage(f, name, 0, 0, pin) && trustedDir(filepath.Dir(name), 0, false)
}

func privateImage(f *os.File, name string, uid, gid uint32, pin [32]byte) bool {
	st, err := os.Lstat(name)
	if err != nil || st.Mode() != 0700 {
		return false
	}
	before := st.Sys().(*syscall.Stat_t)
	if before.Uid != uid || before.Gid != gid || before.Nlink != 1 {
		return false
	}
	// No file capabilities, ACLs or unverified extra attributes.
	n, _, errno := syscall.Syscall(syscall.SYS_FLISTXATTR, f.Fd(), 0, 0)
	var after syscall.Stat_t
	return errno == 0 && n == 0 && matchesImage(f, st, pin) && syscall.Lstat(name, &after) == nil &&
		after.Dev == before.Dev && after.Ino == before.Ino && after.Ctim == before.Ctim
}

type gatewayPin struct {
	device, inode uint64
	changed       syscall.Timespec
	seen          bool
}

func (p *gatewayPin) matches(sock syscall.Stat_t, uid uint32) bool {
	if sock.Mode != syscall.S_IFSOCK|0600 || sock.Uid != uid || sock.Nlink != 1 {
		return false
	}
	current := gatewayPin{uint64(sock.Dev), sock.Ino, sock.Ctim, true}
	if !p.seen {
		*p = current
	}
	return *p == current
}

func (p *gatewayPin) setupManager(m *managerRef) bool {
	if m.binary == nil {
		if !m.pinManager() {
			return false
		}
	} else if !m.matches() {
		return false
	}
	// Use only metadata at fnOS's fixed application slot. Never read a
	// package-controlled file, command line, management key or environment.
	const slot = "/var/apps/fnos-router/target/"
	bin, err := os.Lstat(slot + "server/router-manager")
	var sock syscall.Stat_t
	return err == nil && bin.Mode().IsRegular() && os.SameFile(bin, m.binary) &&
		syscall.Lstat(slot+"app.sock", &sock) == nil && p.matches(sock, m.uid)
}

func setupIdle() bool {
	if !trustedDir("/run", 0, false) {
		return false
	}
	return noReviewEntry(lxcreview.Socket)
}

func noReviewEntry(socket string) bool {
	_, err := os.Lstat(socket)
	return errors.Is(err, syscall.ENOENT)
}

// No dispatcher, socket connection, ticket, lock, or user-selected path
// is reachable from this diagnostic. A successful read grants nothing.
type setupChecks struct {
	console func() bool
	image   func([32]byte) bool
	manager func(*managerRef) bool
	idle    func() bool
	layout  func(context.Context, lxclocal.Mapping) error
}

func (c setupChecks) operator(ctx context.Context, s *setupRequest) string {
	if ctx.Err() != nil {
		return "changed_or_expired"
	}
	if !c.console() {
		return "root_console_unverified"
	}
	if !c.image(s.helper) {
		return "operator_image_unverified"
	}
	if !c.manager(&s.manager) {
		return "package_manager_unverified"
	}
	if !c.idle() {
		return "review_endpoint_unavailable"
	}
	return ""
}

func (c setupChecks) unchanged(ctx context.Context, s *setupRequest) bool {
	return ctx.Err() == nil && c.idle() && c.manager(&s.manager) && c.image(s.helper) && c.console() && ctx.Err() == nil
}

func layoutReason(err error) string {
	switch err {
	case nil:
		return ""
	case lxclocal.ErrPending:
		return "storage_pending"
	case lxclocal.ErrBusy:
		return "storage_busy"
	case lxclocal.ErrState:
		return "fresh_storage_unverified"
	case lxclocal.ErrOwnership:
		return "id_ranges_unverified"
	case lxclocal.ErrUnavailable:
		return "runtime_prerequisites_unverified"
	default:
		return "changed_or_expired"
	}
}

func (c setupChecks) inspect(ctx context.Context, s setupRequest) string {
	if reason := c.operator(ctx, &s); reason != "" {
		return reason
	}
	if reason := layoutReason(c.layout(ctx, s.ids)); reason != "" {
		return reason
	}
	if !c.unchanged(ctx, &s) {
		return "changed_or_expired"
	}
	return ""
}

func setupCLI(ctx context.Context, args []string, out, diag io.Writer) int {
	s, err := setupArgs(args)
	if err != nil {
		fmt.Fprintln(diag, setupUsage)
		return 2
	}
	if runtime.GOARCH != "amd64" {
		return setupResult(out, "unsupported_architecture")
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	var gateway gatewayPin
	checks := setupChecks{setupConsole, setupImage, gateway.setupManager, setupIdle, lxclocal.New().CheckFreshSetup}
	return setupResult(out, checks.inspect(ctx, s))
}

func setupResult(out io.Writer, reason string) int {
	return storageResult(out, "setup_metadata_only", reason)
}

func storageResult(out io.Writer, status, reason string) int {
	code := 0
	if reason != "" {
		status, code = "hold", 3
	}
	if json.NewEncoder(out).Encode(map[string]any{"status": status, "reason": reason,
		"platformApproved": false, "installationVerified": false, "executionAuthorized": false,
		"lifecycleVerified": false, "releaseAuthorized": false}) != nil {
		return 3
	}
	return code
}
