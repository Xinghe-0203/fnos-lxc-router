package lxclocal

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

type host interface {
	trusted(root string) error
	ready(ctx context.Context, action string, m Mapping) error
	guestOwner(os.FileInfo) Mapping
	unmounted(path string) error
	run(ctx context.Context, cmd invocation) ([]byte, error)
	process(ctx context.Context, pid int, r record) ([32]byte, error)
	gone(pid int) bool
}
type systemHost struct{}
type invocation struct {
	executable string
	arguments  []string
}
type observation struct {
	state string
	pid   int
	token [32]byte
}

const seedConfig = "lxc.start.auto = 0\nlxc.net.0.type = empty\n"

func (c *Client) config(r record) []byte {
	return []byte(fmt.Sprintf(`lxc.rootfs.path = dir:%s
lxc.rootfs.managed = 0
lxc.uts.name = %s
lxc.idmap = u 0 %d 65536
lxc.idmap = g 0 %d 65536
lxc.start.auto = 0
lxc.net.0.type = empty
lxc.init.cmd = /sbin/init
lxc.signal.halt = SIGPWR
lxc.autodev = 1
lxc.tty.max = 0
lxc.pty.max = 16
lxc.console.path = none
lxc.mount.auto = proc:mixed sys:ro
lxc.apparmor.profile = generated
lxc.no_new_privs = 1
lxc.cap.drop = sys_module sys_rawio mac_admin mac_override sys_time
lxc.cgroup2.memory.max = 536870912
lxc.cgroup2.pids.max = 256
lxc.cgroup2.cpu.max = 100000 100000
`, c.guestRoot(r), r.ID, r.Source.Mapping.UIDBase, r.Source.Mapping.GIDBase))
}

// Use the upstream "none" template exclusively. It registers a container
// without invoking a download/template script. The seed deliberately has no
// rootfs path. Only after an empty definition exists do we move our own
// verified tree and install the exact final (unprivileged, disconnected) config.
func (c *Client) create(ctx context.Context, r *record, validUntil time.Time) error {
	src := c.prep(r.Source.Source)
	seed := filepath.Join(src, "seed")
	if err := writeAtomic(seed, []byte(seedConfig), false); err != nil {
		return ErrUnavailable
	}
	if ctx.Err() != nil || !admissionOpen(validUntil) {
		return ErrChanged
	}
	// liblxc 6.0.6 creates an absent directory as 0770 even if the caller
	// requested umask 0077. Reserve a fresh private directory ourselves:
	// liblxc checks for the config, not an empty directory, and its mkdir
	// accepts EEXIST. Our own mkdir must NEVER accept an existing entry.
	dir := c.dir(r.ID)
	if os.Mkdir(dir, 0700) != nil {
		return ErrOwnership
	}
	hold, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_DIRECTORY, 0)
	if err != nil {
		return ErrOwnership
	}
	defer hold.Close()
	info, err := hold.Stat()
	if err != nil {
		return ErrOwnership
	}
	// The real foreground helper runs as root:root. Never repair a different
	// inode, permissions, group or mount. Keep the original fd open so a
	// replacement cannot reuse its inode during the entire transaction.
	same := func() bool {
		now, e := os.Lstat(dir)
		return e == nil && os.SameFile(info, now) && private(now, c.owner, os.ModeDir|0700) &&
			now.Sys().(*syscall.Stat_t).Gid == uint32(os.Getegid()) && noAttrs(dir) && c.host.unmounted(dir) == nil
	}
	if !same() {
		return ErrOwnership
	}
	if _, err = boundedNames(dir, 0); err != nil || !same() {
		return ErrOwnership
	}
	if ctx.Err() != nil || !admissionOpen(validUntil) {
		return ErrChanged
	}
	if err := c.call(ctx, "create", r.ID, seed); err != nil {
		return err
	}
	if !same() {
		return ErrOwnership
	}
	entries, err := hold.Readdirnames(2)
	if err != nil || len(entries) != 1 || entries[0] != "config" {
		return ErrOwnership
	}
	// Verify the single private seed via the pinned directory. privateBytes
	// rejects symlinks, non-regular files and multiple hard links.
	pinned := "/proc/self/fd/" + strconv.FormatUint(uint64(hold.Fd()), 10) + "/config"
	before, err := os.Lstat(pinned)
	if err != nil || !private(before, c.owner, 0600) || before.Size() != int64(len(seedConfig)) ||
		before.Sys().(*syscall.Stat_t).Gid != uint32(os.Getegid()) || !noAttrs(pinned) {
		return ErrOwnership
	}
	b, initial, err := c.privateBytes(pinned)
	if err != nil || initial != node(before) || string(b) != seedConfig {
		return ErrOwnership
	}
	path := filepath.Join(dir, "config")
	fresh, err := os.Lstat(path)
	if err != nil || !unchanged(before, fresh) || !same() {
		return ErrOwnership
	}
	r.Directory = node(info)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if parent, err := c.guestParent(r.Source.Mapping, ""); err != nil || parent != r.Source.GuestParent {
		return ErrOwnership
	}
	root := c.guestRoot(*r)
	if !absent(root) || os.Rename(filepath.Join(src, "rootfs"), root) != nil ||
		syncDirectory(src) != nil || syncDirectory(filepath.Dir(root)) != nil || syncDirectory(dir) != nil || syncDirectory(filepath.Dir(dir)) != nil {
		return ErrUnavailable
	}
	if err = writeAtomic(path, c.config(*r), true); err != nil {
		return ErrUnavailable
	}
	_, r.Config, err = c.privateBytes(path)
	if err != nil {
		return err
	}
	return c.verify(ctx, *r)
}

func (c *Client) invoke(ctx context.Context, action, id, seed string) ([]byte, error) {
	if !validHex(id, 32) || ctx.Err() != nil {
		return nil, ErrInvalid
	}
	args := []string{"-P", filepath.Join(c.root, "instances"), "-n", id}
	timeout := 30 * time.Second
	var exe string
	switch action {
	case "create":
		if seed == "" {
			return nil, ErrInvalid
		}
		exe = "/usr/bin/lxc-create"
		args = append(args, "-f", seed, "-t", "none")
	case "start":
		exe = "/usr/bin/lxc-start"
		args = append(args, "-d")
	case "stop":
		exe = "/usr/bin/lxc-stop"
		args = append(args, "--nokill", "-t", "30")
		timeout = 40 * time.Second
	case "status":
		exe = "/usr/bin/lxc-info"
		args = append(args, "-s", "-p")
		timeout = 5 * time.Second
	default:
		return nil, ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	b, err := c.host.run(ctx, invocation{exe, args})
	if err != nil || len(b) > 4096 || ctx.Err() != nil {
		return nil, ErrUnavailable
	}
	return b, nil
}
func (c *Client) call(ctx context.Context, action, id, seed string) error {
	out, err := c.invoke(ctx, action, id, seed)
	if err != nil || len(out) != 0 {
		return ErrUnavailable
	}
	return nil
}

func parseInfo(out []byte) (observation, error) {
	lines := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
	if len(lines) == 1 && strings.HasPrefix(lines[0], "State:") && strings.TrimSpace(lines[0][6:]) == "STOPPED" {
		return observation{state: "stopped"}, nil
	}
	if len(lines) != 2 || !strings.HasPrefix(lines[0], "State:") || strings.TrimSpace(lines[0][6:]) != "RUNNING" ||
		!strings.HasPrefix(lines[1], "PID:") {
		return observation{}, ErrState
	}
	value := strings.TrimSpace(lines[1][4:])
	pid, err := strconv.Atoi(value)
	if err != nil || pid <= 1 || pid > 4194304 || strconv.Itoa(pid) != value {
		return observation{}, ErrState
	}
	return observation{state: "running", pid: pid}, nil
}

func (c *Client) observe(ctx context.Context, r record) (observation, error) {
	var before observation
	for i := 0; i < 2; i++ {
		if err := c.verify(ctx, r); err != nil {
			return observation{}, err
		}
		b, err := c.invoke(ctx, "status", r.ID, "")
		if err != nil {
			return observation{}, err
		}
		now, err := parseInfo(b)
		if err != nil {
			return observation{}, err
		}
		if now.pid > 0 {
			now.token, err = c.host.process(ctx, now.pid, r)
			if err != nil || now.token == [32]byte{} {
				return observation{}, ErrOwnership
			}
		}
		if i == 1 && before != now {
			return observation{}, ErrChanged
		}
		before = now
	}
	return before, nil
}

type output struct {
	data     bytes.Buffer
	overflow bool
}

func (b *output) Write(p []byte) (int, error) {
	if b.data.Len()+len(p) > 4096 {
		b.overflow = true
		return len(p), nil
	}
	return b.data.Write(p)
}

func (systemHost) run(ctx context.Context, v invocation) ([]byte, error) {
	if !trustedProgram(v.executable) {
		return nil, ErrUnavailable
	}
	cmd := exec.CommandContext(ctx, v.executable, v.arguments...)
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin", "HOME=/root", "LC_ALL=C"}
	cmd.WaitDelay = time.Second
	var stdout, stderr output
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if cmd.Run() != nil || stdout.overflow || stderr.overflow || stderr.data.Len() != 0 || ctx.Err() != nil {
		return nil, ErrUnavailable
	}
	return stdout.data.Bytes(), nil
}
