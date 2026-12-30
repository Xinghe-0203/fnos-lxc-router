package main

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"fnos-router/internal/lxcreview"
)

// The manual package polls frequently. Check the lease and gateway together
// under the application UID, without a shell, curl or a succession of stat
// processes. Only fixed exit codes cross back into the privileged controller.
const (
	badProbe = 20 + iota
	badLease
	busyManager
	wrongManager
	badEndpoint
	noResponse
	wrongResponse
	gatewayConnect
	gatewayWrite
	gatewayTimeout
)

func (c call) packageCommand(ctx context.Context, args ...string) *exec.Cmd {
	drop := []string{"--reuid=" + c.UID, "--regid=" + c.GID, "--clear-groups", "--bounding-set=-all",
		"--inh-caps=-all", "--ambient-caps=-all", "--no-new-privs"}
	cmd := exec.CommandContext(ctx, "/usr/bin/setpriv", append(drop, args...)...)
	cmd.Dir = "/"
	cmd.Env = []string{safePath, "LC_ALL=C"}
	return cmd
}

func (c call) probeCommand(ctx context.Context, peer string) *exec.Cmd {
	return c.packageCommand(ctx, outer+"/router-root-ctl", "probe-manager", c.Dest, c.Data, peer)
}

func (c call) probeStatus(parent context.Context, peer string) string {
	ctx, cancel := context.WithTimeout(parent, 2*time.Second)
	defer cancel()
	err := c.probeCommand(ctx, peer).Run()
	if ctx.Err() != nil {
		return "manager-timeout"
	}
	if err == nil {
		return ""
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		switch exit.ExitCode() {
		case badLease:
			return "manager-lease"
		case busyManager:
			return "manager-lock"
		case wrongManager:
			return "manager-identity"
		case badEndpoint:
			return "manager-socket"
		case noResponse:
			return "gateway-transport"
		case gatewayConnect:
			return "gateway-connect"
		case gatewayWrite:
			return "gateway-write"
		case gatewayTimeout:
			return "gateway-timeout"
		case wrongResponse:
			return "gateway-response"
		}
	}
	return "manager-probe"
}

func runProbe(args []string) int {
	if len(args) != 3 || !target.MatchString(args[0]) || !data.MatchString(args[1]) || !number(args[2]) || args[2] == "1" ||
		lxcreview.SelfAccount() != lxcreview.ReviewAccount {
		return badProbe
	}
	dest, err := filepath.EvalSymlinks(args[0])
	store, e := filepath.EvalSymlinks(args[1])
	if err != nil || e != nil || !target.MatchString(dest) || !data.MatchString(store) {
		return badLease
	}
	return probeManager(dest, store, args[2], 1400*time.Millisecond)
}

// Match the launcher's private-file policy, including rejection of links,
// special files and group-readable lifecycle records. Never create a lock.
func probeOwned(info os.FileInfo, mode os.FileMode) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Uid == uint32(os.Geteuid()) && info.Mode() == mode && (info.IsDir() || st.Nlink == 1)
}

func probeFile(name string) (*os.File, error) {
	info, err := os.Lstat(name)
	if err != nil || !probeOwned(info, 0600) {
		return nil, refused
	}
	f, err := os.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, refused
	}
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) || !probeOwned(opened, 0600) {
		f.Close()
		return nil, refused
	}
	return f, nil
}

func probeLine(name string) string {
	f, err := probeFile(name)
	if err != nil {
		return ""
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 257))
	line, ok := strings.CutSuffix(string(b), "\n")
	if err != nil || !ok || len(b) > 256 {
		return ""
	}
	return line
}

var runUUID = regexp.MustCompile(`^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$`)

func managerBirth(peer string) string {
	raw, err := os.ReadFile("/proc/" + peer + "/stat")
	i := strings.LastIndexByte(string(raw), ')')
	if err != nil || i < 0 {
		return ""
	}
	fields := strings.Fields(string(raw[i+1:]))
	if len(fields) < 20 || fields[0] == "Z" || fields[0] == "X" {
		return ""
	}
	return fields[19]
}

func probeManager(dest, store, peer string, timeout time.Duration) int {
	state := filepath.Join(store, ".manager")
	info, err := os.Lstat(state)
	if err != nil || !probeOwned(info, os.ModeDir|0700) {
		return badLease
	}
	lock, err := probeFile(state + "/lock")
	if err != nil {
		return badLease
	}
	defer lock.Close()
	if syscall.Flock(int(lock.Fd()), syscall.LOCK_SH|syscall.LOCK_NB) != nil {
		return busyManager
	}
	if !missing(state + "/stop.ack") {
		return badLease
	}
	if log, err := os.Lstat(state + "/manager.log"); !os.IsNotExist(err) && (err != nil || !probeOwned(log, 0600)) {
		return badLease
	}
	fields := strings.Split(probeLine(state+"/lifecycle"), " ")
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil || len(fields) != 5 || fields[0] != "active" || !runUUID.MatchString(fields[1]) ||
		fields[1]+"\n" != string(boot) || !runUUID.MatchString(fields[2]) || fields[4] == "" ||
		probeLine(state+"/pid") != fields[3]+" "+fields[4] {
		return badLease
	}
	pid, err := strconv.Atoi(peer)
	if err != nil || pid < 2 || fields[3] != peer || managerBirth(peer) != fields[4] || !processFile(pid, "exe", dest+"/server/router-manager") {
		return wrongManager
	}
	path := dest + "/app.sock"
	socket, err := os.Lstat(path)
	if err != nil || !probeOwned(socket, os.ModeSocket|0600) {
		return badEndpoint
	}
	return probeGateway(path, socket, peer, timeout)
}

func probeGateway(path string, before os.FileInfo, peer string, timeout time.Duration) int {
	deadline := time.Now().Add(timeout)
	conn, err := net.DialTimeout("unix", path, timeout)
	if err != nil {
		return gatewayConnect
	}
	defer conn.Close()
	cred, err := lxcreview.Peer(conn.(*net.UnixConn))
	if err != nil || cred.Uid != uint32(os.Geteuid()) || cred.Gid != uint32(os.Getegid()) || strconv.Itoa(int(cred.Pid)) != peer {
		return wrongManager
	}
	// A request without an administrator header must still be denied. Never
	// send an identity header, follow redirects or accept PID-only liveness.
	if conn.SetDeadline(deadline) != nil {
		return noResponse
	}
	if _, err = io.WriteString(conn, "GET /app/fnos-router/ HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"); err != nil {
		return gatewayWrite
	}
	resp, err := http.ReadResponse(bufio.NewReader(io.LimitReader(conn, 8192)), nil)
	if err != nil {
		if errors.Is(err, os.ErrDeadlineExceeded) {
			return gatewayTimeout
		}
		return noResponse
	}
	if resp.StatusCode != http.StatusForbidden {
		return wrongResponse
	}
	after, err := os.Lstat(path)
	if err != nil || !os.SameFile(before, after) || !probeOwned(after, os.ModeSocket|0600) {
		return badEndpoint
	}
	return 0
}
