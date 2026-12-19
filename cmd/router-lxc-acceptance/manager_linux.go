package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"fnos-router/internal/lxcprobe"
)

const app = "/var/apps/fnos-router"
const appSocket = app + "/target/app.sock"
const prefix = "http://localhost/app/fnos-router/api/v1/"

var errPeer = errors.New("package_manager_not_verified")
var keyFormat = regexp.MustCompile("^[a-zA-Z0-9_-]{32,128}\n?$")

// Check real, effective, saved and filesystem IDs, not just the socket
// pathname or a launcher's stated intention to drop privileges.
func packageIDs(status string, uid, gid int) bool {
	if uid <= 0 || gid <= 0 {
		return false
	}
	want := map[string]string{"Uid:": strconv.Itoa(uid), "Gid:": strconv.Itoa(gid), "Groups:": "",
		"CapEff:": "", "CapPrm:": "", "CapAmb:": ""}
	seen := map[string]bool{}
	for _, line := range strings.Split(status, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		value, ok := want[f[0]]
		if !ok {
			continue
		}
		if seen[f[0]] {
			return false
		}
		seen[f[0]] = true
		switch f[0] {
		case "Uid:", "Gid:":
			if len(f) != 5 || f[1] != value || f[2] != value || f[3] != value || f[4] != value {
				return false
			}
		case "Groups:":
			for _, g := range f[1:] {
				n, e := strconv.ParseUint(g, 10, 32)
				if e != nil || n == 0 {
					return false
				}
			}
		default:
			if len(f) != 2 || strings.Trim(f[1], "0") != "" {
				return false
			}
		}
	}
	return len(seen) == len(want)
}

type peer struct {
	pid, uid, gid int
	start         string
	binary        os.FileInfo
}

func (p peer) matches() bool {
	root := fmt.Sprintf("/proc/%d/", p.pid)
	exe, err := os.Stat(root + "exe")
	if err != nil || !os.SameFile(exe, p.binary) {
		return false
	}
	data, err := os.ReadFile(root + "status")
	if err != nil || !packageIDs(string(data), p.uid, p.gid) {
		return false
	}
	data, err = os.ReadFile(root + "stat")
	end := bytes.LastIndex(data, []byte(") "))
	if err != nil || end < 0 {
		return false
	}
	fields := strings.Fields(string(data[end+2:]))
	return len(fields) >= 20 && fields[19] == p.start
}

// Verify the peer before net/http can send any header. The transport has no
// fallback TCP/DNS dialer, proxy, redirect handling or externally supplied URL.
func (p peer) dial(ctx context.Context, _, _ string) (net.Conn, error) {
	var d net.Dialer
	c, err := d.DialContext(ctx, "unix", appSocket)
	if err != nil {
		return nil, errPeer
	}
	raw, err := c.(*net.UnixConn).SyscallConn()
	var u *syscall.Ucred
	if err == nil {
		err = raw.Control(func(fd uintptr) { u, _ = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED) })
	}
	if err != nil || u == nil || int(u.Uid) != p.uid || int(u.Gid) != p.gid || int(u.Pid) != p.pid || !p.matches() {
		c.Close()
		return nil, errPeer
	}
	return c, nil
}
func verifyManager(lease []byte, pin string) (peer, error) {
	var none peer
	fields := strings.Fields(string(lease))
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil || len(fields) != 5 || fields[0] != "active" || string(lease) != strings.Join(fields, " ")+"\n" ||
		fields[1] != strings.TrimSpace(string(boot)) || !valid(strings.ReplaceAll(fields[2], "-", ""), 32) {
		return none, errPeer
	}
	pid, err := strconv.Atoi(fields[3])
	if err != nil || pid <= 1 || strconv.Itoa(pid) != fields[3] {
		return none, errPeer
	}
	bin := app + "/target/server/router-manager"
	st, err := os.Lstat(bin)
	if err != nil || !st.Mode().IsRegular() || st.Mode()&(os.ModeSetuid|os.ModeSetgid|0022) != 0 || st.Size() < 1 || st.Size() > 128<<20 {
		return none, errPeer
	}
	f, err := os.OpenFile(bin, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return none, errPeer
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(st, opened) {
		return none, errPeer
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, st.Size()+1))
	who := peer{pid, os.Geteuid(), os.Getegid(), fields[4], st}
	var sock syscall.Stat_t
	if err != nil || n != st.Size() || fmt.Sprintf("%x", h.Sum(nil)) != pin || !who.matches() ||
		syscall.Lstat(appSocket, &sock) != nil || sock.Mode != syscall.S_IFSOCK|0600 ||
		int(sock.Uid) != who.uid || sock.Nlink != 1 {
		return none, errPeer
	}
	return who, nil
}

func probe(ctx context.Context, p pins, phase string) (record, error) {
	uid := uint32(os.Geteuid())
	const life = app + "/var/.manager/lifecycle"
	const keyPath = app + "/var/management.key"
	lease, first, err := private(life, uid, 0600, 256)
	if err != nil {
		return record{}, errPeer
	}
	who, err := verifyManager(lease, p.manager)
	if err != nil {
		return record{}, err
	}
	key, st, err := private(keyPath, uid, 0600, 129)
	if err != nil || !keyFormat.Match(key) {
		return record{}, errors.New("unsafe_package_key")
	}
	t := &http.Transport{DialContext: who.dial, DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 16384}
	defer t.CloseIdleConnections()
	visible := phase != "off" && phase != "closed"
	ready, err := checkManager(ctx, t, bytes.TrimSuffix(key, []byte("\n")), visible)
	if err != nil {
		return record{}, err
	}
	last, end, err := private(life, uid, 0600, 256)
	current, after, ke := private(keyPath, uid, 0600, 129)
	if err != nil || ke != nil || first.Dev != end.Dev || first.Ino != end.Ino || first.Ctim != end.Ctim || !bytes.Equal(lease, last) || !bytes.Equal(key, current) || st.Ino != after.Ino ||
		st.Dev != after.Dev || st.Ctim != after.Ctim || !who.matches() {
		return record{}, errors.New("manager_changed_during_probe")
	}
	generation := tag(p.launch, "file", fmt.Sprintf("%d:%d:%d", st.Dev, st.Ino, st.Ctim.Nano()))
	m := &managerProof{p.manager, tag(p.launch, "lease", string(lease)), generation, "package-user", true, visible, ready}
	return record{traceSchema, p.launch, phase, time.Now().UnixMilli(), m, nil}, nil
}

func checkManager(ctx context.Context, t http.RoundTripper, key []byte, visible bool) (bool, error) {
	// The local negative/positive pairs exercise package checks only. These
	// are synthetic gateway headers, never proof of an actual fnOS login.
	get := func(path, admin, bearer string, code int, out any) bool {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, prefix+path, nil)
		if err != nil {
			return false
		}
		if admin != "" {
			req.Header.Set("X-Trim-Isadmin", admin)
		}
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		res, err := t.RoundTrip(req)
		if err != nil {
			return false
		}
		defer res.Body.Close()
		b, err := io.ReadAll(io.LimitReader(res.Body, 65537))
		return err == nil && len(b) > 0 && len(b) <= 65536 && !bytes.Contains(b, key) && res.StatusCode == code &&
			res.Header.Get("Cache-Control") == "no-store" && res.Header.Get("X-Content-Type-Options") == "nosniff" &&
			res.Header.Get("Content-Type") == "application/json; charset=utf-8" && json.Unmarshal(b, out) == nil
	}
	for _, name := range []string{"status", "instances", "lxc/review"} {
		for _, c := range []struct {
			a, k string
			code int
		}{{"", "", 403}, {"false", "", 403}, {"true", "", 401}, {"true", "invalid", 401}, {"false", string(key), 403}} {
			var denied map[string]string
			if !get(name, c.a, c.k, c.code, &denied) || len(denied) != 1 || denied["error"] == "" {
				return false, errors.New("package_auth_negative_failed")
			}
		}
	}
	var status struct {
		Runtime    string
		Demo, Live *bool
		Report     lxcprobe.Report
		ObservedAt time.Time
	}
	if !get("status", "true", string(key), 200, &status) || status.Runtime != "lxc" ||
		status.Demo == nil || *status.Demo || status.Live == nil || *status.Live ||
		time.Since(status.ObservedAt) < 0 || time.Since(status.ObservedAt) >= 30*time.Second {
		return false, errors.New("package_mode_or_status_unverified")
	}
	checks := make(map[string]lxcprobe.Check)
	for _, c := range status.Report.Checks {
		if _, duplicate := checks[c.ID]; duplicate || c.ID == "" || c.ID == "probe" ||
			(c.Status != "available" && c.Status != "missing" && c.Status != "unknown") ||
			c.OK != (c.Status == "available") || !c.Optional && !c.OK && status.Report.Ready {
			return false, errors.New("inconsistent_host_checks")
		}
		checks[c.ID] = c
	}
	if status.Report.Arch != "amd64" || status.Report.Backend != "lxc" || !checks["incus-client"].Optional ||
		!checks["incus-api"].Optional || checks["incus-api"].Status != "unknown" {
		return false, errors.New("native_prerequisites_unconfirmed")
	}
	for _, id := range []string{"lxc-start", "lxc-stop", "lxc-info", "lxc-attach", "userns", "netns", "cgroup2"} {
		if c := checks[id]; !c.OK || c.Optional {
			return false, errors.New("native_prerequisites_unconfirmed")
		}
	}
	// An isolated guest does not need forwarding. The FPK must still report
	// every network and Firewall4 check as mandatory: unknown/missing with
	// ready=false is evidence, but an omitted or downgraded check is not.
	for _, id := range []string{"ovs", "tun", "veth", "nf_tables", "nft_tproxy", "nft_socket",
		"nf_tables_inet", "ip_multiple_tables", "nf_conntrack", "nft_ct", "nf_nat", "nft_chain_nat", "nft_redir", "nft_fib_inet"} {
		if c, ok := checks[id]; !ok || c.Optional {
			return false, errors.New("incomplete_host_checks")
		}
	}
	var i struct {
		Runtime, ReviewProtocol, InstanceControl string
		Instances                                []json.RawMessage
		Guest                                    struct{ Source, State string }
	}
	if !get("instances", "true", string(key), 200, &i) || i.Runtime != "lxc" || i.ReviewProtocol != "local-once/v1" ||
		i.InstanceControl != "unavailable" || i.Instances == nil || len(i.Instances) != 0 || i.Guest.Source != "none" || i.Guest.State != "unknown" {
		return false, errors.New("mixed_runtime_or_missing_protocol")
	}
	var rv struct {
		Available *bool
		Reason    string
	}
	reason := "not-configured"
	if visible {
		reason = "local-review-required"
	}
	if !get("lxc/review", "true", string(key), 200, &rv) || rv.Available == nil || *rv.Available != visible || rv.Reason != reason {
		return false, errors.New("unexpected_review_switch")
	}
	return status.Report.Ready, nil
}
