package openclashmeta

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"fnos-router/internal/lxclocal"
)

type guestPhase24 uint8

const (
	makeDir24 guestPhase24 = iota + 1
	stage24
	solve24
	install24
	discard24
	emptyDir24
)

type guestCheck24 struct {
	release   Release
	read      Read
	ticket    [16]byte
	installed bool
	stage     guestPhase24
}

func stageDir24(ticket [16]byte) string { return "/tmp/fnos-ipk-" + hex.EncodeToString(ticket[:]) }
func slot24(i int) string               { return fmt.Sprintf("slot%02d.ipk", i) }

// The only inputs included in argv are two fixed-width, lowercase hex
// identifiers and slot numbers. No package name, URL, shell, user-supplied
// filename, partial namespace, privilege elevation, inherited environment,
// system package manager or host mount is accepted.
func guestArgs24(g lxclocal.OpkgGuest, phase guestPhase24, p Pending) ([]string, error) {
	if p.Ticket == [16]byte{} || g.ID != hex.EncodeToString(p.Guest.Instance[:]) || p.Guest.Instance == [16]byte{} {
		return nil, ErrDeclined
	}
	args := []string{"-P", "/var/lib/fnos-router-lxc/instances", "-n", g.ID, "--clear-env",
		"--set-var", "LC_ALL=C", "--set-var", "PATH=/usr/sbin:/usr/bin:/sbin:/bin", "--set-var", "IPKG_NO_SCRIPT=1", "--"}
	dir := stageDir24(p.Ticket)
	switch phase {
	case makeDir24:
		return append(args, "/bin/busybox", "mkdir", "-m", "0700", dir), nil
	case stage24:
		return append(args, "/bin/busybox", "tar", "-xf", "-", "-C", dir), nil
	case install24, solve24:
		// opkg-lede 38eccbb1: pkg_run_script skips all maintainer scripts
		// in offline-root mode. "/" is resolved INSIDE a fully attached
		// guest, never the host. Offline mode needs an explicit config.
		args = append(args, "/bin/opkg", "--offline-root", "/", "--conf", "/etc/opkg.conf")
		if phase == solve24 {
			args = append(args, "--noaction")
		}
		args = append(args, "install")
	case discard24:
		args = append(args, "/bin/busybox", "rm")
	case emptyDir24:
		return append(args, "/bin/busybox", "rmdir", dir), nil
	default:
		return nil, ErrDeclined
	}
	for i := 0; i < 13; i++ {
		args = append(args, dir+"/"+slot24(i))
	}
	return args, nil
}

// Re-encode just the already captured, verified bytes. Never pass a host
// path or a caller-supplied tar, or extract an IPK on the host.
func transport24(payload Payload) (io.Reader, error) {
	var blob bytes.Buffer
	w := tar.NewWriter(&blob)
	for i, body := range payload.data {
		if len(body) == 0 || len(body) > 32<<20 || blob.Len()+len(body) > 48<<20 {
			return nil, ErrMedia
		}
		if w.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: slot24(i), Mode: 0600, Size: int64(len(body)), Format: tar.FormatUSTAR}) != nil {
			return nil, ErrMedia
		}
		if _, err := io.WriteString(w, body); err != nil {
			return nil, ErrMedia
		}
	}
	if w.Close() != nil {
		return nil, ErrMedia
	}
	return &blob, nil
}

func installing24(a IPK) string { return "Installing " + a.Name + " (" + a.Version + ") to root...\n" }

// opkg-lede 38eccbb1, libopkg/opkg_install.c and opkg_cmd.c.
// No extras, upgrades, removals, messages about fetching, warnings or
// partial plans. Require all slots in order before any configuration.
func plan24(output string, r Release, apply bool) bool {
	if len(output) > 16<<10 || !strings.HasSuffix(output, "\n") {
		return false
	}
	want := map[string]bool{}
	for _, a := range r.Packages {
		var ok bool
		output, ok = strings.CutPrefix(output, installing24(a))
		if !ok {
			return false
		}
		want["Configuring "+a.Name+"."] = true
	}
	if !apply {
		return output == ""
	}
	for line := range strings.SplitSeq(strings.TrimSuffix(output, "\n"), "\n") {
		if !want[line] {
			return false
		}
		delete(want, line)
	}
	return len(want) == 0
}

// --noaction returns BEFORE setting SS_UNPACKED (opkg_install.c:1367).
// When the solver revisits one earlier slot for a direct dependency
// (pkg_depends.c:241-246), it can therefore repeat an install notice.
// Only accept the exact declared fan-out, never arbitrary duplicates,
// never a repeated write, and never additional packages.
func dryPlan24(output string, r Release, data Payload) bool {
	if plan24(output, r, false) {
		return true
	}
	if len(output) > 16<<10 || !strings.HasSuffix(output, "\n") {
		return false
	}
	prior := map[string]IPK{}
	for i, a := range r.Packages {
		var ok bool
		output, ok = strings.CutPrefix(output, installing24(a))
		if !ok {
			return false
		}
		m, err := ipkControl([]byte(data.data[i]), i < 11)
		if err != nil || m.Name != a.Name || m.Arch != a.Arch || m.Version != a.Version {
			return false
		}
		seen := map[string]bool{}
		for _, dep := range m.Depends {
			if earlier, known := prior[dep]; known {
				if seen[dep] {
					return false
				}
				seen[dep] = true
				output, ok = strings.CutPrefix(output, installing24(earlier))
				if !ok {
					return false
				}
			}
		}
		prior[a.Name] = a
	}
	return output == ""
}

type opkgOutput24 struct {
	buf      bytes.Buffer
	exceeded bool
}

func (o *opkgOutput24) Write(b []byte) (int, error) {
	if o.buf.Len()+len(b) > 16<<10 {
		o.exceeded = true
		return len(b), nil
	}
	return o.buf.Write(b)
}

const lxcAttach24 = "/usr/bin/lxc-attach"

func safeAttach24() bool {
	for path := lxcAttach24; ; path = filepath.Dir(path) {
		st, err := os.Lstat(path)
		if err != nil || st.Sys().(*syscall.Stat_t).Uid != 0 || st.Mode()&(os.ModeSetuid|os.ModeSetgid|0022) != 0 {
			return false
		}
		if path == lxcAttach24 {
			if !st.Mode().IsRegular() || st.Mode()&0100 == 0 {
				return false
			}
		} else if !st.IsDir() {
			return false
		}
		if path == "/" {
			return true
		}
	}
}

func attachGuest24(ctx context.Context, g lxclocal.OpkgGuest, phase guestPhase24, p Pending, payload Payload, authorize func() error) (string, error) {
	args, err := guestArgs24(g, phase, p)
	if err != nil || ctx.Err() != nil || !safeAttach24() {
		return "", ErrDeclined
	}
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, lxcAttach24, args...)
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin", "HOME=/root", "LC_ALL=C"}
	cmd.WaitDelay = time.Second
	var out, diag opkgOutput24
	cmd.Stdout, cmd.Stderr = &out, &diag
	if phase == stage24 {
		cmd.Stdin, err = transport24(payload)
		if err != nil {
			return "", err
		}
	}
	// Even staging can take time. Do not dispatch if a lease, proof,
	// approval window or media state changed while preparing stdin.
	if authorize == nil || authorize() != nil || !safeAttach24() || ctx.Err() != nil {
		return "", ErrDeclined
	}
	if cmd.Run() != nil || ctx.Err() != nil || diag.buf.Len() != 0 || diag.exceeded || out.exceeded {
		return "", ErrUnconfirmed
	}
	return out.buf.String(), nil
}

func (b guestBridge24) apply(ctx context.Context, g lxclocal.OpkgGuest, want guestCheck24, p Pending, data Payload, fresh func() error, start time.Time) error {
	last := start
	checkDeadline := func() bool {
		now := time.Now()
		if now.Before(last) || now.Round(0).Before(last.Round(0)) {
			return false
		}
		last = now
		steady, wall := now.Sub(start), now.Round(0).Sub(start.Round(0))
		return steady >= 0 && wall >= 0 && steady < time.Minute && wall < time.Minute
	}
	for i, a := range want.release.Packages {
		if a.Size <= 0 || int64(len(data.data[i])) != a.Size || sum([]byte(data.data[i])) != a.SHA256 {
			return ErrMedia
		}
	}
	for _, phase := range [...]guestPhase24{makeDir24, stage24, solve24, install24, discard24, emptyDir24} {
		want.stage = phase
		want.installed = phase == discard24 || phase == emptyDir24
		if ctx.Err() != nil || fresh() != nil {
			return ErrUnconfirmed
		}
		out, err := b.attach(ctx, g, phase, p, data, func() error {
			if ctx.Err() != nil || b.inspect(ctx, g, want) != nil || fresh() != nil ||
				(phase <= install24 && !checkDeadline()) {
				return ErrUnconfirmed
			}
			return nil
		})
		if err != nil || ctx.Err() != nil || fresh() != nil {
			return ErrUnconfirmed
		}
		if phase == solve24 || phase == install24 {
			if phase == solve24 && !dryPlan24(out, want.release, data) ||
				phase == install24 && !plan24(out, want.release, true) {
				return ErrUnconfirmed
			}
		} else if out != "" {
			return ErrUnconfirmed
		}
	}
	return nil
}
