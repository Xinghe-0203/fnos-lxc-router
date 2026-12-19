// router-lxc-acceptance is an opt-in local test instrument, never part of
// the FPK. It has no create/start/stop, review submission, or network mode.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"fnos-router/internal/lxclocal"
)

const marker = "/run/fnos-router-acceptance.pin"

// The local authorization marker is unchanged. Old trace rows used only
// the numeric PID; they do not establish continuity of an init generation.
const markerSchema = "fnos-lxc-lab/v1"
const traceSchema = "fnos-lxc-lab/v2"
const usage = "router-lxc-acceptance [probe|runtime] --isolated-fnos-test-vm PHASE LAUNCH_SHA256 | verify LAUNCH_SHA256 MANAGER_SHA256 ROOTFS_SHA256 | verify-ovs LAUNCH_SHA256 MANAGER_SHA256 ROOTFS_SHA256 PLAN_SHA256 AUDIT_SHA256"

type pins struct{ launch, manager, rootfs string }

func digest(raw []byte) string { return fmt.Sprintf("%x", sha256.Sum256(raw)) }
func tag(run, domain, value string) string {
	return digest([]byte(run + "\x00" + domain + "\x00" + value))
}
func valid(s string, n int) bool {
	if len(s) != n {
		return false
	}
	b, err := hex.DecodeString(s)
	return err == nil && hex.EncodeToString(b) == s && strings.Trim(s, "0") != ""
}
func (p pins) valid() bool {
	return valid(p.launch, 64) && valid(p.manager, 64) && valid(p.rootfs, 64) &&
		p.launch != p.manager && p.launch != p.rootfs && p.manager != p.rootfs
}

// Open only a bounded regular file. Retain its generation, not just the path.
func private(path string, owner uint32, mode os.FileMode, limit int64) ([]byte, syscall.Stat_t, error) {
	var before, opened, after syscall.Stat_t
	bad := errors.New("unsafe_local_file")
	if syscall.Lstat(path, &before) != nil || before.Mode != syscall.S_IFREG|uint32(mode) || before.Uid != owner ||
		before.Size < 1 || before.Size > limit || before.Nlink != 1 {
		return nil, after, bad
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, after, bad
	}
	defer f.Close()
	same := func(s syscall.Stat_t) bool {
		return s.Dev == before.Dev && s.Ino == before.Ino && s.Ctim == before.Ctim && s.Mtim == before.Mtim &&
			s.Size == before.Size && s.Mode == before.Mode && s.Uid == before.Uid && s.Gid == before.Gid && s.Nlink == 1
	}
	if syscall.Fstat(int(f.Fd()), &opened) != nil || !same(opened) {
		return nil, after, bad
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(b)) != before.Size || syscall.Fstat(int(f.Fd()), &after) != nil || !same(after) ||
		syscall.Lstat(path, &after) != nil || !same(after) {
		return nil, after, bad
	}
	return b, after, nil
}

// The extra marker is test scoping, not authorization or proof of isolation.
// No optional alternate paths, sockets, executables or environment overrides.
func parsePins(line, run string, created, now int64) (pins, error) {
	fields := strings.Fields(line)
	bad := errors.New("lab_pin_invalid_or_expired")
	if len(fields) != 5 || fields[0] != markerSchema || line != strings.Join(fields, " ")+"\n" || fields[1] != run {
		return pins{}, bad
	}
	p := pins{run, fields[2], fields[3]}
	exp, err := strconv.ParseInt(fields[4], 10, 64)
	if !p.valid() || err != nil || strconv.FormatInt(exp, 10) != fields[4] || created > now ||
		created < now-3600 || exp <= now || exp > created+3600 {
		return pins{}, bad
	}
	return p, nil
}
func permitted(operator bool, uid, euid, gid, egid int) bool {
	if operator {
		return uid == 0 && euid == 0 && gid == 0 && egid == 0
	}
	return uid > 0 && uid == euid && gid > 0 && gid == egid
}
func gate(run string, operator bool) (pins, error) {
	var base, exe syscall.Stat_t
	bad := errors.New("not_an_authorized_lab_context")
	if syscall.Stat("/proc/self/exe", &exe) != nil || exe.Uid != 0 || exe.Mode&syscall.S_IFMT != syscall.S_IFREG || exe.Mode&06022 != 0 || !permitted(operator, os.Getuid(), os.Geteuid(), os.Getgid(), os.Getegid()) ||
		syscall.Lstat("/run", &base) != nil || base.Mode&syscall.S_IFMT != syscall.S_IFDIR || base.Mode&0022 != 0 || base.Uid != 0 {
		return pins{}, bad
	}
	b, st, err := private(marker, 0, 0640, 256)
	if err != nil || st.Gid == 0 || (!operator && int(st.Gid) != os.Getegid()) {
		return pins{}, bad
	}
	if !operator {
		data, e := os.ReadFile("/proc/self/status")
		if e != nil || !packageIDs(string(data), os.Geteuid(), os.Getegid()) {
			return pins{}, bad
		}
	}
	return parsePins(string(b), run, st.Ctim.Sec, time.Now().Unix())
}

// Do not accept a terminal, a pipe waiting for another line, or an
// app-controlled receipt stream in the root-only inspector.
func operatorInput(in io.Reader, owner uint32) (*bufio.Reader, error) {
	f, ok := in.(*os.File)
	var before, after syscall.Stat_t
	bad := errors.New("private_operator_input_required")
	if !ok || syscall.Fstat(int(f.Fd()), &before) != nil || before.Mode != syscall.S_IFREG|0600 || before.Uid != owner ||
		before.Nlink != 1 || before.Size < 33 || before.Size > 2081 {
		return nil, bad
	}
	data, err := io.ReadAll(io.LimitReader(f, 2082))
	if err != nil || int64(len(data)) != before.Size || syscall.Fstat(int(f.Fd()), &after) != nil || before.Ctim != after.Ctim ||
		before.Mtim != after.Mtim || before.Size != after.Size || before.Nlink != after.Nlink {
		return nil, bad
	}
	return bufio.NewReaderSize(bytes.NewReader(data), 2049), nil
}

func readRow(r *bufio.Reader, dst any) ([]byte, error) {
	b, err := r.ReadSlice('\n')
	if err != nil || len(b) > 2048 || json.Unmarshal(b, dst) != nil {
		return nil, errors.New("invalid_record")
	}
	// Canonical records reject duplicate, omitted, differently cased or extra fields.
	encoded, err := json.Marshal(dst)
	if err != nil || !bytes.Equal(append(encoded, '\n'), b) {
		return nil, errors.New("noncanonical_record")
	}
	return b, nil
}
func eof(r *bufio.Reader) bool { _, err := r.ReadByte(); return err == io.EOF }

func run(args []string, in io.Reader) (any, error) {
	if len(args) == 6 && args[0] == "verify-ovs" {
		p := pins{args[1], args[2], args[3]}
		if !p.valid() || !distinctDigests(args[1:]...) {
			return nil, errUsage
		}
		return checkOVS(in, p, args[4], args[5])
	}
	r := bufio.NewReaderSize(in, 2049)
	if len(args) == 4 && args[0] == "verify" {
		p := pins{args[1], args[2], args[3]}
		if p.valid() {
			return checkTrace(r, p)
		}
	}
	if len(args) != 4 || args[1] != "--isolated-fnos-test-vm" || !valid(args[3], 64) {
		return nil, errUsage
	}
	phase := args[2]
	_, operator := actions[phase]
	if !(args[0] == "probe" && isProbe(phase) || args[0] == "runtime" && operator) {
		return nil, errUsage
	}
	p, err := gate(args[3], operator)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	var row record
	if operator {
		r, err = operatorInput(in, 0)
		if err != nil {
			return nil, err
		}
		row, err = observe(ctx, p, phase, r, lxclocal.New().Inspect, time.Now)
	} else {
		row, err = probe(ctx, p, phase)
	}
	if err != nil {
		return nil, err
	}
	again, err := gate(args[3], operator)
	if err != nil || p != again || ctx.Err() != nil {
		return nil, errors.New("capture_expired_or_changed")
	}
	return row, nil
}

var errUsage = errors.New("usage")

func cli(args []string, in io.Reader, out, diag io.Writer) int {
	result, err := run(args, in)
	if err == errUsage {
		fmt.Fprintln(diag, usage)
		return 2
	}
	if err != nil {
		// Only internal constant reason codes reach this point.
		_ = json.NewEncoder(out).Encode(map[string]any{"status": "hold", "reason": err.Error(), "releaseAuthorized": false})
		return 3
	}
	if json.NewEncoder(out).Encode(result) != nil {
		return 3
	}
	return 0
}
func main() { os.Exit(cli(os.Args[1:], os.Stdin, os.Stdout, os.Stderr)) }
