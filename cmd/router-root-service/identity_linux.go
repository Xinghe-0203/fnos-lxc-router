package main

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"fnos-router/internal/lxcreview"
)

// Only a protected root launcher supplies these values after starting the
// package-account manager. In particular none are read from a request, a
// package-controlled executable path, an environment variable or a pidfile.
type enrollment struct {
	peer   syscall.Ucred
	digest [32]byte
}

func parse(args []string) (enrollment, bool) {
	var e enrollment
	if len(args) != 5 || args[0] != "serve" || len(args[4]) != 64 {
		return e, false
	}
	var values [3]uint32
	for i, arg := range args[1:4] {
		v, err := strconv.ParseUint(arg, 10, 32)
		if err != nil || v == 0 || v == 1<<32-1 || strconv.FormatUint(v, 10) != arg {
			return enrollment{}, false
		}
		values[i] = uint32(v)
	}
	e.peer = syscall.Ucred{Uid: values[0], Gid: values[1], Pid: int32(values[2])}
	_, err := hex.Decode(e.digest[:], []byte(args[4]))
	if e.peer.Pid <= 1 || err != nil || e.digest == [32]byte{} || hex.EncodeToString(e.digest[:]) != args[4] {
		return enrollment{}, false
	}
	return e, true
}

// All procfs names below are fixed except for the independently enrolled PID.
func record(name string) string {
	f, err := os.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return ""
	}
	defer f.Close()
	const max = 65536
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil || len(b) > max {
		return ""
	}
	return string(b)
}

func born(stat string, pid int32) uint64 {
	i := strings.LastIndexByte(stat, ')')
	if pid <= 1 || i < 0 || !strings.HasPrefix(stat, strconv.Itoa(int(pid))+" (") {
		return 0
	}
	fields := strings.Fields(stat[i+1:])
	if len(fields) < 20 || fields[0] == "Z" || fields[0] == "X" {
		return 0
	}
	start, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil {
		return 0
	}
	return start
}

func hostNamespaces(proc string) bool {
	for _, ns := range [...]string{"user", "mnt", "pid", "net"} {
		a, e := os.Stat("/proc/1/ns/" + ns)
		b, f := os.Stat(proc + "/ns/" + ns)
		if e != nil || f != nil || !os.SameFile(a, b) {
			return false
		}
	}
	return true
}

func rootProcess() bool {
	if os.Getuid() != 0 || os.Geteuid() != 0 || os.Getgid() != 0 || os.Getegid() != 0 {
		return false
	}
	var fs syscall.Statfs_t
	if syscall.Statfs("/proc/self", &fs) != nil || fs.Type != 0x9fa0 ||
		!lxcreview.RootAccount(record("/proc/self/status")) || !hostNamespaces("/proc/self") {
		return false
	}
	for _, leaf := range [...]string{"uid_map", "gid_map"} {
		if strings.Join(strings.Fields(record("/proc/self/"+leaf)), " ") != "0 0 4294967295" {
			return false
		}
	}
	path, err := os.Readlink("/proc/self/exe")
	if err != nil || filepath.Base(path) != "router-root-service" || !protectedPath(filepath.Dir(path)) {
		return false
	}
	var st, proc syscall.Stat_t
	return syscall.Lstat(path, &st) == nil && program(st) && st.Gid == 0 && st.Nlink == 1 &&
		syscall.Stat("/proc/self/exe", &proc) == nil && stamp(st) == stamp(proc)
}

type image struct {
	dev, ino uint64
	ctime    syscall.Timespec
}

func stamp(st syscall.Stat_t) image {
	return image{uint64(st.Dev), st.Ino, st.Ctim}
}

type manager struct {
	enrollment
	start  uint64
	binary image
}

func (e enrollment) proc() string {
	return "/proc/" + strconv.Itoa(int(e.peer.Pid))
}

func (e enrollment) permits(st syscall.Stat_t) bool {
	// fnOS mounts application volumes with an ACL mask that surfaces as a
	// group-write bit (commonly 0775) even for root-owned package files.
	// Reject special bits and world-writable files; exact content is pinned
	// by the SHA-256 check in enroll() and rechecked for the live process.
	return st.Mode&syscall.S_IFMT == syscall.S_IFREG && st.Mode&07002 == 0 &&
		st.Mode&0111 != 0 && (st.Uid == 0 || st.Uid == e.peer.Uid) &&
		st.Size > 0 && st.Size <= 128<<20 && st.Nlink == 1 && st.Ino != 0
}

// The manager is already executing. Hash via the kernel image handle once,
// then revalidate the same device/inode/ctime, process birth and credentials
// before answering. Never open a path read out of a process's argv or exe.
func (e enrollment) enroll() (manager, bool) {
	m := manager{enrollment: e, start: born(record(e.proc()+"/stat"), e.peer.Pid)}
	if m.start == 0 {
		return manager{}, false
	}
	f, err := os.Open(e.proc() + "/exe")
	if err != nil {
		return manager{}, false
	}
	defer f.Close()
	var st syscall.Stat_t
	if syscall.Fstat(int(f.Fd()), &st) != nil || !e.permits(st) {
		return manager{}, false
	}
	m.binary = stamp(st)
	if !m.current() {
		return manager{}, false
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, st.Size+1))
	if err != nil || n != st.Size || [32]byte(h.Sum(nil)) != e.digest || !m.current() {
		return manager{}, false
	}
	return m, true
}

// Require the stricter manual launch profile, not just a currently harmless
// effective UID. A package account started outside setpriv, with retained
// capabilities or with supplementary groups, is not the enrolled manager.
func manualAccount(status string, uid, gid uint32) bool {
	if lxcreview.PackageAccount(status, uid, gid) != lxcreview.ReviewAccount {
		return false
	}
	want := map[string]string{
		"CapBnd": "0000000000000000", "CapInh": "0000000000000000",
		"NoNewPrivs": "1", "Groups": "",
	}
	for _, line := range strings.Split(status, "\n") {
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		switch key {
		case "CapBnd", "CapInh", "NoNewPrivs", "Groups":
			if expected, found := want[key]; !found || strings.TrimSpace(value) != expected {
				return false
			}
			delete(want, key)
		}
	}
	return len(want) == 0
}

func (m manager) current() bool {
	p := m.proc()
	if m.start == 0 || born(record(p+"/stat"), m.peer.Pid) != m.start ||
		!manualAccount(record(p+"/status"), m.peer.Uid, m.peer.Gid) ||
		!hostNamespaces(p) {
		return false
	}
	path, err := os.Readlink(p + "/exe")
	var st syscall.Stat_t
	return err == nil && filepath.IsAbs(path) && strings.HasSuffix(path, "/server/router-manager") &&
		syscall.Stat(p+"/exe", &st) == nil && m.permits(st) && stamp(st) == m.binary &&
		born(record(p+"/stat"), m.peer.Pid) == m.start
}
