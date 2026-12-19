package lxclocal

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

func trustedDir(path string) bool {
	for {
		info, err := os.Lstat(path)
		if err != nil || !info.IsDir() || info.Mode()&0022 != 0 || info.Sys().(*syscall.Stat_t).Uid != 0 {
			return false
		}
		if path == "/" {
			return true
		}
		parent := filepath.Dir(path)
		if parent == path {
			return false
		}
		path = parent
	}
}
func trustedProgram(path string) bool {
	if !trustedDir(filepath.Dir(path)) {
		return false
	}
	info, err := os.Lstat(path)
	return err == nil && info.Mode().IsRegular() && info.Mode()&(os.ModeSetuid|os.ModeSetgid|0022) == 0 &&
		info.Mode()&0100 != 0 && info.Sys().(*syscall.Stat_t).Uid == 0
}

func (systemHost) trusted(root string) error {
	if root != base {
		return ErrUnavailable
	}
	return trustedStorageFS(root)
}

func trustedStorageFS(root string) error {
	var fs syscall.Statfs_t
	if os.Getuid() != 0 || os.Geteuid() != 0 || !trustedDir(root) || syscall.Statfs(root, &fs) != nil {
		return ErrUnavailable
	}
	for _, v := range []string{"uid_map", "gid_map"} {
		raw, ok := readBounded("/proc/self/"+v, 4096)
		if !ok || strings.Join(strings.Fields(raw), " ") != "0 0 4294967295" {
			return ErrUnavailable
		}
	}
	switch uint32(fs.Type) {
	case 0xef53, 0x9123683e, 0x58465342:
		return nil
	} // ext, btrfs, XFS only
	return ErrUnavailable
}
func (systemHost) guestOwner(f os.FileInfo) Mapping {
	st := f.Sys().(*syscall.Stat_t)
	return Mapping{st.Uid, st.Gid}
}
func readBounded(path string, limit int64) (string, bool) {
	f, err := openRaw(path)
	if err != nil {
		return "", false
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	return string(b), err == nil && int64(len(b)) <= limit
}
func (systemHost) unmounted(path string) error {
	text, ok := readBounded("/proc/self/mountinfo", 8<<20)
	if !ok || !clearOfMounts(text, path) {
		return ErrOwnership
	}
	return nil
}
func clearOfMounts(text, path string) bool {
	if text == "" || !strings.HasSuffix(text, "\n") || !filepath.IsAbs(path) {
		return false
	}
	decode := strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, "\\")
	for _, line := range strings.Split(strings.TrimSuffix(text, "\n"), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 10 || !strings.Contains(line, " - ") {
			return false
		}
		mount := decode.Replace(fields[4])
		source := decode.Replace(fields[3])
		if !filepath.IsAbs(mount) || !filepath.IsAbs(source) {
			return false
		}
		for _, v := range []string{mount, source} {
			if v == path || strings.HasPrefix(v, path+"/") {
				return false
			}
		}
	}
	return true
}

func readTrustedText(path string) (string, bool) {
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || st.Mode()&0022 != 0 || st.Sys().(*syscall.Stat_t).Uid != 0 || !trustedDir(filepath.Dir(path)) {
		return "", false
	}
	return readBounded(path, 2<<20)
}

// Require an exact, exclusive 65,536-ID delegation, never an implicit root
// mapping or a borrowed portion of another account's delegated range.
func assigned(text string, base uint32) bool {
	found := false
	for _, line := range strings.Split(text, "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		p := strings.Split(line, ":")
		if len(p) != 3 || p[0] == "" {
			return false
		}
		start, e1 := strconv.ParseUint(p[1], 10, 32)
		count, e2 := strconv.ParseUint(p[2], 10, 32)
		if e1 != nil || e2 != nil || count == 0 || start+count > 1<<32 {
			return false
		}
		if start >= uint64(base)+65536 || start+count <= uint64(base) {
			continue
		}
		if found || start != uint64(base) || count != 65536 || (p[0] != "root" && p[0] != "0") {
			return false
		}
		found = true
	}
	return found
}
func accountsClear(text string, base uint32, field int) bool {
	if text == "" {
		return false
	}
	for _, line := range strings.Split(text, "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		p := strings.Split(line, ":")
		if len(p) < 4 {
			return false
		}
		id, err := strconv.ParseUint(p[field], 10, 32)
		if err != nil || (id >= uint64(base) && id < uint64(base)+65536) {
			return false
		}
	}
	return true
}
func (systemHost) ready(ctx context.Context, action string, m Mapping) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if !m.valid() {
		return ErrOwnership
	}
	for _, r := range []struct {
		sub, local string
		base       uint32
	}{{"/etc/subuid", "/etc/passwd", m.UIDBase}, {"/etc/subgid", "/etc/group", m.GIDBase}} {
		sub, ok := readTrustedText(r.sub)
		if !ok || !assigned(sub, r.base) {
			return ErrOwnership
		}
		local, ok := readTrustedText(r.local)
		if !ok || !accountsClear(local, r.base, 2) || (r.local == "/etc/passwd" && !accountsClear(local, m.GIDBase, 3)) {
			return ErrOwnership
		}
	}
	if action == "prepare" {
		return nil
	}
	tools := []string{"lxc-info"}
	switch action {
	case "create":
		tools = append(tools, "lxc-create")
	case "start":
		tools = append(tools, "lxc-start", "lxc-stop")
	case "stop":
		tools = append(tools, "lxc-stop")
	case "status":
	default:
		return ErrInvalid
	}
	for _, name := range tools {
		if !trustedProgram("/usr/bin/" + name) {
			return ErrUnavailable
		}
	}
	if action == "start" {
		if !trustedProgram("/usr/sbin/apparmor_parser") {
			return ErrUnavailable
		}
		aa, ok := readBounded("/sys/module/apparmor/parameters/enabled", 16)
		if !ok || strings.TrimSpace(aa) != "Y" {
			return ErrUnavailable
		}
		ctrl, ok := readBounded("/sys/fs/cgroup/cgroup.controllers", 4096)
		if !ok {
			return ErrUnavailable
		}
		set := " " + strings.Join(strings.Fields(ctrl), " ") + " "
		for _, s := range []string{"cpu", "pids", "memory"} {
			if !strings.Contains(set, " "+s+" ") {
				return ErrUnavailable
			}
		}
	}
	return nil
}

func exactMap(text string, base uint32) bool {
	p := strings.Fields(text)
	return len(p) == 3 && p[0] == "0" && p[1] == strconv.FormatUint(uint64(base), 10) && p[2] == "65536"
}
func onlyLoopback(text string) bool {
	lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	if len(lines) != 3 || !strings.Contains(lines[0], "Inter-") || !strings.Contains(lines[1], "face") {
		return false
	}
	p := strings.Fields(lines[2])
	if len(p) != 17 || p[0] != "lo:" {
		return false
	}
	for _, v := range p[1:] {
		if _, err := strconv.ParseUint(v, 10, 64); err != nil {
			return false
		}
	}
	return true
}
func processStart(text string, pid int) string {
	at := strings.LastIndex(text, ") ")
	if at < 0 || !strings.HasPrefix(text, strconv.Itoa(pid)+" (") {
		return ""
	}
	p := strings.Fields(text[at+2:])
	if len(p) < 20 || (p[0] != "R" && p[0] != "S" && p[0] != "D") {
		return ""
	}
	n, err := strconv.ParseUint(p[19], 10, 64)
	if err != nil || n == 0 {
		return ""
	}
	return p[19]
}
func securedInit(status string, pid int) bool {
	init, noPriv := false, false
	for _, line := range strings.Split(status, "\n") {
		p := strings.Fields(line)
		if len(p) == 0 {
			continue
		}
		switch p[0] {
		case "NSpid:":
			init = len(p) >= 3 && p[1] == strconv.Itoa(pid) && p[len(p)-1] == "1"
		case "NoNewPrivs:":
			noPriv = len(p) == 2 && p[1] == "1"
		}
	}
	return init && noPriv
}

func (systemHost) process(ctx context.Context, pid int, r record) ([32]byte, error) {
	var empty [32]byte
	where := "/proc/" + strconv.Itoa(pid)
	read := func(s string) string {
		v, ok := readBounded(where+"/"+s, 65536)
		if !ok {
			return ""
		}
		return v
	}
	born := processStart(read("stat"), pid)
	boot, ok := readBounded("/proc/sys/kernel/random/boot_id", 64)
	if !ok || born == "" || !validHex(strings.ReplaceAll(strings.TrimSpace(boot), "-", ""), 32) {
		return empty, ErrOwnership
	}
	root, err := os.Stat(where + "/root")
	if err != nil || node(root) != r.Source.Root || !exactMap(read("uid_map"), r.Source.Mapping.UIDBase) ||
		!exactMap(read("gid_map"), r.Source.Mapping.GIDBase) || !securedInit(read("status"), pid) || !onlyLoopback(read("net/dev")) {
		return empty, ErrOwnership
	}
	label, ok := readBounded(where+"/attr/current", 256)
	if !ok || !boundedGroup(read("cgroup"), "/sys/fs/cgroup") {
		return empty, ErrOwnership
	}
	var ns []inode
	for _, name := range []string{"user", "net", "pid", "mnt", "uts", "ipc"} {
		self, err := os.Stat("/proc/self/ns/" + name)
		if err != nil {
			return empty, ErrOwnership
		}
		guest, err := os.Stat(where + "/ns/" + name)
		if err != nil || os.SameFile(self, guest) {
			return empty, ErrOwnership
		}
		ns = append(ns, node(guest))
	}
	if ctx.Err() != nil || processStart(read("stat"), pid) != born {
		return empty, ErrChanged
	}
	return (initBinding{boot, born, label, pid, ns}).token(r.ID)
}

type initBinding struct {
	Boot, Born, Profile string
	PID                 int
	Namespaces          []inode
}

// liblxc v6.0.6 src/lxc/lsm/apparmor.c: apparmor_profile_full,
// apparmor_namespace and apparmor_prepare. The fixed 73-byte profile is
// below the shortening threshold. Only the namespace replaces '/' with '-'.
// Linux v6.12 security/apparmor/{policy,label}.c: aa_fqlookupn_profile
// resolves an empty child profile to its namespace default. label_modename
// skips that default, not the host profile. Require exact host enforcement
// in both forms and bind the complete stack to the saved process identity.
func (v initBinding) token(id string) ([32]byte, error) {
	if !validHex(id, 32) {
		return [32]byte{}, ErrOwnership
	}
	v.Profile = strings.TrimSuffix(v.Profile, "\n")
	parent := "lxc-" + id + "_<" + base + "/instances>"
	child := strings.ReplaceAll(parent, "/", "-")
	if v.Profile != parent+" (enforce)" && v.Profile != parent+"//&:"+child+":unconfined (enforce)" {
		return [32]byte{}, ErrOwnership
	}
	return hash(v), nil
}

// A dropped monitor socket can look STOPPED. Require independent proof the
// previously pinned init process disappeared, not merely two empty PID lines.
func (systemHost) gone(pid int) bool {
	if pid <= 1 {
		return false
	}
	if _, ok := readBounded("/proc/self/stat", 65536); !ok {
		return false
	}
	_, err := os.Lstat("/proc/" + strconv.Itoa(pid))
	return os.IsNotExist(err)
}

// Read all three controller values from the observed init's unified leaf.
// Reject alternate cgroup layouts rather than assuming config lines took effect.
func boundedGroup(entry, root string) bool {
	path, ok := strings.CutPrefix(strings.TrimSuffix(entry, "\n"), "0::")
	if !ok || len(path) < 2 || !filepath.IsAbs(path) || filepath.Clean(path) != path || strings.ContainsAny(path, "\r\n\x00") {
		return false
	}
	cg, err := os.OpenRoot(root)
	if err != nil {
		return false
	}
	defer cg.Close()
	for _, check := range []struct{ name, value string }{{"memory.max", "536870912"}, {"pids.max", "256"}, {"cpu.max", "100000 100000"}} {
		f, err := cg.Open(filepath.Join(path[1:], check.name))
		if err != nil {
			return false
		}
		data, err := io.ReadAll(io.LimitReader(f, 128))
		f.Close()
		if err != nil || len(data) >= 128 || strings.TrimSpace(string(data)) != check.value {
			return false
		}
	}
	return true
}
