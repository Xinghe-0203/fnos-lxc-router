package ovscontain

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"
	"math"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// A local cut is not a plan, a signed approval, nor continuous isolation.
// The checker is confined to one dedicated appliance with static L3 on a
// physically separate management interface. Its descriptors and expected
// baseline belong to the independent guardian, never a worker or an RPC.
type measurementPhase byte

const (
	measureDetached measurementPhase = iota + 1
	measureAttached
	measureWithdrawn
	measureProbe // distinct positive test only; never valid for guard.measure
)

func (p measurementPhase) joined() bool { return p == measureAttached || p == measureProbe }

const (
	measureHost = iota
	measurePeer
	measureLocal
	measureUplink
	measureDatapath
	measureManagement
)

type measurementDevice struct {
	Name, MAC  string
	Index, MTU int
	ID         node
}

// Computed and approved BEFORE birth. Does not depend on a future veth,
// its ifindex, a challenge, an operator or the pending activation record.
type measurementBase struct {
	Namespace                         node
	Local, Uplink, Master, Management measurementDevice
	MasterCarrier                     byte
	Resolver                          node
	ResolverChanged                   syscall.Timespec
	DNS, Inventory                    [32]byte
}

type measurementAnchor struct {
	measurementBase
	Peer          measurementDevice
	GuestNS, Init node
	PID           int32
	Born          uint64
	NSID, Ports   [2]uint32
	ProbeIPv4     [4]byte // only a separate, positively authorized epoch
	ProbePrefix   uint8
	Routes        [2]node
}

type measurementPins struct {
	anchor                               measurementAnchor
	original                             pins
	peer, local, uplink, master, manager *os.File
	guest, init, resolver                *os.File
	routes                               [2]*os.File
}

type measurementCut struct {
	Phase                measurementPhase
	Baseline             [32]byte
	Host, Peer, Master   measurementDevice
	HostFlags, PeerFlags uint32
}

func measureDigest(scope string, v any) [32]byte {
	body, err := json.Marshal(v)
	if err != nil {
		return [32]byte{}
	}
	return sha256.Sum256(append([]byte(scope+"\x00"), body...))
}
func (b measurementBase) digest() [32]byte { return measureDigest("fnos-guardian-management/v1", b) }
func (a measurementAnchor) devices(p plan) [6]measurementDevice {
	return [6]measurementDevice{{p.device(), p.MAC, p.Index, p.MTU, p.Device}, a.Peer, a.Local, a.Uplink, a.Master, a.Management}
}

var measureName = regexp.MustCompile("^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,14}$")

func (a measurementAnchor) valid(p plan) bool {
	if !p.valid() || a.Namespace != p.Namespace || a.GuestNS.Device != p.Namespace.Device ||
		a.PID <= 1 || a.Born == 0 || !measureSubnet(a.ProbeIPv4, a.ProbePrefix) || a.Peer.Name != "eth0" || a.Peer.Index != p.Peer || a.Master.Name != "ovs-system" ||
		a.Local.Index != p.LocalBridge || a.Uplink.Index != p.Uplink || a.MasterCarrier > 1 ||
		a.NSID[0] > math.MaxInt32 || a.NSID[1] > math.MaxInt32 || a.Ports[0] == 0 || a.Ports[1] == 0 ||
		a.ResolverChanged.Sec <= 0 || a.ResolverChanged.Nsec < 0 || a.ResolverChanged.Nsec >= 1e9 ||
		a.DNS == [32]byte{} || a.Inventory == [32]byte{} || a.digest() != p.Baseline {
		return false
	}
	ids := []node{p.Namespace, p.Socket, a.Init, a.GuestNS, a.Routes[0], a.Routes[1], a.Resolver}
	devs := a.devices(p)
	for i, d := range devs {
		hw, err := net.ParseMAC(d.MAC)
		if !measureName.MatchString(d.Name) || d.Name == "lo" || d.Index <= 1 || d.Index > math.MaxInt32 ||
			d.MTU < 1280 || d.MTU > 65535 || i <= measureUplink && d.MTU != p.MTU ||
			err != nil || len(hw) != 6 || hw.String() != d.MAC || hw[0]&1 != 0 || d.MAC == "00:00:00:00:00:00" {
			return false
		}
		for j, prev := range devs[:i] {
			if (i != measurePeer && j != measurePeer && (prev.Index == d.Index || prev.Name == d.Name)) ||
				(d.MAC == prev.MAC && !(i == measureUplink && j == measureLocal)) {
				return false
			}
		}
		ids = append(ids, d.ID)
	}
	for i, id := range ids {
		if id.Device == 0 || id.Inode == 0 || slices.Contains(ids[:i], id) {
			return false
		}
	}
	return true
}

// Strict /etc/resolv.conf profile: one protected, non-symlink, regular
// file on a local filesystem, pinned by identity, ctime and all bytes.
// A dns proxy or per-link resolver still needs external policy evidence.
func (m *measurementPins) dns() [32]byte {
	var none [32]byte
	a := m.anchor
	f := m.resolver
	check := func() bool {
		if f == nil {
			return false
		}
		st, e := f.Stat()
		at, err := os.Lstat("/etc/resolv.conf")
		if e != nil || err != nil || !os.SameFile(st, at) || !st.Mode().IsRegular() || st.Mode().Perm()&0022 != 0 ||
			st.Size() < 1 || st.Size() > 16384 {
			return false
		}
		raw := st.Sys().(*syscall.Stat_t)
		if raw.Uid != 0 || raw.Nlink != 1 || a.Resolver != (node{uint64(raw.Dev), raw.Ino}) || raw.Ctim != a.ResolverChanged {
			return false
		}
		for _, fs := range []uint32{0xef53, 0x58465342, 0x9123683e} { // ext, XFS, btrfs
			if hold(f, a.Resolver, syscall.S_IFREG, fs, func(fd int) bool {
				flags, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_GETFL, 0)
				return errno == 0 && flags&syscall.O_ACCMODE == syscall.O_RDONLY
			}) {
				return true
			}
		}
		return false
	}
	if !check() {
		return none
	}
	var buf [16385]byte
	n, err := f.ReadAt(buf[:], 0)
	if err != io.EOF || n < 1 || n >= len(buf) || !check() {
		return none
	}
	return sha256.Sum256(buf[:n])
}

// Kernel-owned net/dev is read relative to the pinned guest init procfs
// directory. A full two-link inventory excludes a second NIC in this
// profile, not services, other namespaces, or another forwarding agent.
func measureGuest(text string) bool {
	lines := strings.Split(text, "\n")
	if len(lines) != 5 || lines[4] != "" || strings.Join(strings.Fields(lines[0]), " ") != "Inter-| Receive | Transmit" ||
		strings.Join(strings.Fields(lines[1]), " ") != "face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed" {
		return false
	}
	names := map[string]bool{"lo": true, "eth0": true}
	for _, line := range lines[2:4] {
		name, counters, ok := strings.Cut(strings.TrimSpace(line), ":")
		parts := strings.Fields(counters)
		if !ok || !names[name] || len(parts) != 16 {
			return false
		}
		delete(names, name)
		for _, counter := range parts {
			if _, err := strconv.ParseUint(counter, 10, 64); err != nil {
				return false
			}
		}
	}
	return true
}

func measureProc(dir int, key string) string {
	if key != "stat" && key != "status" && key != "net/dev" {
		return ""
	}
	fd, err := syscall.Openat(dir, key, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return ""
	}
	f := os.NewFile(uintptr(fd), key)
	defer f.Close()
	var st syscall.Stat_t
	var fs syscall.Statfs_t
	if syscall.Fstat(fd, &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG ||
		syscall.Fstatfs(fd, &fs) != nil || uint32(fs.Type) != 0x9fa0 {
		return ""
	}
	raw, err := io.ReadAll(io.LimitReader(f, 65537))
	if err != nil || len(raw) > 65536 {
		return ""
	}
	return string(raw)
}

func measureInit(text, pid string) bool {
	init, locked := false, false
	if !strings.HasSuffix(text, "\n") {
		return false
	}
	for line := range strings.SplitSeq(text, "\n") {
		parts := strings.Fields(line)
		if len(parts) == 0 {
			continue
		}
		switch parts[0] {
		case "NSpid:":
			if init || len(parts) != 3 || parts[1] != pid || parts[2] != "1" {
				return false
			}
			init = true
		case "NoNewPrivs:":
			if locked || len(parts) != 2 || parts[1] != "1" {
				return false
			}
			locked = true
		}
	}
	return init && locked
}

func (a measurementAnchor) current(p plan, dir int) bool {
	pid := strconv.Itoa(int(a.PID))
	proc := "/proc/" + pid
	stat := measureProc(dir, "stat")
	end := strings.LastIndex(stat, ") ")
	if !strings.HasPrefix(stat, pid+" (") || end < 0 {
		return false
	}
	fields := strings.Fields(stat[end+2:])
	return len(fields) >= 20 && fields[19] == strconv.FormatUint(a.Born, 10) && (fields[0] == "R" || fields[0] == "S") &&
		a.Init.at(proc) && a.GuestNS.at(proc+"/ns/net") && p.Namespace.at("/proc/1/ns/net") &&
		p.Namespace.at("/proc/thread-self/ns/net") && measureInit(measureProc(dir, "status"), pid) && measureGuest(measureProc(dir, "net/dev"))
}

func measureMaster(dir int, id node) bool {
	// ENOENT while opening the final component without following it
	// distinguishes absence from a dangling master symlink.
	if id == (node{}) {
		n, err := syscall.Openat(dir, "master", syscall.O_NOFOLLOW|syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
		if err == nil {
			_ = syscall.Close(n)
		}
		return err == syscall.ENOENT
	}
	fd, err := syscall.Openat(dir, "master", syscall.O_DIRECTORY|syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return false
	}
	defer syscall.Close(fd)
	var st syscall.Stat_t
	return syscall.Fstat(fd, &st) == nil && id == (node{uint64(st.Dev), st.Ino})
}

func (d measurementDevice) sysfs(dir, role int, p plan, a measurementAnchor, phase measurementPhase) (uint32, bool) {
	if role != measurePeer {
		path, err := filepath.EvalSymlinks("/sys/class/net/" + d.Name)
		if err != nil || !d.ID.at(path) {
			return 0, false
		}
		if role == measureManagement || role == measureUplink {
			parent, e := filepath.EvalSymlinks(path + "/device")
			if e != nil || !strings.HasPrefix(parent, "/sys/devices/") || strings.HasPrefix(parent, "/sys/devices/virtual/") ||
				path != parent+"/net/"+d.Name {
				return 0, false
			}
		} else if path != "/sys/devices/virtual/net/"+d.Name {
			return 0, false
		}
	}
	var master node
	if role == measureUplink || role == measureHost && phase.joined() {
		master = a.Master.ID
	}
	flags := uint32(0x1002)
	if master != (node{}) || role == measureLocal || role == measureDatapath {
		flags |= syscall.IFF_PROMISC
	}
	state := "down\n"
	if role != measureDatapath && (role >= measureLocal || phase == measureProbe) {
		state = "up\n"
		flags |= syscall.IFF_UP
		if leaf(dir, "carrier") != "1\n" {
			return 0, false
		}
	}
	link := d.Index
	if role == measureHost {
		link = p.Peer
	}
	if role == measurePeer {
		link = p.Index
	}
	index := strconv.Itoa(d.Index) + "\n"
	return flags, measureMaster(dir, master) &&
		leaf(dir, "flags") == "0x"+strconv.FormatUint(uint64(flags), 16)+"\n" &&
		leaf(dir, "type") == "1\n" && leaf(dir, "ifindex") == index && leaf(dir, "iflink") == strconv.Itoa(link)+"\n" &&
		leaf(dir, "address") == d.MAC+"\n" && leaf(dir, "mtu") == strconv.Itoa(d.MTU)+"\n" &&
		leaf(dir, "operstate") == state && leaf(dir, "uevent") == "INTERFACE="+d.Name+"\nIFINDEX="+index
}

func (m *measurementPins) read(ctx context.Context, p plan, phase measurementPhase) (measurementCut, error) {
	var none measurementCut
	if m == nil || ctx == nil || ctx.Err() != nil || phase < measureDetached || phase > measureProbe ||
		!m.anchor.valid(p) || !time.Now().Before(p.Until) || os.Getuid() != 0 || os.Geteuid() != 0 {
		return none, errUnwitnessed
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	ctx, cancel := context.WithDeadline(ctx, minTime(time.Now().Add(2*time.Second), p.Until))
	defer cancel()
	a := m.anchor
	// The raw fd numbers are used strictly within the nested Control
	// lifetime, even if our supervisor concurrently closes an original.
	type ref struct {
		f        *os.File
		id       node
		kind, fs uint32
	}
	refs := []ref{
		{m.original.namespace, p.Namespace, syscall.S_IFREG, 0x6e736673}, {m.guest, a.GuestNS, syscall.S_IFREG, 0x6e736673},
		{m.routes[0], a.Routes[0], syscall.S_IFSOCK, 0x534f434b}, {m.routes[1], a.Routes[1], syscall.S_IFSOCK, 0x534f434b},
		{m.init, a.Init, syscall.S_IFDIR, 0x9fa0},
	}
	devs := a.devices(p)
	for i, file := range []*os.File{m.original.device, m.peer, m.local, m.uplink, m.master, m.manager} {
		refs = append(refs, ref{file, devs[i].ID, syscall.S_IFDIR, 0x62656572})
	}
	fds := make([]int, len(refs))
	var result measurementCut
	var lock func(int) bool
	lock = func(i int) bool {
		if ctx.Err() != nil {
			return false
		}
		if i == len(refs) {
			var ok bool
			result, ok = m.observe(ctx, p, phase, fds)
			return ok
		}
		v := refs[i]
		return hold(v.f, v.id, v.kind, v.fs, func(fd int) bool { fds[i] = fd; return lock(i + 1) })
	}
	if !lock(0) || ctx.Err() != nil || !time.Now().Before(p.Until) {
		return none, errUnwitnessed
	}
	return result, nil
}

func (m *measurementPins) observe(ctx context.Context, p plan, phase measurementPhase, fds []int) (measurementCut, bool) {
	var none measurementCut
	a := m.anchor
	devs := a.devices(p)
	cut := measurementCut{Phase: phase, Host: devs[0], Peer: devs[1]}
	if phase.joined() {
		cut.Master = a.Master
	}
	seq := measurementSequence()
	if seq == 0 {
		return none, false
	}
	var r [2]measurementRoute
	buf := make([]byte, 65536)
	for i, ns := range []node{p.Namespace, a.GuestNS} {
		r[i] = measurementRoute{fds[2+i], fds[1-i], a.Ports[i], seq, ns, buf}
	}
	for pass := 0; pass < 2; pass++ {
		if ctx.Err() != nil || !a.current(p, fds[4]) {
			return none, false
		}
		for i, d := range devs {
			flags, ok := d.sysfs(fds[5+i], i, p, a, phase)
			if !ok {
				return none, false
			}
			if i == measureHost {
				cut.HostFlags = flags
			}
			if i == measurePeer {
				cut.PeerFlags = flags
			}
		}
		for i := range r {
			if !r[i].receive(ctx, measurementQuery{kind: measureGetNSID}, func(b []byte) bool { return measureMapping(b, a.NSID[i]) }) {
				return none, false
			}
		}
		for i, d := range devs {
			side := 0
			if i == measurePeer {
				side = 1
			}
			if !r[side].receive(ctx, measurementQuery{kind: syscall.RTM_GETLINK, index: d.Index}, func(b []byte) bool {
				return d.link(b, i, a, p, phase)
			}) {
				return none, false
			}
		}
		for i := range r {
			if !r[i].receive(ctx, measurementQuery{kind: syscall.RTM_GETQDISC}, measureQueue) {
				return none, false
			}
		}
		if !measureGuestAddresses(ctx, p.Peer, a.ProbeIPv4, a.ProbePrefix, phase, r[1].receive) {
			return none, false
		}
		current := a.measurementBase
		var ok bool
		current.Inventory, ok = measureInventory(ctx, a.Management.Index, r[0].receive)
		if !ok || ctx.Err() != nil {
			return none, false
		}
		current.DNS = m.dns()
		if current != a.measurementBase || !a.current(p, fds[4]) || ctx.Err() != nil {
			return none, false
		}
		cut.Baseline = current.digest()
	}
	return cut, cut.Baseline == p.Baseline
}
