package lxcnic

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"io"
	"os"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"fnos-router/internal/guest"
	"fnos-router/internal/lxcprobe"
)

// These pins belong to a separate native owner of an ALREADY isolated
// pair. The owner must hold them continuously from creation; this code
// cannot adopt a pair by name, open a guest-supplied path, change a process's
// namespaces, or authorize an attach. It must never run under the ordinary
// stopped/disk-only lease. No runtime or panel supplies this owner today.
type vethOwner struct {
	Target                cycleTarget
	Epoch, InitGeneration [32]byte
	PID                   int32
	Born                  uint64
}

type vethEndFiles struct {
	namespace *os.File // nsfs opened by the owner in the original generation
	device    *os.File // open sysfs netdev directory, NOT a path or ifindex
	route     *os.File // dedicated bound NETLINK_ROUTE socket in this namespace
}

type nativeVethFiles struct {
	bound      vethGeneration                           // independently pinned at creation, never learned from a preflight
	current    func(context.Context) (vethOwner, error) // verify the exclusive owner under lock
	init, root *os.File                                 // held /proc/<init> and the owner's exact prepared root
	ends       [2]vethEndFiles                          // host, guest
}

func (k cycleLink) vethEnds() [2]vethExpected {
	return [2]vethExpected{
		{k.HostName, k.HostMAC, k.HostIndex, k.HostIfLink, k.MTU, k.HostNS},
		{k.PeerName, k.PeerMAC, k.PeerIndex, k.PeerIfLink, k.MTU, k.PeerNS},
	}
}

type vethNode struct{ Dev, Ino uint64 }

func (n vethNode) valid() bool { return n.Dev != 0 && n.Ino != 0 }

func (n vethNode) same(path string) bool {
	st, err := os.Stat(path)
	if err != nil || !n.valid() {
		return false
	}
	s := st.Sys().(*syscall.Stat_t)
	return n == (vethNode{uint64(s.Dev), s.Ino})
}

func vethHeld(f *os.File, mode os.FileMode, magic uint32) (node vethNode) {
	if !vethControl(f, func(fd uintptr) bool {
		var fs syscall.Statfs_t
		var st syscall.Stat_t
		if syscall.Fstat(int(fd), &st) != nil ||
			(magic != 0 && (syscall.Fstatfs(int(fd), &fs) != nil || uint32(fs.Type) != magic)) {
			return false
		}
		node = vethNode{uint64(st.Dev), st.Ino}
		return true
	}) {
		return vethNode{}
	}
	st, err := f.Stat()
	if err != nil || st.Mode().Type() != mode {
		return vethNode{}
	}
	return node
}

// Read a fixed kernel leaf relative to the original object. A recreated
// interface at the same path does not restore a removed kernfs directory.
func vethLeaf(dir *os.File, name string, limit int64) string {
	var value string
	vethControl(dir, func(parent uintptr) bool {
		fd, err := syscall.Openat(int(parent), name, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if err != nil {
			return false
		}
		f := os.NewFile(uintptr(fd), name)
		defer f.Close()
		st, err := f.Stat()
		if err != nil || !st.Mode().IsRegular() {
			return false
		}
		b, err := io.ReadAll(io.LimitReader(f, limit+1))
		if err != nil || int64(len(b)) > limit {
			return false
		}
		value = string(b)
		return true
	})
	return value
}

func (e vethExpected) inSysfs(dir *os.File) bool {
	return vethLeaf(dir, "ifindex", 32) == strconv.Itoa(e.index)+"\n" &&
		vethLeaf(dir, "iflink", 32) == strconv.Itoa(e.link)+"\n" &&
		vethLeaf(dir, "address", 32) == e.mac+"\n" &&
		vethLeaf(dir, "mtu", 32) == strconv.Itoa(e.mtu)+"\n" &&
		vethLeaf(dir, "type", 32) == "1\n" && vethLeaf(dir, "operstate", 32) == "down\n" &&
		vethLeaf(dir, "uevent", 512) == "INTERFACE="+e.name+"\nIFINDEX="+strconv.Itoa(e.index)+"\n"
}

// The native no-NIC check still requires only loopback. In this separate
// pre-insertion state an additional bridge, VLAN or other guest NIC is not
// part of the narrow profile, even when down.
func vethGuestInventory(text string) bool {
	lines := strings.Split(text, "\n")
	if len(lines) != 5 || lines[4] != "" ||
		strings.Join(strings.Fields(lines[0]), " ") != "Inter-| Receive | Transmit" ||
		strings.Join(strings.Fields(lines[1]), " ") != "face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed" {
		return false
	}
	names := map[string]bool{"lo": true, "eth0": true}
	for _, line := range lines[2:4] {
		name, rest, ok := strings.Cut(strings.TrimSpace(line), ":")
		cols := strings.Fields(rest)
		if !ok || len(cols) != 16 || !names[name] {
			return false
		}
		delete(names, name)
		for _, n := range cols {
			if _, err := strconv.ParseUint(n, 10, 64); err != nil {
				return false
			}
		}
	}
	return true
}

// A child process sharing all of init's other namespaces is not init.
// Require one direct guest PID namespace and the native no-new-privileges
// policy; the owner still independently checks ID maps, LSM and cgroups.
func vethInitStatus(text string, pid int32) bool {
	if pid <= 1 || !strings.HasSuffix(text, "\n") {
		return false
	}
	init, restricted := false, false
	for line := range strings.SplitSeq(text, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		switch fields[0] {
		case "NSpid:":
			if init || len(fields) != 3 || fields[1] != strconv.Itoa(int(pid)) || fields[2] != "1" {
				return false
			}
			init = true
		case "NoNewPrivs:":
			if restricted || len(fields) != 2 || fields[1] != "1" {
				return false
			}
			restricted = true
		}
	}
	return init && restricted
}

type vethEndNodes struct{ NS, Device, Route vethNode }
type vethGeneration struct {
	Owner      vethOwner
	Init, Root vethNode
	Ends       [2]vethEndNodes
}

func (g vethGeneration) valid(t cycleTarget, epoch [32]byte) bool {
	o := g.Owner
	if o.Target != t || o.PID <= 1 || o.PID == t.Link.Switch.PID || o.Born == 0 ||
		o.Epoch != epoch || epoch == [32]byte{} || o.InitGeneration == [32]byte{} ||
		!g.Init.valid() || !g.Root.valid() || g.Init == g.Root {
		return false
	}
	a, b := g.Ends[0], g.Ends[1]
	for i, e := range t.Link.vethEnds() {
		n := g.Ends[i]
		if !n.NS.valid() || !n.Device.valid() || !n.Route.valid() || n.NS.Ino != e.ns {
			return false
		}
	}
	return a.NS.Dev == b.NS.Dev && a.Device != b.Device && a.Route != b.Route
}

func (f nativeVethFiles) generation(ctx context.Context) (vethGeneration, error) {
	var none vethGeneration
	if ctx == nil || ctx.Err() != nil || f.current == nil || os.Getuid() != 0 || os.Geteuid() != 0 {
		return none, ErrActivationTopology
	}
	o, err := f.current(ctx)
	if err != nil || ctx.Err() != nil || o != f.bound.Owner || !o.Target.valid() || o.PID <= 1 || o.Born == 0 {
		return none, ErrActivationTopology
	}
	g := vethGeneration{Owner: o, Init: vethHeld(f.init, os.ModeDir, 0x9fa0), Root: vethHeld(f.root, os.ModeDir, 0)}
	hostRoot, err := os.Stat("/")
	if err != nil || !g.Root.valid() {
		return none, ErrActivationTopology
	}
	stat := hostRoot.Sys().(*syscall.Stat_t)
	if g.Root == (vethNode{uint64(stat.Dev), stat.Ino}) {
		return none, ErrActivationTopology
	}
	proc := "/proc/" + strconv.Itoa(int(o.PID))
	current := func() bool {
		return ctx.Err() == nil && g.Init.same(proc) && g.Root.same(proc+"/root") &&
			switchStart(o.PID, vethLeaf(f.init, "stat", 4096)) == o.Born
	}
	if g.Init != f.bound.Init || g.Root != f.bound.Root || !current() ||
		!vethInitStatus(vethLeaf(f.init, "status", 65536), o.PID) ||
		!vethGuestInventory(vethLeaf(f.init, "net/dev", 4096)) {
		return none, ErrActivationTopology
	}
	for side, e := range o.Target.Link.vethEnds() {
		d := f.ends[side]
		n := vethEndNodes{vethHeld(d.namespace, 0, 0x6e736673), vethHeld(d.device, os.ModeDir, 0x62656572), vethHeld(d.route, os.ModeSocket, 0)}
		if n != f.bound.Ends[side] || !n.Device.valid() || n.NS.Ino != e.ns || !e.inSysfs(d.device) {
			return none, ErrActivationTopology
		}
		g.Ends[side] = n
	}
	host := g.Ends[0]
	if !host.NS.same("/proc/1/ns/net") || !host.NS.same("/proc/thread-self/ns/net") ||
		!host.Device.same("/sys/devices/virtual/net/"+o.Target.Link.HostName) ||
		!g.Ends[1].NS.same(proc+"/ns/net") || !current() || !g.valid(o.Target, o.Epoch) {
		return none, ErrActivationTopology
	}
	return g, nil
}

type vethChecks struct {
	bound        vethGeneration
	generation   func(context.Context) (vethGeneration, error)
	query        func(context.Context, vethQuery, vethNode) (vethAnswer, error)
	selectBridge func(context.Context, string, guest.Network) (lxcprobe.SelectedBridge, error)
	switchState  func(context.Context, AccessPin) (switchObservation, error)
	member       func(context.Context, AccessMember, int, bool) ([32]byte, error)
}

type vethCut struct {
	Generation vethGeneration
	PeerIDs    [2]uint32
	Devices    [2][32]byte
}

// Precondition for the detached, two-port state only. No three-port cycle
// witness, authorization or address reservation is synthesized from this.
func (f nativeVethFiles) preflight(ctx context.Context, t cycleTarget, epoch [32]byte) ([32]byte, error) {
	// Keep host procfs, sysfs, address and OVS observations on the same
	// thread as the host namespace checks. This does not call setns.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	return (vethChecks{f.bound, f.generation, f.query, lxcprobe.ObserveSelected,
		switchDial(openLocalSwitch).preflight, kernelMember}).check(ctx, t, epoch)
}

func (c vethChecks) check(ctx context.Context, t cycleTarget, epoch [32]byte) ([32]byte, error) {
	var none [32]byte
	if ctx == nil || ctx.Err() != nil || !t.valid() || !c.bound.valid(t, epoch) ||
		c.generation == nil || c.query == nil || c.selectBridge == nil || c.switchState == nil || c.member == nil {
		return none, ErrActivationTopology
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	var seed [4]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return none, ErrActivationTopology
	}
	seq := binary.NativeEndian.Uint32(seed[:]) & 0x7fffffff
	intent := t.Intent
	profile := intent.Saved.Profile
	var first vethCut
	for pass := 0; pass < 2; pass++ {
		g, err := c.generation(ctx)
		if err != nil || ctx.Err() != nil || g != c.bound {
			return none, ErrActivationTopology
		}
		cut := vethCut{Generation: g}
		// Linux's link projection can allocate a missing mapping. Require
		// BOTH peer IDs to exist before querying either pinned down link.
		for stage := 0; stage < 2; stage++ {
			for j, e := range t.Link.vethEnds() {
				seq++
				q := vethQuery{side: j, seq: seq}
				if stage == 1 {
					q.index = e.index
				}
				answer, err := c.query(ctx, q, g.Ends[j].NS)
				if err != nil || ctx.Err() != nil {
					return none, ErrActivationTopology
				}
				b := answer.payload(q)
				if stage == 0 {
					id, ok := vethMapping(b)
					if !ok || (pass > 0 && first.PeerIDs[j] != id) {
						return none, ErrActivationTopology
					}
					cut.PeerIDs[j] = id
				} else if !e.matches(b, cut.PeerIDs[j]) {
					return none, ErrActivationTopology
				}
			}
		}
		// Derive the address comparison from the sealed request, not a
		// name or replacement network supplied by the caller.
		n, err := profile.Request.network()
		if err != nil {
			return none, ErrActivationTopology
		}
		pin := intent.Pin
		selected, err := c.selectBridge(ctx, profile.Request.Bridge, n)
		if err != nil || selected != profile.Anchor || ctx.Err() != nil {
			return none, ErrActivationTopology
		}
		db, err := c.switchState(ctx, pin)
		if err != nil || ctx.Err() != nil || db != (switchObservation{pin, intent.Before, t.Link.Switch}) {
			return none, ErrActivationTopology
		}
		for j, port := range []AccessMember{pin.Local, pin.Uplink} {
			id, err := c.member(ctx, port, pin.MTU, j == 0)
			if err != nil || id == none || ctx.Err() != nil {
				return none, ErrActivationTopology
			}
			cut.Devices[j] = id
		}
		end, err := c.generation(ctx)
		if err != nil || ctx.Err() != nil || g != end || cut.Devices[0] == cut.Devices[1] || (pass > 0 && cut != first) {
			return none, ErrActivationTopology
		}
		first = cut
	}
	id := digest(struct {
		Scope string
		Cut   vethCut
	}{"fnos-lxc-detached-veth-observation/v1", first})
	if ctx.Err() != nil || id == none {
		return none, ErrActivationTopology
	}
	return id, nil
}
