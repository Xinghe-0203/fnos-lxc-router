package lxcnic

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"math"
	"os"
	"runtime"
	"slices"
	"strconv"
	"syscall"

	"fnos-router/internal/lxcprobe"
)

// All incoming files are borrowed. Control holds the source across the
// atomic duplication, including a concurrent File.Close. A separate
// close-on-exec descriptor is essential: not a second os.File for the
// same fd number, a reopen by name, or a dup followed by a racy fcntl.
func copyVethPin(src *os.File, want vethNode) *os.File {
	var dst *os.File
	if !want.valid() || !vethControl(src, func(fd uintptr) bool {
		if fd < 3 || fd > math.MaxInt32 {
			return false
		}
		n, _, e := syscall.Syscall(syscall.SYS_FCNTL, fd, syscall.F_DUPFD_CLOEXEC, 3)
		if e != 0 {
			return false
		}
		dst = os.NewFile(n, "native-veth-pin")
		if dst == nil {
			_ = syscall.Close(int(n))
			return false
		}
		return true
	}) || !ownsVethPin(dst, want) {
		if dst != nil {
			_ = dst.Close()
		}
		return nil
	}
	return dst
}

func ownsVethPin(f *os.File, want vethNode) bool {
	return want.valid() && vethControl(f, func(fd uintptr) bool {
		var st syscall.Stat_t
		flags, _, e := syscall.Syscall(syscall.SYS_FCNTL, fd, syscall.F_GETFD, 0)
		return fd >= 3 && fd <= math.MaxInt32 && e == 0 && flags&syscall.FD_CLOEXEC != 0 &&
			syscall.Fstat(int(fd), &st) == nil && want == (vethNode{uint64(st.Dev), st.Ino})
	})
}

// The order is shared by admission and every continuity check. The six
// pre-existing identities come from the pre-birth plan, never from a
// post-dispatch stat. Device identities must arrive as a complete pair.
func (f *nativeVethFiles) custodySlots() [8]**os.File {
	return [8]**os.File{&f.init, &f.root, &f.ends[0].namespace, &f.ends[0].route,
		&f.ends[1].namespace, &f.ends[1].route, &f.ends[0].device, &f.ends[1].device}
}

func (g vethGeneration) custodyIDs() [8]vethNode {
	a, b := g.Ends[0], g.Ends[1]
	return [8]vethNode{g.Init, g.Root, a.NS, a.Route, b.NS, b.Route, a.Device, b.Device}
}

// Apply the same identity rules to plans, borrowed descriptors and the
// generation checked by both operator roles. A different role or timestamp
// cannot turn a second reference to one object into an independent pin.
func (g vethGeneration) validCustody(born bool) bool {
	nodes := g.custodyIDs()
	for i, n := range nodes {
		if !born && i >= 6 {
			if n != (vethNode{}) {
				return false
			}
			continue
		}
		if !n.valid() || slices.Contains(nodes[:i], n) {
			return false
		}
	}
	return true
}

func (f *nativeVethFiles) pinsIntact(born bool) bool {
	if !f.bound.validCustody(born) {
		return false
	}
	nodes := f.bound.custodyIDs()
	for i, slot := range f.custodySlots() {
		if i >= 6 && !born {
			if *slot != nil {
				return false
			}
			continue
		}
		if !ownsVethPin(*slot, nodes[i]) {
			return false
		}
	}
	return true
}

// Only for uncommitted copies. Never called on the original source, nor on
// a vault after possible dispatch. Close all even if one Close fails;
// retrying a close could affect an unrelated newly allocated descriptor.
func (f *nativeVethFiles) discardCopies() {
	for _, slot := range f.custodySlots() {
		if *slot != nil {
			_ = (*slot).Close()
			*slot = nil
		}
	}
}

func prepareVethPins(src nativeVethFiles, p vethCreatePlan) (nativeVethFiles, error) {
	if !p.valid() || src.current == nil || src.bound != (vethGeneration{p.Owner, p.Init, p.Root, p.Ends}) ||
		src.ends[0].device != nil || src.ends[1].device != nil {
		return nativeVethFiles{}, ErrLease
	}
	return copyVethFiles(src, false)
}

// Creation custody and the short-lived readback loan use the same pinned
// identities and CLOEXEC duplication. A failed copy changes neither source.
func copyVethFiles(src nativeVethFiles, born bool) (nativeVethFiles, error) {
	if src.current == nil || !src.bound.validCustody(born) {
		return nativeVethFiles{}, ErrLease
	}
	dst := nativeVethFiles{current: src.current, bound: src.bound}
	from, to := src.custodySlots(), dst.custodySlots()
	for i, want := range src.bound.custodyIDs() {
		if i == 6 && !born {
			break
		}
		*to[i] = copyVethPin(*from[i], want)
		if *to[i] == nil {
			dst.discardCopies()
			return nativeVethFiles{}, ErrLease
		}
	}
	if !dst.pinsIntact(born) {
		dst.discardCopies()
		return nativeVethFiles{}, ErrLease
	}
	return dst, nil
}

// Production observations are fixed to the original descriptors. A path
// stat compares an independently held object; it never supplies a handle.
// No setns, socket creation, address change, port or link mutation.
func (f nativeVethFiles) beforeVethBirth(ctx context.Context, p vethCreatePlan) (uint32, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	proc := "/proc/" + strconv.Itoa(int(p.Owner.PID))
	if os.Getuid() != 0 || os.Geteuid() != 0 || ctx.Err() != nil {
		return 0, ErrLease
	}
	hostRoot, err := os.Stat("/")
	if err != nil {
		return 0, ErrLease
	}
	root := hostRoot.Sys().(*syscall.Stat_t)
	if vethHeld(f.init, os.ModeDir, 0x9fa0) != p.Init || vethHeld(f.root, os.ModeDir, 0) != p.Root ||
		!p.Init.same(proc) || p.Root == (vethNode{uint64(root.Dev), root.Ino}) || !p.Root.same(proc+"/root") ||
		switchStart(p.Owner.PID, vethLeaf(f.init, "stat", 4096)) != p.Owner.Born ||
		!vethInitStatus(vethLeaf(f.init, "status", 65536), p.Owner.PID) ||
		!p.Ends[0].NS.same("/proc/1/ns/net") || !p.Ends[0].NS.same("/proc/thread-self/ns/net") ||
		!p.Ends[1].NS.same(proc+"/ns/net") {
		return 0, ErrLease
	}
	var ports [2]uint32
	for i, e := range f.ends {
		id := p.Ends[i]
		if vethHeld(e.namespace, 0, 0x6e736673) != id.NS ||
			vethHeld(e.route, os.ModeSocket, 0) != id.Route ||
			!vethControl(e.route, func(fd uintptr) bool {
				var ok bool
				ports[i], ok = vethPort(int(fd), id.NS)
				return ok && vethQueueEmpty(int(fd))
			}) {
			return 0, ErrLease
		}
	}
	var seed [4]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return 0, ErrLease
	}
	for i, e := range p.Ends {
		q := vethQuery{side: i, seq: (binary.NativeEndian.Uint32(seed[:]) & 0x7fffffff) + uint32(i+1)}
		a, err := f.query(ctx, q, e.NS)
		id, ok := vethMapping(a.payload(q))
		if err != nil || !ok || id != p.PeerIDs[i] || ctx.Err() != nil {
			return 0, ErrLease
		}
	}
	return ports[0], nil
}

func (f nativeVethFiles) readVethBirth(ctx context.Context, p vethCreatePlan) ([32]byte, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	c := vethChecks{f.bound, f.generation, f.query, lxcprobe.ObserveSelected,
		switchDial(openLocalSwitch).preflight, kernelMember}
	return c.matchBirth(ctx, p)
}

// Two internally consistent reads are not enough: require the original
// namespace-local peer IDs in BOTH passes before either link is queried.
func (c vethChecks) matchBirth(ctx context.Context, p vethCreatePlan) ([32]byte, error) {
	before := c.bound
	for i := range before.Ends {
		before.Ends[i].Device = vethNode{}
	}
	if c.query == nil || before != (vethGeneration{p.Owner, p.Init, p.Root, p.Ends}) {
		return [32]byte{}, ErrLease
	}
	query := c.query
	c.query = func(ctx context.Context, q vethQuery, ns vethNode) (vethAnswer, error) {
		a, err := query(ctx, q, ns)
		if q.index == 0 {
			id, ok := vethMapping(a.payload(q))
			if !ok || id != p.PeerIDs[q.side] {
				return vethAnswer{}, ErrLease
			}
		}
		return a, err
	}
	return c.check(ctx, p.Owner.Target, p.Owner.Epoch)
}
