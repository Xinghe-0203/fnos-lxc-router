package lxcnic

import (
	"context"
	"encoding/binary"
	"math"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"

	"fnos-router/internal/lxcreview"
)

// Both re-exec roles start in fresh network namespaces. The source can
// only move to its own direct child. The destination receives no route
// socket, move command, user-selected target or host endpoint.
const (
	PrivateMoveSource      = "--fnos-private-move-source-v2"
	PrivateMoveDestination = "--fnos-private-move-destination-v2"
)

func privateLineage(status string, pid, parent int) bool {
	if pid <= 1 || pid > math.MaxInt32 || parent <= 1 || parent > math.MaxInt32 || pid == parent || !lxcreview.RootAccount(status) {
		return false
	}
	want := map[string]int{"Pid": pid, "Tgid": pid, "PPid": parent}
	for _, line := range strings.Split(status, "\n") {
		key, value, found := strings.Cut(line, ":")
		if !found {
			continue
		}
		switch key {
		case "Pid", "Tgid", "PPid":
			if want[key] == 0 || strings.TrimSpace(value) != strconv.Itoa(want[key]) {
				return false
			}
			delete(want, key)
		}
	}
	return len(want) == 0
}

func (d privateSpace) separateFrom(s privateSpace) bool {
	return s.pid > 1 && d.pid > 1 && s.pid != d.pid && d.host.valid() && d.host == s.host &&
		d.net.valid() && s.net.valid() && d.net.Dev == d.host.Dev && s.net.Dev == d.host.Dev &&
		d.net != s.net && d.net != d.host && s.net != d.host && s.directory.valid() && d.directory.valid() &&
		d.directory.Dev != s.directory.Dev && d.directory.Ino == s.directory.Ino
}

func (d privateSpace) directChildOf(s privateSpace) bool {
	if !d.separateFrom(s) || !s.current() || !d.current() {
		return false
	}
	base := "/proc/" + strconv.Itoa(d.pid)
	f, err := os.OpenFile(base, syscall.O_DIRECTORY|syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return false
	}
	defer f.Close()
	if !privateLineage(vethLeaf(f, "status", 65536), d.pid, s.pid) {
		return false
	}
	self, e := os.Stat("/proc/self/exe")
	other, e2 := os.Stat(base + "/exe")
	return e == nil && e2 == nil && os.SameFile(self, other) && d.current() && s.current()
}

// Only the supervisor needs to recover the destination PID from a
// message; it uses it for an independent procfs ancestry check, not for
// selecting the new namespace. The digest binds all 32 PID bits too.
func (d privateSpace) destinationTag(n privatePairNonce) [32]byte {
	tag := d.tag("destination", n, [2]*os.File{})
	binary.BigEndian.PutUint32(tag[:], uint32(d.pid))
	return tag
}

// Keep both original directory handles live through cutover. On the
// supported Linux sysfs/kernfs path the renamed node keeps its inode.
// Across the two detached views the superblock MUST change for endpoint
// 1 and MUST NOT change for endpoint 0. No fallback to a name or ifindex
// if a target kernel breaks continuity.
func (s privateSpace) continuous(d privateSpace, before, after [2]vethNode) bool {
	return d.separateFrom(s) && before[0].valid() && before[1].valid() && before[0] != before[1] &&
		before[0].Dev == s.directory.Dev && before[1].Dev == s.directory.Dev &&
		before[0] != s.directory && before[1] != s.directory &&
		after[0] == before[0] && after[1].Dev == d.directory.Dev && after[1].Ino == before[1].Ino
}

func (s privateSpace) splitIntact(d privateSpace, n privatePairNonce, original, split [2]*os.File) bool {
	inventory := func() bool {
		return d.directChildOf(s) && s.inventoryFor([]string{"fvtest0", "lo"}) && d.inventoryFor([]string{"fvtest1", "lo"})
	}
	if n == (privatePairNonce{}) || !inventory() {
		return false
	}
	e := n.ends()
	after := [2]vethNode{s.device(e[0], split[0]), d.device(e[1], split[1])}
	var before [2]vethNode
	for i, f := range original {
		before[i] = vethHeld(f, os.ModeDir, privateSysfs)
		if !ownsVethPin(f, before[i]) {
			return false
		}
	}
	return s.continuous(d, before, after) && inventory()
}

// The supervisor retains the original pair and both private mounts. It
// compares the destination to the source before and after the transfer,
// never opens a route socket and cannot redirect the move.
func (s privateSpace) superviseMove(ctx context.Context, c *net.UnixConn, m *localManagementConsole,
	n privatePairNonce, original [2]*os.File) bool {
	target, tag, ok := privateRecvFiles(c, s.pid)
	if !ok {
		return false
	}
	defer closePrivateFiles(target)
	pid := binary.BigEndian.Uint32(tag[:4])
	if pid <= 1 || pid > math.MaxInt32 {
		return false
	}
	d := privateSpaceFrom(int(pid), target)
	if tag != d.destinationTag(n) || !d.directChildOf(s) || !d.inventory(false) || !s.intact(n, original) ||
		!s.host.same("/proc/thread-self/ns/net") || !m.current(ctx) || !privateSignal(c, d.tag("move", n, original)) {
		return false
	}
	split, proof, ok := privateRecvFiles(c, s.pid)
	if !ok {
		return false
	}
	defer closePrivateFiles(split)
	return proof == d.tag("split", n, split) && s.splitIntact(d, n, original, split) &&
		s.host.same("/proc/thread-self/ns/net") && m.current(ctx) && privateSignal(c, d.tag("stop", n, split))
}

// Called only in the first private child, after its original pair has
// been passed to the supervisor. A lost reply retires this execution;
// no second send, cleanup by interface name or production receipt.
func (s privateSpace) moveToChild(ctx context.Context, c *net.UnixConn, m *localManagementConsole,
	parent int, n privatePairNonce, original [2]*os.File) error {
	if !s.creator(ctx) || !s.intact(n, original) || !rootOperatorScope().local(parent) {
		return ErrPending
	}
	err := runPrivateProcess(ctx, m, PrivateMoveDestination, func(peer *net.UnixConn, child int) bool {
		target, start, ok := privateRecvFiles(peer, child)
		if !ok {
			return false
		}
		defer closePrivateFiles(target)
		d := privateSpaceFrom(child, target)
		if start != d.tag("empty", privatePairNonce{}, [2]*os.File{}) || !d.directChildOf(s) || !d.inventory(false) ||
			!privateSendFiles(c, d.destinationTag(n), target) {
			return false
		}
		release, ok := privateReadSignal(c, parent)
		if !ok || !s.migrate(ctx, d, m, parent, n, original, release) || !d.directChildOf(s) ||
			!s.inventoryFor([]string{"fvtest0", "lo"}) || !d.inventoryFor([]string{"fvtest1", "lo"}) || !privateSignal(peer, n) {
			return false
		}
		received, arrived, ok := privateRecvFiles(peer, child)
		if !ok {
			return false
		}
		defer closePrivateFiles(received)
		moved := [2]*os.File{nil, received[1]}
		split := [2]*os.File{original[0], received[1]}
		if !ownsVethPin(received[0], d.net) || arrived != d.tag("arrived", n, moved) ||
			!s.splitIntact(d, n, original, split) || !s.readSplit(ctx, d.ns, d.net, n, 0) ||
			!s.splitIntact(d, n, original, split) || !m.current(ctx) || !privateSendFiles(c, d.tag("split", n, split), split) {
			return false
		}
		ack, ok := privateReadSignal(c, parent)
		return ok && ack == d.tag("stop", n, split) && s.splitIntact(d, n, original, split) &&
			s.creator(ctx) && rootOperatorScope().local(parent) && m.current(ctx) && privateSignal(peer, d.tag("close-dest", n, moved))
	})
	if err != nil || !s.creator(ctx) || !rootOperatorScope().local(parent) {
		return ErrPending
	}
	return nil
}

// The destination holds its own namespace and a read-only reference to
// its parent's private namespace. Its post-move view is a measurement
// only: both other processes independently compare to retained originals.
func (d privateSpace) observeMovement(ctx context.Context, c *net.UnixConn, m *localManagementConsole,
	parent int, files [2]*os.File) error {
	path := "/proc/" + strconv.Itoa(parent) + "/ns/net"
	peer, err := os.Open(path)
	if err != nil {
		return ErrPrivate
	}
	defer peer.Close()
	id := vethHeld(peer, 0, privateNSFS)
	ready := func() bool {
		return d.pid == os.Getpid() && d.current() && d.net.same("/proc/thread-self/ns/net") &&
			id.Dev == d.net.Dev && id != d.net && id != d.host && ownsVethPin(peer, id) && id.same(path) &&
			rootOperatorScope().local(parent) && m.current(ctx)
	}
	if !ready() || !d.inventory(false) || !privateSendFiles(c, d.tag("empty", privatePairNonce{}, [2]*os.File{}), files) {
		return ErrPrivate
	}
	n, ok := privateReadSignal(c, parent)
	if !ok || !ready() || !d.inventoryFor([]string{"fvtest1", "lo"}) {
		return ErrPending
	}
	f := privateDirectory(d.dir, "fvtest1")
	if f == nil {
		return ErrPending
	}
	defer f.Close()
	moved := [2]*os.File{nil, f}
	check := func() bool {
		return ready() && d.inventoryFor([]string{"fvtest1", "lo"}) && d.device(privatePairNonce(n).ends()[1], f).valid()
	}
	if !check() || !d.readSplit(ctx, peer, id, n, 1) || !check() ||
		!privateSendFiles(c, d.tag("arrived", n, moved), [2]*os.File{d.ns, f}) {
		return ErrPending
	}
	stop, ok := privateReadSignal(c, parent)
	if !ok || stop != d.tag("close-dest", n, moved) || !check() {
		return ErrPending
	}
	return nil
}
