package lxcnic

import (
	"bytes"
	"context"
	"encoding/binary"
	"math"
	"os"
	"strings"
	"syscall"
	"testing"
)

// No namespace, route socket or interface is created in these tests.
func TestPrivateMoveWireOnlySecondIndexToPinnedFD(t *testing.T) {
	n := privatePairNonce{1, 2, 3, 4, 0xff, 0xff, 0xff, 0xff}
	for _, fd := range []uintptr{0, 1, 2, math.MaxInt32 + 1, ^uintptr(0)} {
		if n.moveWire(fd) != nil {
			t.Fatal("descriptor", fd)
		}
	}
	if (privatePairNonce{}).moveWire(7) != nil {
		t.Fatal("empty challenge")
	}
	for _, fd := range []uint32{3, 65, math.MaxInt32} {
		want := bytes.Join([][]byte{vethWord(48), binary.NativeEndian.AppendUint16(nil, 16),
			binary.NativeEndian.AppendUint16(nil, 5), vethWord(n.seq() + 3), vethWord(0),
			vethWord(0), vethWord(3), vethWord(0), vethWord(0),
			vethAttr(28, vethWord(fd)), vethAttr(49, vethWord(3))}, nil)
		got := n.moveWire(uintptr(fd))
		if !bytes.Equal(want, got) {
			t.Fatal("move exceeded its fixed shape")
		}
		ack := ownedVethAck(got, 55)
		if !vethCreateAck(ack, want, 55) || vethCreateAck(ack, n.wire(), 55) || vethCreateAck(ack, want, 54) {
			t.Fatal("stale, foreign or missing ACK")
		}
		// A success ACK echoes only the header. The bound target FD,
		// presend review, and independent after-image remain mandatory.
		ack.raw[16] = 1
		if vethCreateAck(ack, want, 55) {
			t.Fatal("kernel error")
		}
	}
}

func TestPrivateMoveSplitReadbackNeedsBothLinksAndPeerID(t *testing.T) {
	n := privatePairNonce{19}
	for side, e := range n.ends() {
		q := n.splitQueries(side)
		id := uint32(9 * side)
		first := vethFrame(q[0], 16, vethEndpointFixture(e, id))
		mapping := vethFrame(q[1], 88, vethNSFixture(id))
		last := vethFrame(q[2], 16, vethEndpointFixture(e, id))
		if !n.matchesSplit(side, first, mapping, last) || n.matchesSplit(1-side, first, mapping, last) ||
			n.matchesSplit(-1, first, mapping, last) || n.matchesSplit(2, first, mapping, last) ||
			n.matchesSplit(side, last, mapping, first) || (privatePairNonce{3}).matchesSplit(side, first, mapping, last) {
			t.Fatal("side, challenge or query order")
		}
		for _, badID := range []uint32{id + 1, math.MaxUint32} {
			if n.matchesSplit(side, first, vethFrame(q[1], 88, vethNSFixture(badID)), last) ||
				n.matchesSplit(side, first, mapping, vethFrame(q[2], 16, vethEndpointFixture(e, badID))) {
				t.Fatal("unrelated or missing peer mapping")
			}
		}
		for _, which := range []int{0, 1, 2} {
			full := [3]vethAnswer{first, mapping, last}
			for j := 0; j < len(full[which].raw); j++ {
				bad := full
				bad[which].raw = bad[which].raw[:j]
				if n.matchesSplit(side, bad[0], bad[1], bad[2]) {
					t.Fatal("truncated packet", which, j)
				}
			}
			for _, edit := range []func(*vethAnswer){
				func(a *vethAnswer) { a.port++; binary.NativeEndian.PutUint32(a.raw[12:], a.port) },
				func(a *vethAnswer) { a.from.Pid = 1 },
				func(a *vethAnswer) { a.flags = syscall.MSG_TRUNC },
				func(a *vethAnswer) { a.raw[8]++ },
			} {
				bad := full
				bad[which].raw = bytes.Clone(full[which].raw)
				edit(&bad[which])
				if n.matchesSplit(side, bad[0], bad[1], bad[2]) {
					t.Fatal("wrong route socket, peer or sequence", which)
				}
			}
		}
		b := vethEndpointFixture(e, id)
		b[8] |= 1
		if n.matchesSplit(side, first, mapping, vethFrame(q[2], 16, b)) {
			t.Fatal("endpoint is up")
		}
		b = append(vethEndpointFixture(e, id), vethAttr(syscall.IFLA_MASTER, vethWord(4))...)
		if n.matchesSplit(side, vethFrame(q[0], 16, b), mapping, last) {
			t.Fatal("endpoint attached")
		}
	}
}

func TestPrivateMoveRechecksProcessRelationship(t *testing.T) {
	ok := "Pid:\t27\nTgid:\t27\nPPid:\t12\nUid:\t0 0 0 0\nGid:\t0 0 0 0\nCapAmb:\t0000000000000000\n"
	if !privateLineage(ok, 27, 12) {
		t.Fatal("valid relationship")
	}
	for _, bad := range []string{"", ok + "Pid:27\n", ok + "PPid:12\n", ok + "Tgid:27\n", ok + "CapAmb: 0000000000000000\n",
		strings.Replace(ok, "12", "11", 1), strings.Replace(ok, "27", "28", 1), strings.Replace(ok, "Tgid", "unknown", 1),
		strings.Replace(ok, "0 0", "1 0", 1), strings.Replace(ok, "0 0", "0 1", 1), strings.Replace(ok, "00000000", "00000001", 1)} {
		if privateLineage(bad, 27, 12) {
			t.Fatal("accepted ambiguous child status", bad)
		}
	}
	if privateLineage(ok, 12, 27) || privateLineage(ok, 27, 27) || privateLineage(ok, 27, 1) {
		t.Fatal("wrong parent")
	}
}

func TestPrivateMoveNeverAdoptsNamesOrReplacedInodes(t *testing.T) {
	s := privateSpace{pid: 12, host: vethNode{1, 10}, net: vethNode{1, 11}, directory: vethNode{2, 20}}
	d := privateSpace{pid: 27, host: s.host, net: vethNode{1, 12}, directory: vethNode{3, 20}}
	a := [2]vethNode{{2, 21}, {2, 22}}
	b := [2]vethNode{{2, 21}, {3, 22}}
	if !s.continuous(d, a, b) {
		t.Fatal("fresh source and unchanged nodes")
	}
	for _, alter := range []func(*privateSpace){
		func(o *privateSpace) { o.pid = s.pid }, func(o *privateSpace) { o.pid = 1 }, func(o *privateSpace) { o.net = o.host },
		func(o *privateSpace) { o.net = s.net }, func(o *privateSpace) { o.host.Ino++ }, func(o *privateSpace) { o.net.Dev++ },
		func(o *privateSpace) { o.directory = s.directory }, func(o *privateSpace) { o.directory.Ino++ },
	} {
		x := d
		alter(&x)
		if s.continuous(x, a, b) {
			t.Fatal("unusable destination", x)
		}
	}
	for i := range a {
		for _, replacement := range []vethNode{{}, s.directory, d.directory, a[1-i], b[1-i], {2, 23}, {3, 23}} {
			x, y := a, b
			x[i], y[i] = replacement, replacement
			if s.continuous(d, x, b) || s.continuous(d, a, y) {
				t.Fatal("lost pin", i, replacement)
			}
		}
	}
	if s.continuous(d, a, a) || s.continuous(d, b, b) {
		t.Fatal("no change of view")
	}
	n := privatePairNonce{3}
	tag := d.destinationTag(n)
	if binary.BigEndian.Uint32(tag[:4]) != 27 || tag == s.destinationTag(n) || tag == d.destinationTag(privatePairNonce{4}) ||
		tag == d.tag("move", n, [2]*os.File{}) {
		t.Fatal("destination binding")
	}
}

func TestPrivateMoveSplitInventoryAndNoDispatch(t *testing.T) {
	header := "Inter-| Receive | Transmit\n face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\n"
	line := func(name string) string { return name + ": " + strings.Repeat("0 ", 16) + "\n" }
	for i, name := range []string{"fvtest0", "fvtest1"} {
		want := []string{name, "lo"}
		raw := header + line("lo") + line(name)
		if !privateTrafficFor(raw, want) || privateTrafficFor(raw+line("eth0"), want) ||
			privateTrafficFor(strings.Replace(raw, name, privateNames(true)[1-i], 1), want) ||
			privateTrafficFor(strings.Replace(raw, "0 0", "0 1", 1), want) {
			t.Fatal("wrong cut")
		}
	}
	c, cancel := context.WithCancel(t.Context())
	cancel()
	if RunPrivateMove(c) != ErrReview || RunPrivateMove(nil) != ErrReview || RunPrivateChild(t.Context(), "eth0") != ErrReview ||
		RunPrivateChild(c, PrivateMoveDestination) != ErrReview || RunPrivateChild(c, PrivateMoveSource) != ErrReview {
		t.Fatal("dispatch")
	}
	fake := privateSpace{pid: os.Getpid(), host: vethNode{1, 7}, net: vethNode{1, 7}}
	if fake.migrate(t.Context(), fake, nil, 12, privatePairNonce{1}, [2]*os.File{}, [32]byte{}) {
		t.Fatal("host dispatch")
	}
	if fd, _, ok := fake.route(t.Context()); ok || fd != -1 {
		t.Fatal("host route")
	}
}
