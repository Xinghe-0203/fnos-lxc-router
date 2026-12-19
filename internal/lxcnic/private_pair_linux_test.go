package lxcnic

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
)

// Inspect the only possible request byte-for-byte. These tests do not
// enter a namespace, open a route socket or create a device.
func TestPrivatePairWireNeverAddressesAnotherNamespace(t *testing.T) {
	n := privatePairNonce{1, 2, 3, 4, 0xff, 0xff, 0xff, 0xff}
	if (privatePairNonce{}).wire() != nil || n.seq() != 0x7fffffff {
		t.Fatal("missing nonce or unbounded sequence")
	}
	ends := n.ends()
	if ends[0].mac == ends[1].mac || ends[0].mac == (privatePairNonce{2}).ends()[0].mac {
		t.Fatal("unbound MAC")
	}
	end := func(name string, index uint32, mac string) []byte {
		hw, err := net.ParseMAC(mac)
		check(t, err)
		if len(hw) != 6 || hw[0] != 2 {
			t.Fatal("not a local unicast address")
		}
		return bytes.Join([][]byte{
			vethWord(0), vethWord(index), vethWord(0), vethWord(1),
			vethAttr(3, []byte(name+"\x00")), vethAttr(1, hw), vethAttr(4, vethWord(1500)),
		}, nil)
	}
	peer := end("fvtest1", 3, ends[1].mac)
	info := append(vethAttr(1, []byte("veth\x00")), vethAttr(2, vethAttr(1, peer))...)
	body := append(end("fvtest0", 2, ends[0].mac), vethAttr(18, info)...)
	want := bytes.Join([][]byte{vethWord(uint32(len(body) + 16)),
		binary.NativeEndian.AppendUint16(nil, 16), binary.NativeEndian.AppendUint16(nil, 0x60d),
		vethWord(n.seq()), vethWord(0), body}, nil)
	if !bytes.Equal(n.wire(), want) {
		t.Fatal("broadened private operation")
	}
	ack := ownedVethAck(want, 77)
	if !vethCreateAck(ack, want, 77) || vethCreateAck(ack, privatePairNonce{2}.wire(), 77) {
		t.Fatal("ACK not bound to the expected header")
	}
}

func privateFixture(t *testing.T, n privatePairNonce, side int, echo bool) vethAnswer {
	t.Helper()
	e := n.ends()[side]
	raw := vethEndpointFixture(e, 24)
	field := vethAttr(vethLinkNSID, vethWord(24))
	if bytes.Count(raw, field) != 1 {
		t.Fatal("bad peer fixture")
	}
	raw = bytes.Replace(raw, field, nil, 1)
	seq := n.seq() + uint32(side+1)
	if echo {
		seq = n.seq()
		binary.NativeEndian.PutUint32(raw[12:], ^uint32(0))
	}
	return vethFrame(vethQuery{side, e.index, seq}, syscall.RTM_NEWLINK, raw)
}

func TestPrivatePairEchoAndBothReadbacks(t *testing.T) {
	n := privatePairNonce{5}
	for _, phase := range []struct {
		side int
		echo bool
	}{{0, true}, {0, false}, {1, false}} {
		side, echo := phase.side, phase.echo
		good := privateFixture(t, n, side, echo)
		if !n.projection(good, side, echo) || n.projection(good, 1-side, echo) || n.projection(good, side, !echo) ||
			(privatePairNonce{7}).projection(good, side, echo) || (privatePairNonce{}).projection(good, side, echo) {
			t.Fatal("wrong binding to echo, side or nonce")
		}
		for i := 0; i < len(good.raw); i++ {
			bad := good
			bad.raw = bad.raw[:i]
			if n.projection(bad, side, echo) {
				t.Fatal("short reply", i)
			}
		}
		for _, mutate := range []func(*vethAnswer){
			func(a *vethAnswer) { a.from.Pid = 7 },
			func(a *vethAnswer) { a.from.Groups = 2 },
			func(a *vethAnswer) { a.flags = syscall.MSG_TRUNC },
			func(a *vethAnswer) { a.port++ },
			func(a *vethAnswer) { a.raw[8]++ },
			func(a *vethAnswer) { a.raw[20]++ },
			func(a *vethAnswer) { a.raw[24] |= 1 },
			func(a *vethAnswer) { a.raw[28] ^= 1 },
		} {
			bad := privateFixture(t, n, side, echo)
			mutate(&bad)
			if n.projection(bad, side, echo) {
				t.Fatal("ambiguous reply")
			}
		}
		for _, kind := range []uint16{1, 3, 4, 5, 10, 16, 18, 19, 28, 33, 37, 45, 46, 49, 0x800a} {
			bad := privateFixture(t, n, side, echo)
			bad.raw = append(bad.raw, vethAttr(kind, vethWord(0))...)
			binary.NativeEndian.PutUint32(bad.raw, uint32(len(bad.raw)))
			if n.projection(bad, side, echo) {
				t.Fatal("accepted master, external namespace or duplicate field", kind)
			}
		}
		group := good
		group.from.Groups = 1
		if n.projection(group, side, echo) != echo {
			t.Fatal("unexpected link notification in readback")
		}
	}
}

func TestPrivatePairInventoryClosedAndQuiet(t *testing.T) {
	header := "Inter-| Receive | Transmit\n face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\n"
	line := func(name string) string { return "  " + name + ": " + strings.Repeat("0 ", 16) + "\n" }
	before := header + line("lo")
	after := before + line("fvtest1") + line("fvtest0")
	if !privateNoTraffic(before, false) || !privateNoTraffic(after, true) ||
		privateNoTraffic(before, true) || privateNoTraffic(after, false) {
		t.Fatal("phase inventory")
	}
	for _, raw := range []string{"", after[:len(after)-1], after + line("eth0"),
		strings.Replace(after, "fvtest1", "fvtest0", 1), strings.Replace(after, "lo:", "eth0:", 1),
		strings.Replace(after, "0 0", "0 1", 1), strings.Replace(after, "0 0", "0", 1),
		strings.Replace(after, "0 0", "0 0 0", 1), strings.Replace(after, "0 0", "-1 0", 1),
		strings.Replace(after, "errs", "other", 1)} {
		if privateNoTraffic(raw, true) {
			t.Fatal("wrong namespace or active interface")
		}
	}
}

func TestPrivatePairNoFallbackOrHostDispatch(t *testing.T) {
	c, cancel := context.WithCancel(t.Context())
	cancel()
	if RunPrivatePair(c) != ErrReview || RunPrivatePairChild(c) != ErrReview || RunPrivatePair(nil) != ErrReview || RunPrivatePairChild(nil) != ErrReview {
		t.Fatal("invalid context dispatch")
	}
	space := privateSpace{pid: os.Getpid(), host: vethNode{1, 2}, net: vethNode{1, 2}}
	if p, ok := space.create(t.Context(), privatePairNonce{1}); ok || p != [2]*os.File{} {
		t.Fatal("host namespace accepted")
	}
	f, err := os.Open(t.TempDir())
	check(t, err)
	defer f.Close()
	pidfd := -1
	cmd := privatePairCmd(t.Context(), f, &pidfd)
	a := cmd.SysProcAttr
	if cmd.Path != "/proc/self/exe" || !slices.Equal(cmd.Args, []string{"/proc/self/exe", PrivatePairChild}) ||
		cmd.Env == nil || len(cmd.Env) != 0 || cmd.Dir != "/" || len(cmd.ExtraFiles) != 1 || cmd.ExtraFiles[0] != f ||
		a == nil || a.Cloneflags != syscall.CLONE_NEWNET || a.Pdeathsig != syscall.SIGKILL || a.PidFD != &pidfd ||
		a.Credential != nil || a.Unshareflags != 0 || cmd.Stdin != nil || cmd.Stdout != nil || cmd.Stderr != nil {
		t.Fatal("not the isolated direct child")
	}
	// Never run that command in a test.
}

func TestPrivatePairNoPathTraversalOrCrossScope(t *testing.T) {
	d := t.TempDir()
	check(t, os.Symlink(".", filepath.Join(d, "fvtest0")))
	dir, err := os.Open(d)
	check(t, err)
	defer dir.Close()
	for _, name := range []string{"", "..", "/", "fvtest0", "../net", "eth0", "lo", "fvtest0/"} {
		if f := privateDirectory(dir, name); f != nil {
			f.Close()
			t.Fatal("invalid path or symlink", name)
		}
	}
	s := privateSpace{pid: 42, host: vethNode{1, 2}, net: vethNode{1, 3}, directory: vethNode{4, 5}}
	var none [2]*os.File
	n := privatePairNonce{2}
	want := s.tag("pair", n, none)
	other := s
	other.net.Ino++
	if want == [32]byte{} || want == s.tag("close", n, none) || want == s.tag("pair", privatePairNonce{3}, none) || want == other.tag("pair", n, none) {
		t.Fatal("cross-round tag")
	}
}
