package lxcreview

import (
	"bytes"
	"io"
	"net"
	"syscall"
	"testing"
	"time"

	"fnos-router/internal/offlinerequest"
)

// Exercise the same bounded reader without requesting a host socket.
type fixturePacket struct {
	raw        []byte
	flags, oob int
	err        error
}

func (f fixturePacket) ReadMsgUnix(b, _ []byte) (int, int, int, *net.UnixAddr, error) {
	return copy(b, f.raw), f.oob, f.flags, nil, f.err
}
func TestSingleCanonicalPacket(t *testing.T) {
	p, _ := offlinerequest.Proposal("123456789abcdef0123456789abcdef0", "start")
	if len(p) == 0 {
		t.Fatal("invalid fixture")
	}
	got, err := Packet(fixturePacket{raw: p}, offlinerequest.MaxBytes)
	if err != nil || !bytes.Equal(got, p) {
		t.Fatal("exact frame lost")
	}
	for _, bad := range []fixturePacket{{}, {raw: p, flags: syscall.MSG_TRUNC}, {raw: p, flags: syscall.MSG_CTRUNC}, {raw: p, oob: 1}, {raw: p, err: io.EOF}, {raw: bytes.Repeat(p, 2)}} {
		if _, err := Packet(bad, offlinerequest.MaxBytes); err == nil {
			t.Fatal("invalid frame")
		}
	}
	for _, bad := range [][]byte{append(bytes.Clone(p), '\n'), append(bytes.Clone(p), p...), bytes.Replace(p, []byte("start"), []byte("restart"), 1), bytes.ToUpper(p)} {
		if _, err := Parse(bad); err == nil {
			t.Fatal("noncanonical proposal accepted")
		}
	}
}
func TestKernelCredentialsAndSocketGeneration(t *testing.T) {
	e := endpoint{owner: 0, group: 1234, peerGroup: 0}
	peer := syscall.Ucred{Pid: 89}
	first := syscall.Stat_t{Dev: 4, Ino: 7, Gid: 1234, Ctim: syscall.Timespec{Sec: 42}}
	if !e.matches(peer, first, first) {
		t.Fatal("expected exact peer")
	}
	for _, bad := range []syscall.Ucred{{Pid: 1}, {Pid: 89, Uid: 1234}, {Pid: 89, Gid: 1234}} {
		if e.matches(bad, first, first) {
			t.Fatal("wrong kernel credentials")
		}
	}
	for _, change := range []func(*syscall.Stat_t){func(s *syscall.Stat_t) { s.Ino++ }, func(s *syscall.Stat_t) { s.Dev++ }, func(s *syscall.Stat_t) { s.Ctim.Nsec++ }} {
		next := first
		change(&next)
		if e.matches(peer, first, next) {
			t.Fatal("socket changed during connect")
		}
	}
}
func TestPrivateReceiptBindingAndLoss(t *testing.T) {
	now := time.Now()
	raw, _ := offlinerequest.Proposal("123456789abcdef0123456789abcdef0", "start")
	other, _ := offlinerequest.Proposal("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "start")
	r := Receipt{Action: "start", State: "running", ObservedAtMS: now.UnixMilli()}
	encoded, err := Encode(raw, r)
	if err != nil || bytes.Contains(encoded, []byte("123456789abcdef0")) {
		t.Fatal("raw request returned")
	}
	if got, err := decode(encoded, raw, now, now); err != nil || got != r {
		t.Fatal("lost exact receipt")
	}
	bad, _ := Encode(other, r)
	for _, b := range [][]byte{nil, bad, encoded[:len(encoded)-1], append(bytes.Clone(encoded), '\n'), append(bytes.Clone(encoded), encoded...), bytes.Replace(encoded, []byte("running"), []byte("stopped"), 1)} {
		if got, err := decode(b, raw, now, now); err == nil || got != (Receipt{}) {
			t.Fatal("missing, wrong or stale receipt was treated as success")
		}
	}
	for _, delta := range []time.Duration{-time.Millisecond, 30 * time.Second} {
		if _, err := decode(encoded, raw, now, now.Add(delta)); err == nil {
			t.Fatal("receipt outside response interval")
		}
	}
	if _, err := Encode(raw, Receipt{Action: "stop", State: "stopped", ObservedAtMS: now.UnixMilli()}); err == nil {
		t.Fatal("wrong action")
	}
}
