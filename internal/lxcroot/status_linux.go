// Package lxcroot is the read-only, Linux-only status client for the opt-in
// manual package. It has no runtime, network, target or command parameter.
// Its reports must never be used as authorization or a launch precondition.
package lxcroot

import (
	"context"
	"errors"
	"net"
	"os"
	"strings"
	"syscall"
	"time"

	"fnos-router/internal/lxcreview"
)

const (
	Directory = "/run/fnos-router"
	Socket    = Directory + "/control.sock"
	Hello     = "ready/v1"
	Request   = "status/v1"
	prefix    = Request + ":"
)

// Status describes metadata only, not installed package provenance, running
// containers, network activity, storage integrity or routing readiness.
type Status struct {
	LXCInstalled bool `json:"lxcInstalled"`
	OVSInstalled bool `json:"ovsInstalled"`
	StorageReady bool `json:"storageReady"`
}

func (s Status) Packet() []byte {
	b := []byte(prefix + "000")
	for i, ok := range [...]bool{s.LXCInstalled, s.OVSInstalled, s.StorageReady} {
		if ok {
			b[len(prefix)+i] = '1'
		}
	}
	return b
}

var errUnavailable = errors.New("本机只读服务未核实")

func parse(raw []byte) (Status, error) {
	flags, ok := strings.CutPrefix(string(raw), prefix)
	if !ok || len(flags) != 3 || strings.Trim(flags, "01") != "" {
		return Status{}, errUnavailable
	}
	return Status{flags[0] == '1', flags[1] == '1', flags[2] == '1'}, nil
}

// Pin binds both the socket and its private parent. The caller compares an
// observed pin across the handshake, and the service before shutdown cleanup.
type Pin struct {
	parent, socket identity
}

type identity struct {
	dev, ino uint64
	changed  syscall.Timespec
}

func stamp(s syscall.Stat_t) identity {
	return identity{uint64(s.Dev), s.Ino, s.Ctim}
}

func ProtectedRun() bool {
	for _, name := range [...]string{"/", "/run"} {
		var d syscall.Stat_t
		if syscall.Lstat(name, &d) != nil || d.Mode&syscall.S_IFMT != syscall.S_IFDIR || d.Mode&0022 != 0 || d.Uid != 0 {
			return false
		}
	}
	return true
}

func expected(st syscall.Stat_t, gid, mode uint32) bool {
	return gid != 0 && gid != ^uint32(0) && st.Uid == 0 && st.Gid == gid && st.Mode == mode &&
		st.Ino != 0 && (mode&syscall.S_IFMT != syscall.S_IFSOCK || st.Nlink == 1)
}

func protected(name string, gid, mode uint32) (identity, bool) {
	var st, after syscall.Stat_t
	if syscall.Lstat(name, &st) != nil || !expected(st, gid, mode) {
		return identity{}, false
	}
	n, err := syscall.Listxattr(name, nil)
	return stamp(st), err == nil && n == 0 && syscall.Lstat(name, &after) == nil && stamp(st) == stamp(after)
}

func DirectoryReady(gid uint32) bool {
	if !ProtectedRun() {
		return false
	}
	_, ok := protected(Directory, gid, syscall.S_IFDIR|0710)
	return ok
}

func Observe(gid uint32) (Pin, bool) {
	if !ProtectedRun() {
		return Pin{}, false
	}
	dir, ok := protected(Directory, gid, syscall.S_IFDIR|0710)
	if !ok {
		return Pin{}, false
	}
	sock, ok := protected(Socket, gid, syscall.S_IFSOCK|0660)
	if !ok || dir.dev != sock.dev {
		return Pin{}, false
	}
	return Pin{dir, sock}, true
}

type Client struct{}

// Check never falls back to another endpoint. An unavailable or untrusted
// reporter is not the same as a reporter returning three negative results.
func (Client) Check(ctx context.Context) (Status, error) {
	if ctx == nil || ctx.Err() != nil || lxcreview.SelfAccount() != lxcreview.ReviewAccount {
		return Status{}, errUnavailable
	}
	gid := uint32(os.Getegid())
	pin, ok := Observe(gid)
	if !ok {
		return Status{}, errUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	d := net.Dialer{}
	raw, err := d.DialContext(ctx, "unixpacket", Socket)
	if err != nil {
		return Status{}, errUnavailable
	}
	defer raw.Close()
	c := raw.(*net.UnixConn)
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	end, _ := ctx.Deadline()
	if c.SetDeadline(end) != nil {
		return Status{}, errUnavailable
	}
	peer, err := lxcreview.Peer(c)
	if err != nil || peer.Uid != 0 || peer.Gid != 0 || peer.Pid <= 1 {
		return Status{}, errUnavailable
	}
	return exchange(c, func() bool {
		after, valid := Observe(gid)
		current, err := lxcreview.Peer(c)
		return ctx.Err() == nil && valid && after == pin && err == nil && current == peer
	})
}

type connection interface {
	ReadMsgUnix([]byte, []byte) (int, int, int, *net.UnixAddr, error)
	Write([]byte) (int, error)
}

func exchange(c connection, valid func() bool) (Status, error) {
	if !valid() {
		return Status{}, errUnavailable
	}
	// The server enables kernel per-packet credentials before this greeting.
	greeting, err := lxcreview.Packet(c, lxcreview.MaxReceipt)
	if err != nil || string(greeting) != Hello || !valid() {
		return Status{}, errUnavailable
	}
	if n, err := c.Write([]byte(Request)); err != nil || n != len(Request) {
		return Status{}, errUnavailable
	}
	raw, err := lxcreview.Packet(c, lxcreview.MaxReceipt)
	if err != nil || !valid() {
		return Status{}, errUnavailable
	}
	return parse(raw)
}
