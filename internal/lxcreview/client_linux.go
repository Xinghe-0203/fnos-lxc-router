package lxcreview

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"fnos-router/internal/offlinerequest"
)

const (
	Candidate = "local-review-required"
	Absent    = "not-configured"
	Untrusted = "untrusted"
)

// There is no configurable address, ambient daemon client, root fallback
// or selectable destination. The root terminal creates one transient socket.
type Client struct{}

func (Client) Check() string { _, reason := native().check(); return reason }
func (Client) Submit(ctx context.Context, raw []byte) (Receipt, error) {
	return native().submit(ctx, raw)
}

type endpoint struct {
	path                    string
	owner, group, peerGroup uint32
}

func native() endpoint {
	if SelfAccount() != ReviewAccount {
		return endpoint{}
	}
	return endpoint{path: Socket, group: uint32(os.Getegid())}
}

// A protected, recent socket is only a candidate. An actual submission
// must recheck the same inode and authenticate the connected process.
func (e endpoint) check() (syscall.Stat_t, string) {
	var dir, s syscall.Stat_t
	if e.path == "" || syscall.Lstat(filepath.Dir(e.path), &dir) != nil || dir.Mode&syscall.S_IFMT != syscall.S_IFDIR ||
		dir.Mode&0022 != 0 || dir.Uid != e.owner {
		return s, Untrusted
	}
	err := syscall.Lstat(e.path, &s)
	if errors.Is(err, os.ErrNotExist) {
		return s, Absent
	}
	age := time.Since(time.Unix(0, s.Ctim.Nano()))
	if err != nil || s.Mode != syscall.S_IFSOCK|0660 || s.Gid != e.group || s.Uid != e.owner || s.Nlink != 1 ||
		age < 0 || age >= offlinerequest.MaxAge {
		return s, Untrusted
	}
	return s, Candidate
}
func (e endpoint) submit(ctx context.Context, raw []byte) (Receipt, error) {
	if _, err := Parse(raw); err != nil {
		return Receipt{}, err
	}
	before, reason := e.check()
	if reason != Candidate {
		return Receipt{}, offlinerequest.ErrUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, MaxWait)
	defer cancel()
	dial := net.Dialer{Timeout: 2 * time.Second}
	conn, err := dial.DialContext(ctx, "unixpacket", e.path)
	if err != nil {
		return Receipt{}, offlinerequest.ErrUnavailable
	}
	defer conn.Close()
	c := conn.(*net.UnixConn)
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	end, _ := ctx.Deadline()
	peer, err := Peer(c)
	after, reason := e.check()
	if err != nil || !e.matches(peer, before, after) || reason != Candidate ||
		c.SetDeadline(end) != nil || ctx.Err() != nil {
		return Receipt{}, offlinerequest.ErrUnavailable
	}
	start := time.Now()
	if n, err := c.Write(raw); err != nil || n != len(raw) {
		return Receipt{}, ErrUnknown
	}
	data, err := Packet(c, MaxReceipt)
	if err != nil || ctx.Err() != nil {
		return Receipt{}, ErrUnknown
	}
	return decode(data, raw, start, time.Now())
}

func (e endpoint) matches(peer syscall.Ucred, before, after syscall.Stat_t) bool {
	return peer.Pid > 1 && peer.Uid == e.owner && peer.Gid == e.peerGroup &&
		before.Ino != 0 && before.Ino == after.Ino && before.Dev == after.Dev && before.Ctim == after.Ctim
}
