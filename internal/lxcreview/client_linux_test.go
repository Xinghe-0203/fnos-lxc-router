//go:build fnos_lxc_socket_test

// Run separately on a host permitted to create disposable AF_UNIX sockets.
// Never contacts a real manager or helper. Not part of the offline gate.
package lxcreview

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"fnos-router/internal/offlinerequest"
)

const testTicket = "0123456789abcdef0123456789abcdef"

func tempEndpoint(t *testing.T) endpoint {
	t.Helper()
	// Linux sockaddr_un limits a pathname to 107 bytes. Keep the fixture
	// beneath the caller's private TMPDIR rather than a global socket.
	d, err := os.MkdirTemp("", "rx")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	path := filepath.Join(d, "s")
	if len(path) >= 108 {
		t.Chdir(d)
		path = "s"
	}
	return endpoint{path, uint32(os.Geteuid()), uint32(os.Getegid()), uint32(os.Getegid())}
}

func (e endpoint) listen(t *testing.T) *net.UnixListener {
	t.Helper()
	l, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: e.path, Net: "unixpacket"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	if l.SetDeadline(time.Now().Add(3*time.Second)) != nil || os.Chmod(e.path, 0660) != nil {
		t.Fatal("fixture setup")
	}
	return l
}
func TestReviewSocketProvenance(t *testing.T) {
	e := tempEndpoint(t)
	if _, why := e.check(); why != Absent {
		t.Fatal(why)
	}
	if err := os.Symlink("missing", e.path); err != nil {
		t.Fatal(err)
	}
	if _, why := e.check(); why != Untrusted {
		t.Fatal("symlink")
	}
	e = tempEndpoint(t)
	l := e.listen(t)
	if _, why := e.check(); why != Candidate {
		t.Fatal(why)
	}
	other := e
	other.owner++
	if _, why := other.check(); why != Untrusted {
		t.Fatal("wrong owner")
	}
	other = e
	other.group++
	if _, why := other.check(); why != Untrusted {
		t.Fatal("wrong group")
	}
	other = e
	other.peerGroup++
	raw, _ := offlinerequest.Proposal(testTicket, offlinerequest.Status)
	if _, err := other.submit(context.Background(), raw); !errors.Is(err, offlinerequest.ErrUnavailable) {
		t.Fatal("peer GID")
	}
	c, err := l.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := Packet(c, offlinerequest.MaxBytes); err == nil {
		t.Fatal("sent to wrong peer")
	}
	if os.Chmod(e.path, 0666) != nil {
		t.Fatal("fixture chmod")
	}
	if _, why := e.check(); why != Untrusted {
		t.Fatal("open to others")
	}
}
func TestReviewSocketBoundReceipt(t *testing.T) {
	raw, _ := offlinerequest.Proposal(testTicket, offlinerequest.Start)
	for _, kind := range []string{"ok", "wrong-ticket", "truncated", "extra", "oversized", "lost", "cancelled", "stale"} {
		t.Run(kind, func(t *testing.T) {
			e := tempEndpoint(t)
			l := e.listen(t)
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			done := make(chan struct{})
			go func() {
				defer close(done)
				c, err := l.AcceptUnix()
				if err != nil {
					t.Error(err)
					return
				}
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(3 * time.Second))
				p, err := Peer(c)
				if err != nil || p.Uid != e.owner || p.Pid != int32(os.Getpid()) {
					t.Error("bad kernel identity")
					return
				}
				got, err := Packet(c, offlinerequest.MaxBytes)
				if err != nil || !bytes.Equal(got, raw) {
					t.Error("bad request")
					return
				}
				when := time.Now().UnixMilli()
				if kind == "wrong-ticket" {
					got, _ = offlinerequest.Proposal("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", offlinerequest.Start)
				}
				if kind == "stale" {
					when -= 30000
				}
				reply, err := Encode(got, Receipt{offlinerequest.Start, "running", when})
				if err != nil {
					t.Error(err)
					return
				}
				switch kind {
				case "cancelled":
					cancel()
					return
				case "lost":
					return
				case "truncated":
					reply = reply[:len(reply)-1]
				case "extra":
					reply = append(reply, '\n')
				case "oversized":
					reply = bytes.Repeat(reply, 8)
				}
				if _, err := c.Write(reply); err != nil {
					t.Error(err)
				}
			}()
			result, err := e.submit(ctx, raw)
			<-done
			if kind == "ok" {
				if err != nil || result.Action != "start" || result.State != "running" {
					t.Fatal("verified result missing", err)
				}
			} else if !errors.Is(err, ErrUnknown) || result != (Receipt{}) {
				t.Fatal("ambiguous result disclosed", err)
			}
		})
	}
}
