package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"syscall"
	"time"

	"fnos-router/internal/lxcreview"
	"fnos-router/internal/lxcroot"
)

type binding struct {
	listener *net.UnixListener
	created  bool
	gid      uint32
	pin      lxcroot.Pin
}

func listen(gid uint32) (*binding, bool) {
	if !lxcroot.ProtectedRun() {
		return nil, false
	}
	created := false
	if err := os.Mkdir(lxcroot.Directory, 0700); err == nil {
		created = true
		if os.Lchown(lxcroot.Directory, 0, int(gid)) != nil || os.Chmod(lxcroot.Directory, 0710) != nil {
			return nil, false
		}
	} else if !errors.Is(err, os.ErrExist) {
		return nil, false
	}
	if !lxcroot.DirectoryReady(gid) {
		return nil, false
	}
	// Bind never removes an existing entry. Disable Go's unconditional
	// unlink-on-close: a replacement must remain untouched for inspection.
	l, err := net.ListenUnix("unixpacket", &net.UnixAddr{Net: "unixpacket", Name: lxcroot.Socket})
	if err != nil {
		return nil, false
	}
	l.SetUnlinkOnClose(false)
	var before, after syscall.Stat_t
	if syscall.Lstat(lxcroot.Socket, &before) != nil || before.Uid != 0 || before.Nlink != 1 ||
		before.Mode&syscall.S_IFMT != syscall.S_IFSOCK || before.Mode&0077 != 0 ||
		os.Lchown(lxcroot.Socket, 0, int(gid)) != nil || os.Chmod(lxcroot.Socket, 0660) != nil {
		_ = l.Close()
		return nil, false
	}
	pin, ok := lxcroot.Observe(gid)
	if !ok || syscall.Lstat(lxcroot.Socket, &after) != nil || before.Dev != after.Dev || before.Ino != after.Ino {
		_ = l.Close()
		return nil, false
	}
	return &binding{listener: l, created: created, gid: gid, pin: pin}, true
}

func (b *binding) current() bool {
	pin, ok := lxcroot.Observe(b.gid)
	return ok && pin == b.pin
}

func (b *binding) drain() bool {
	if b.listener.Close() != nil || !b.current() {
		return false
	}
	// Pin the directory through unlink (which changes its ctime). Do not
	// leave a package-specific GID behind on clean first-launch shutdown.
	dir, err := os.OpenFile(lxcroot.Directory, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return false
	}
	defer dir.Close()
	if !b.current() || syscall.Unlink(lxcroot.Socket) != nil || !lxcroot.DirectoryReady(b.gid) {
		return false
	}
	_, err = os.Lstat(lxcroot.Socket)
	return errors.Is(err, os.ErrNotExist) && (!b.created || removeOwnedEmpty(dir))
}

// The service never cleans up a preexisting directory. Keep the original
// descriptor open so a removed inode cannot be recycled under the same name.
// Rmdir never deletes contents, symlinks or another kind of file.
func removeOwnedEmpty(dir *os.File) bool {
	before, err := dir.Stat()
	if err != nil || !before.IsDir() {
		return false
	}
	after, err := os.Lstat(dir.Name())
	if err != nil || !os.SameFile(before, after) || syscall.Rmdir(dir.Name()) != nil {
		return false
	}
	_, err = os.Lstat(dir.Name())
	return errors.Is(err, os.ErrNotExist)
}

type endpoint interface {
	current() bool
	drain() bool
	next(context.Context, func() bool, request) bool
}

// One active client at a time, short accept/read deadlines, no queued work
// after a stop signal. A departure of the bound manager is terminal, never
// an invitation for another process with the same credentials to take over.
func supervise(ctx context.Context, out io.Writer, b endpoint, manager func() bool, req request) bool {
	valid := func() bool { return ctx.Err() == nil && b.current() && manager() }
	ok := valid() && receipt(out, "ready\n")
	for ok && ctx.Err() == nil && manager() {
		ok = b.current() && b.next(ctx, valid, req)
	}
	return b.drain() && ok && receipt(out, "stopped\n")
}

func (b *binding) next(ctx context.Context, valid func() bool, req request) bool {
	if b.listener.SetDeadline(time.Now().Add(time.Second)) != nil {
		return false
	}
	c, err := b.listener.AcceptUnix()
	if err != nil {
		return errors.Is(err, os.ErrDeadlineExceeded)
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	if c.SetDeadline(time.Now().Add(750*time.Millisecond)) != nil {
		return ctx.Err() != nil
	}
	who, err := lxcreview.Peer(c)
	if err != nil || who != req.peer || !valid() {
		return true
	}
	if !enableCredentials(c) {
		return ctx.Err() != nil
	}
	req.reply(ctx, c, valid)
	return true
}

func enableCredentials(c *net.UnixConn) bool {
	raw, err := c.SyscallConn()
	if err != nil {
		return false
	}
	var inner error
	return raw.Control(func(fd uintptr) {
		inner = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_PASSCRED, 1)
	}) == nil && inner == nil
}

// SO_PEERCRED pins the connecting manager; SCM_CREDENTIALS also verifies the
// actual writer in case the connected descriptor was subsequently passed.
func sender(oob []byte, flags int, want syscall.Ucred) bool {
	msgs, err := syscall.ParseSocketControlMessage(oob)
	// Linux installs received descriptors even when the frame is rejected.
	for _, m := range msgs {
		if m.Header.Level == syscall.SOL_SOCKET && m.Header.Type == syscall.SCM_RIGHTS && len(m.Data)%4 == 0 {
			fds, _ := syscall.ParseUnixRights(&m)
			for _, fd := range fds {
				_ = syscall.Close(fd)
			}
		}
	}
	if err != nil || flags&^syscall.MSG_CMSG_CLOEXEC != 0 || len(msgs) != 1 ||
		len(oob) != syscall.CmsgSpace(syscall.SizeofUcred) || len(msgs[0].Data) != syscall.SizeofUcred {
		return false
	}
	u, err := syscall.ParseUnixCredentials(&msgs[0])
	return err == nil && u != nil && *u == want
}

type channel interface {
	ReadMsgUnix([]byte, []byte) (int, int, int, *net.UnixAddr, error)
	Write([]byte) (int, error)
}

type request struct {
	peer    syscall.Ucred
	inspect func() lxcroot.Status
}

func (r request) reply(ctx context.Context, c channel, valid func() bool) {
	if n, err := c.Write([]byte(lxcroot.Hello)); err != nil || n != len(lxcroot.Hello) {
		return
	}
	raw := make([]byte, lxcroot.MaxRequest+1)
	oob := make([]byte, syscall.CmsgSpace(syscall.SizeofUcred))
	n, m, flags, _, err := c.ReadMsgUnix(raw, oob)
	if m < 0 || m > len(oob) || !sender(oob[:m], flags, r.peer) || err != nil ||
		n <= 0 || n > lxcroot.MaxRequest || flags&(syscall.MSG_TRUNC|syscall.MSG_CTRUNC) != 0 || !valid() {
		return
	}
	request := string(raw[:n])
	if request == lxcroot.Request {
		report := r.inspect()
		if valid() {
			_, _ = c.Write(report.Packet())
		}
		return
	}
	if !strings.HasPrefix(request, lxcroot.CommandPrefix) {
		return
	}
	payload := strings.TrimPrefix(request, lxcroot.CommandPrefix)
	var cmd lxcroot.Command
	if json.Unmarshal([]byte(payload), &cmd) != nil {
		return
	}
	if setter, ok := c.(interface{ SetDeadline(time.Time) error }); ok {
		_ = setter.SetDeadline(time.Now().Add(lxcroot.ArchiveWait))
	}
	// The connection carries exactly one request. EOF (or another frame)
	// cancels work that has not crossed its commit point.
	if conn, ok := c.(*net.UnixConn); ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithCancel(ctx)
		defer cancel()
		go func() {
			var extra [1]byte
			_, _ = conn.Read(extra[:])
			cancel()
		}()
	}
	res := commandResult(ctx, cmd, int(r.peer.Gid))
	body, err := json.Marshal(res)
	if err != nil || !valid() {
		return
	}
	if len(body)+len(lxcroot.CommandPrefix) > lxcroot.MaxResponse {
		body, _ = json.Marshal(lxcroot.Result{Error: "响应超过本机通道容量，请缩小查询范围"})
	}
	_, _ = c.Write(append([]byte(lxcroot.CommandPrefix), body...))
}
