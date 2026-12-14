// An opt-in foreground terminal for a single native LXC operation. Never
// part of the HTTP manager or FPK, never installed as a background service.
package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"fnos-router/internal/lxclocal"
	"fnos-router/internal/lxcreview"
	"fnos-router/internal/offlinerequest"
)

var usage = errors.New("用法：router-lxc-review <管理器PID> <专用UID> <专用GID> <管理器SHA256> <status|create|start|stop> <实例ID> [创建专用：rootfs摘要 UID基址 GID基址]")

func decimal(s string) uint32 {
	n, err := strconv.ParseUint(s, 10, 32)
	if err != nil || n == 0 || n >= 1<<32-1 || strconv.FormatUint(n, 10) != s {
		return 0
	}
	return uint32(n)
}
func exactHex(s string, n int) bool {
	if len(s) != 2*n {
		return false
	}
	b, err := hex.DecodeString(s)
	if err != nil || hex.EncodeToString(b) != s {
		return false
	}
	for _, v := range b {
		if v != 0 {
			return true
		}
	}
	return false
}
func parse(args []string) (managerRef, lxclocal.Request, error) {
	var m managerRef
	var op lxclocal.Request
	if len(args) != 6 && len(args) != 9 {
		return m, op, usage
	}
	m.pid = int32(decimal(args[0]))
	m.uid, m.gid = decimal(args[1]), decimal(args[2])
	if m.pid <= 1 || m.uid == 0 || m.gid == 0 || !exactHex(args[3], 32) || !exactHex(args[5], 16) {
		return m, op, usage
	}
	hex.Decode(m.digest[:], []byte(args[3]))
	op.Action, op.ID = args[4], args[5]
	switch op.Action {
	case "status", "start", "stop":
		if len(args) != 6 {
			return m, op, usage
		}
	case "create":
		if len(args) != 9 || !exactHex(args[6], 32) {
			return m, op, usage
		}
		op.RootfsSHA256 = args[6]
		op.Mapping = lxclocal.Mapping{UIDBase: decimal(args[7]), GIDBase: decimal(args[8])}
		for _, r := range [][2]uint32{{op.Mapping.UIDBase, m.uid}, {op.Mapping.GIDBase, m.gid}} {
			// Never map the package account into this guest.
			if r[0] < 65536 || uint64(r[0])+65536 >= 1<<32 || (r[1] >= r[0] && r[1]-r[0] < 65536) {
				return m, op, usage
			}
		}
	default:
		return m, op, usage
	}
	return m, op, nil
}

type console interface {
	io.Reader
	io.Writer
	SetReadDeadline(time.Time) error
}

func prompt(ctx context.Context, tty console, op lxclocal.Request, r offlinerequest.Review) error {
	meaning := map[string]string{"create": "用已准备、独占的离线根目录创建关机容器", "start": "启动断网容器", "stop": "请求正常关机，不强停", "status": "只读核实已绑定的离线容器"}[op.Action]
	if meaning == "" || ctx.Err() != nil || string(r.Action) != op.Action {
		return offlinerequest.ErrDeclined
	}
	var challenge [5]byte
	if _, err := rand.Read(challenge[:]); err != nil {
		return offlinerequest.ErrDeclined
	}
	expected := fmt.Sprintf("%s %s %x", op.Action, op.ID, challenge)
	if _, err := fmt.Fprintf(tty, "\n核对票号 %s；动作：%s。\n实例 %s；修订 %d；当前核对状态 %s。\n", r.Ticket, meaning, op.ID, r.Target.Revision, r.Target.State); err != nil {
		return err
	}
	if op.Action == "create" {
		if _, err := fmt.Fprintf(tty, "根目录摘要 %s；UID/GID 基址 %d/%d。\n", op.RootfsSHA256, op.Mapping.UIDBase, op.Mapping.GIDBase); err != nil {
			return err
		}
	}
	if _, err := fmt.Fprintf(tty, "本次不会接入网络。确认请逐字输入：%s\n> ", expected); err != nil {
		return err
	}
	deadline, ok := ctx.Deadline()
	if !ok || tty.SetReadDeadline(deadline) != nil {
		return offlinerequest.ErrDeclined
	}
	stop := context.AfterFunc(ctx, func() { _ = tty.SetReadDeadline(time.Now()) })
	defer stop()
	line, err := bufio.NewReader(io.LimitReader(tty, 128)).ReadString('\n')
	if err != nil || ctx.Err() != nil || line != expected+"\n" {
		return offlinerequest.ErrDeclined
	}
	return nil
}

func rootTerminal() bool {
	if os.Getuid() != 0 || os.Geteuid() != 0 || os.Getgid() != 0 || os.Getegid() != 0 {
		return false
	}
	status, err := os.ReadFile("/proc/self/status")
	if err != nil || !lxcreview.RootAccount(string(status)) {
		return false
	}
	var st syscall.Stat_t
	return syscall.Stat("/proc/self/exe", &st) == nil && st.Uid == 0 && st.Mode&syscall.S_IFMT == syscall.S_IFREG && st.Mode&06022 == 0
}

func run(ctx context.Context, args []string) error {
	m, op, err := parse(args)
	if err != nil {
		return err
	}
	if !rootTerminal() || !trustedDir(reviewDir, 0, true) {
		return offlinerequest.ErrUnavailable
	}
	m.birth = m.born()
	m.binary, err = os.Stat(m.proc("exe"))
	if err != nil || !m.matches() {
		return offlinerequest.ErrUnavailable
	}
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NOCTTY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return offlinerequest.ErrUnavailable
	}
	defer tty.Close()
	st, err := tty.Stat()
	if err != nil || st.Mode()&os.ModeCharDevice == 0 || st.Sys().(*syscall.Stat_t).Rdev != 0x500 {
		return offlinerequest.ErrUnavailable
	}
	t := terminal{backend: lxclocal.New(), operation: op, stillSame: m.matches,
		rendezvous: func(ctx context.Context, deadline time.Time, ticket string, process handler) error {
			l, err := m.listen()
			if err != nil {
				return offlinerequest.ErrUnavailable
			}
			defer l.Close()
			if ctx.Err() != nil || !time.Now().Before(deadline) {
				return offlinerequest.ErrUnavailable
			}
			_, err = fmt.Fprintf(tty, "仅限本次本机核对：实例 %s，动作 %s。\n在已解锁的飞牛面板选择同一动作并输入一次性票号：%s\n自预检开始不足 60 秒有效，仍需在此终端逐项确认。\n", op.ID, op.Action, ticket)
			if err != nil {
				return offlinerequest.ErrUnavailable
			}
			return exchange(ctx, l, deadline, m.peer, process)
		},
		consume: func(ticket string) error {
			if !trustedDir(reviewDir, 0, true) {
				return offlinerequest.ErrUnavailable
			}
			return burn(reviewDir, ticket)
		},
		confirm: func(ctx context.Context, r offlinerequest.Review) error { return prompt(ctx, tty, op, r) },
	}
	result, err := t.run(ctx)
	if err != nil {
		return err
	}
	if json.NewEncoder(os.Stdout).Encode(struct {
		proof
		OperatorRole string `json:"operatorRole"`
	}{result, "root"}) != nil {
		return lxcreview.ErrUnknown
	}
	return nil
}
func main() {
	syscall.Umask(0077)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil {
		if err != usage && err != offlinerequest.ErrDeclined && err != offlinerequest.ErrUnavailable && err != offlinerequest.ErrInvalid {
			err = lxcreview.ErrUnknown
		}
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
