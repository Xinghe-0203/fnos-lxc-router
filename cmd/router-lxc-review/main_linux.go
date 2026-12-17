// An opt-in foreground terminal for one native LXC review. The FPK carries
// inert kit data only. Installation, authorization and invocation are
// independent of the package, its HTTP manager and background services.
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

var usage = errors.New("用法：router-lxc-review [--acceptance-input] <管理器PID> <专用UID> <专用GID> <管理器SHA256> {<status|start|stop> <实例ID> | create <新实例ID或new> <登记摘要> <UID基址> <GID基址> | prepared <登记摘要> <UID基址> <GID基址>}；create 和 prepared 另须在本机输入待用磁盘标识。--acceptance-input 仅供首次断网验收的 create/start/stop，标准输出须重定向至 root 独占的 0600 空文件。手动安装身份提示：router-lxc-review --installed <独立核准的管理器SHA256> <status|start|stop> <实例ID>，仍需本机确认。")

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
func parseManager(args []string) (managerRef, error) {
	var m managerRef
	if len(args) != 4 {
		return m, usage
	}
	m.pid = int32(decimal(args[0]))
	m.uid, m.gid = decimal(args[1]), decimal(args[2])
	if m.pid <= 1 || m.uid == 0 || m.gid == 0 || !exactHex(args[3], 32) {
		return m, usage
	}
	hex.Decode(m.digest[:], []byte(args[3]))
	return m, nil
}
func (m managerRef) mapping(uid, gid string) (lxclocal.Mapping, error) {
	ids := lxclocal.Mapping{UIDBase: decimal(uid), GIDBase: decimal(gid)}
	for _, r := range [][2]uint32{{ids.UIDBase, m.uid}, {ids.GIDBase, m.gid}} {
		// Never map the package account into this guest.
		if r[0] < 65536 || uint64(r[0])+65536 >= 1<<32 || (r[1] >= r[0] && r[1]-r[0] < 65536) {
			return lxclocal.Mapping{}, usage
		}
	}
	return ids, nil
}
func parse(args []string) (managerRef, lxclocal.Request, error) {
	var op lxclocal.Request
	if len(args) != 6 && len(args) != 8 && len(args) != 9 {
		return managerRef{}, op, usage
	}
	m, err := parseManager(args[:4])
	if err != nil {
		return m, op, usage
	}
	op.Action = args[4]
	if op.Action == "prepared" {
		if len(args) != 8 || !exactHex(args[5], 32) {
			return m, op, usage
		}
		op.RootfsSHA256 = args[5]
		op.Mapping, err = m.mapping(args[6], args[7])
		return m, op, err
	}
	op.ID = args[5]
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
		op.Mapping, err = m.mapping(args[7], args[8])
		if err != nil {
			return m, op, usage
		}
	default:
		return m, op, usage
	}
	if op.Action == "create" && op.ID == "new" {
		op.ID = lxclocal.NewID()
	}
	if !exactHex(op.ID, 16) {
		return m, op, usage
	}
	return m, op, nil
}

type console interface {
	io.Reader
	io.Writer
	SetReadDeadline(time.Time) error
}

func isControlTTY(tty *os.File) bool {
	st, err := tty.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0 && st.Sys().(*syscall.Stat_t).Rdev == 0x500
}

// Read only from the verified controlling terminal. The disk receipt stays
// out of argv, HTTP, the one-shot socket and the printed challenge.
func preparedInput(ctx context.Context, tty console, op lxclocal.Request) ([32]byte, error) {
	var disk [32]byte
	if op.Action != "create" && op.Action != "prepared" {
		return disk, nil
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	if ctx.Err() != nil {
		return disk, offlinerequest.ErrDeclined
	}
	if _, err := fmt.Fprint(tty, "仅限私有终端，输入可能在本机回显。请在 60 秒内输入另行保存的待用磁盘标识（64 位小写十六进制），不是配方摘要或实例 ID。此步不授权创建。\n> "); err != nil {
		return disk, offlinerequest.ErrDeclined
	}
	line, err := readAnswer(ctx, tty)
	if err != nil || !exactHex(line, 32) || line == op.RootfsSHA256 {
		return disk, offlinerequest.ErrDeclined
	}
	hex.Decode(disk[:], []byte(line))
	return disk, nil
}

func prompt(ctx context.Context, tty console, op lxclocal.Request, r offlinerequest.Review) error {
	meaning := map[string]string{"prepared": "仅核实待用磁盘，不创建或启动容器", "create": "用已准备、独占的离线根目录创建关机容器", "start": "启动断网容器", "stop": "请求正常关机，不强停", "status": "只读核实已绑定的离线容器"}[op.Action]
	if meaning == "" || ctx.Err() != nil || string(r.Action) != op.Action {
		return offlinerequest.ErrDeclined
	}
	var challenge [5]byte
	if _, err := rand.Read(challenge[:]); err != nil {
		return offlinerequest.ErrDeclined
	}
	subject := op.ID
	if op.Action == "prepared" {
		subject = op.RootfsSHA256
		if _, err := fmt.Fprintf(tty, "\n核对票号 %s；动作：%s。\n", r.Ticket, meaning); err != nil {
			return err
		}
	} else if _, err := fmt.Fprintf(tty, "\n核对票号 %s；动作：%s。\n实例 %s；修订 %d；当前核对状态 %s。\n", r.Ticket, meaning, op.ID, r.Target.Revision, r.Target.State); err != nil {
		return err
	}
	expected := fmt.Sprintf("%s %s %x", op.Action, subject, challenge)
	if op.Action == "create" || op.Action == "prepared" {
		if _, err := fmt.Fprintf(tty, "已匹配待用磁盘标识；登记摘要 %s；UID/GID 基址 %d/%d。\n", op.RootfsSHA256, op.Mapping.UIDBase, op.Mapping.GIDBase); err != nil {
			return err
		}
	}
	if _, err := fmt.Fprintf(tty, "本次不会接入网络。确认请逐字输入：%s\n> ", expected); err != nil {
		return err
	}
	line, err := readAnswer(ctx, tty)
	if err != nil || line != expected {
		return offlinerequest.ErrDeclined
	}
	return nil
}

func readAnswer(ctx context.Context, tty console) (string, error) {
	deadline, ok := ctx.Deadline()
	if !ok || ctx.Err() != nil || tty.SetReadDeadline(deadline) != nil {
		return "", offlinerequest.ErrDeclined
	}
	stop := context.AfterFunc(ctx, func() { _ = tty.SetReadDeadline(time.Now()) })
	defer stop()
	in := bufio.NewReader(io.LimitReader(tty, 128))
	line, err := in.ReadString('\n')
	if err != nil || in.Buffered() != 0 || ctx.Err() != nil || !time.Now().Before(deadline) {
		return "", offlinerequest.ErrDeclined
	}
	return line[:len(line)-1], nil
}

func rootTerminal() bool {
	if os.Getuid() != 0 || os.Geteuid() != 0 || os.Getgid() != 0 || os.Getegid() != 0 {
		return false
	}
	status, err := procRecord("/proc/self/status")
	if err != nil || !lxcreview.RootAccount(string(status)) {
		return false
	}
	var st syscall.Stat_t
	return syscall.Stat("/proc/self/exe", &st) == nil && st.Uid == 0 && st.Mode&syscall.S_IFMT == syscall.S_IFREG && st.Mode&06022 == 0
}

func reviewArgs(args []string) (managerRef, lxclocal.Request, bool, error) {
	capture := len(args) != 0 && args[0] == "--acceptance-input"
	if capture {
		args = args[1:]
	}
	m, op, err := parse(args)
	if err != nil || capture && op.Action != "create" && op.Action != "start" && op.Action != "stop" {
		return managerRef{}, lxclocal.Request{}, false, usage
	}
	return m, op, capture, nil
}

func run(ctx context.Context, args []string) error {
	var m managerRef
	var op lxclocal.Request
	var capture bool
	var installed func() bool
	var err error
	if len(args) > 0 && args[0] == "--installed" {
		m, op, installed, err = installedSelection(args, installedSession)
	} else {
		m, op, capture, err = reviewArgs(args)
	}
	if err != nil {
		return err
	}
	if !rootTerminal() || !trustedDir(reviewDir, 0, true) {
		return offlinerequest.ErrUnavailable
	}
	var handoff *runtimeInput
	if capture {
		handoff = bindRuntimeInput(os.Stdout, 0)
		if handoff == nil {
			return errPrivateFile
		}
	}
	current := func() bool { return m.matches() }
	if installed != nil {
		var gateway gatewayPin
		current = func() bool { return installed() && gateway.setupManager(&m) }
	}
	if !m.pinManager() || (installed != nil && !current()) {
		return offlinerequest.ErrUnavailable
	}
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NOCTTY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return offlinerequest.ErrUnavailable
	}
	defer tty.Close()
	if !isControlTTY(tty) {
		return offlinerequest.ErrUnavailable
	}
	disk, err := preparedInput(ctx, tty, op)
	if err != nil {
		return err
	}
	t := terminal{operation: op, prepared: disk, handoff: handoff,
		stillSame: current,
		rendezvous: func(ctx context.Context, deadline time.Time, ticket string, process handler) error {
			if installed != nil && !current() {
				return offlinerequest.ErrUnavailable
			}
			l, err := m.listen()
			if err != nil {
				return offlinerequest.ErrUnavailable
			}
			defer l.Close()
			if ctx.Err() != nil || !time.Now().Before(deadline) {
				return offlinerequest.ErrUnavailable
			}
			if op.Action == "create" {
				if _, err := fmt.Fprintln(tty, "请单独保存以下实例 ID，创建成功后用同一 ID 核实状态和启停。"); err != nil {
					return offlinerequest.ErrUnavailable
				}
			}
			subject := "实例 " + op.ID
			if op.Action == "prepared" {
				subject = "待用磁盘（不创建实例）"
			}
			_, err = fmt.Fprintf(tty, "仅限本次本机核对：%s，动作 %s。\n在已解锁的飞牛面板选择同一动作并输入一次性票号：%s\n自预检开始不足 60 秒有效，仍需在此终端逐项确认。\n", subject, op.Action, ticket)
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
	if op.Action == "prepared" {
		t.checkDisk = lxclocal.New().CheckPrepared
	} else {
		t.backend = lxclocal.New()
	}
	result, err := t.run(ctx)
	if err != nil {
		return err
	}
	if handoff != nil {
		return handoff.write(op, result)
	}
	return writeReceipt(os.Stdout, result)
}

func writeReceipt(w io.Writer, result proof) error {
	if json.NewEncoder(w).Encode(struct {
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
	if len(os.Args) > 1 && os.Args[1] == "--init-storage" {
		os.Exit(initStorageCLI(ctx, os.Args[2:], os.Stdout, os.Stderr))
	}
	if len(os.Args) > 1 && os.Args[1] == "--check-setup" {
		os.Exit(setupCLI(ctx, os.Args[2:], os.Stdout, os.Stderr))
	}
	if err := run(ctx, os.Args[1:]); err != nil {
		if err != usage && err != errPrivateFile && err != offlinerequest.ErrDeclined && err != offlinerequest.ErrUnavailable && err != offlinerequest.ErrInvalid {
			err = lxcreview.ErrUnknown
		}
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
