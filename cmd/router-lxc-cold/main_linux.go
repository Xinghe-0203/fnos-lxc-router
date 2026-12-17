// router-lxc-cold is an opt-in, local operator tool. FPK may transport it
// only as inert kit data. Never launch from the panel, service or broker.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"fnos-router/internal/lxclocal"
	"fnos-router/internal/lxcportable"
)

const (
	ledger = "/var/lib/fnos-router-lxc-cold"
	help   = "router-lxc-cold measure-export | review-export | export | review-export-lan | export-lan | verify | restore | preview-lan | review-lan | restore-lan\n只允许本机管理员在控制终端执行；读取固定私有目录中的操作单，measure-export 只测量停机归档容量，版本 4 操作单另核对应用文件，恢复仅生成隔离磁盘。"
)

var (
	denied        = errors.New("未明确核实本机授权、输入、空间或目标状态，操作已拒绝")
	limitExceeded = errors.New("冷备超出操作单或格式上限，未提交；请核对 maxTarBytes、单文件大小和条目数")
	noSpace       = errors.New("无法确认冷备工作空间或可用 inode 充足，未提交；请复核工作卷容量和操作单")
	pending       = errors.New("提交结果待核对：请保留私有目录和本机记录，禁止重试")
)

func main() {
	if len(os.Args) == 2 && (os.Args[1] == "-h" || os.Args[1] == "--help") {
		fmt.Fprintln(os.Stdout, help)
		return
	}
	if err := execute(os.Args[1:]); err != nil {
		// Never reflect arguments, helper errors, paths, IDs, keys or history.
		message := denied
		for _, fixed := range []error{pending, limitExceeded, noSpace, missingLANPin, unsupportedLAN, unavailableLAN, unsupportedSourceLAN, unsupportedApps} {
			if errors.Is(err, fixed) {
				message = fixed
				break
			}
		}
		fmt.Fprintln(os.Stderr, message)
		os.Exit(1)
	}
	if os.Args[1] == "measure-export" {
		return
	}
	if os.Args[1] == "preview-lan" {
		fmt.Fprintln(os.Stderr, "静态参数和旧网络文件摘要相符。未读取或验证备份、核实映射或写入审查记录。逐行差异请用 review-lan 独立核对。")
		return
	}
	fmt.Fprintln(os.Stderr, "操作已完成。请在本机私有目录核对本次记录；未创建或启动实例。")
}

func known(args []string) bool {
	if len(args) != 1 {
		return false
	}
	switch args[0] {
	case "measure-export", "review-export", "export", "review-export-lan", "export-lan", "verify", "restore", "preview-lan", "review-lan", "restore-lan":
		return true
	}
	return false
}

func execute(args []string) error {
	if !known(args) || !localOperator() {
		return denied
	}
	// Private signing material must not be included in an ordinary core dump.
	if syscall.Setrlimit(syscall.RLIMIT_CORE, &syscall.Rlimit{}) != nil {
		return denied
	}
	v, err := openVault(ledger)
	if err != nil {
		return err
	}
	defer v.close()
	parent, err := os.OpenFile(filepath.Dir(ledger), directoryFlags, 0)
	if err != nil {
		return denied
	}
	defer parent.Close()
	var fs syscall.Statfs_t
	if !v.sameMount(parent) || syscall.Fstatfs(int(v.dir.Fd()), &fs) != nil {
		return denied
	}
	switch uint32(fs.Type) {
	case 0xef53, 0x9123683e, 0x58465342: // ext, btrfs, XFS
	default:
		return denied
	}
	sig, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(sig, 10*time.Minute)
	defer cancel()
	return run(ctx, args[0], v, lxclocal.New(), func(limit int64) transfer {
		return lxcportable.Store{Dir: filepath.Join(ledger, "spool"), MaxTarBytes: limit}
	}, time.Now, os.Stdout)
}

func localOperator() bool {
	if os.Getuid() != 0 || os.Geteuid() != 0 || os.Getgid() != 0 || os.Getegid() != 0 {
		return false
	}
	for _, name := range []string{"uid_map", "gid_map"} {
		b, err := os.ReadFile("/proc/self/" + name)
		if err != nil || len(b) > 4096 || strings.Join(strings.Fields(string(b)), " ") != "0 0 4294967295" {
			return false
		}
	}
	for p := ledger; ; p = filepath.Dir(p) {
		st, err := os.Lstat(p)
		if err != nil || !st.IsDir() || st.Mode().Perm()&0022 != 0 || st.Sys().(*syscall.Stat_t).Uid != 0 {
			return false
		}
		if p == "/" {
			break
		}
	}
	tty, err := os.OpenFile("/dev/tty", syscall.O_RDWR|syscall.O_NOCTTY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return false
	}
	defer tty.Close()
	var fg int32
	_, _, e := syscall.Syscall(syscall.SYS_IOCTL, tty.Fd(), syscall.TIOCGPGRP, uintptr(unsafe.Pointer(&fg)))
	return e == 0 && fg > 0 && int(fg) == syscall.Getpgrp()
}
