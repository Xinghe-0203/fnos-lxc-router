package main

import (
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"os"
	"runtime"
	"syscall"
	"time"

	"fnos-router/internal/lxclocal"
)

const initUsage = "用法：router-lxc-review --init-storage <管理器PID> <专用UID> <专用GID> <管理器SHA256> <本机核对工具SHA256> <UID基址> <GID基址>。仅首次建立空存储，须独立管理员在本机终端确认。"

func storagePrompt(ctx context.Context, tty console, s setupRequest) bool {
	var nonce [10]byte
	if ctx.Err() != nil {
		return false
	}
	rand.Read(nonce[:])
	answer := fmt.Sprintf("init-storage %d %d %x", s.ids.UIDBase, s.ids.GIDBase, nonce)
	_, err := fmt.Fprintf(tty, "仅为已获准的隔离测试机首次建立空目录和本机锁，不创建容器、不接网。\n"+
		"管理器 PID %d，专用 UID/GID %d/%d；从属 UID/GID 基址 %d/%d。\n"+
		"管理器 SHA256 %x\n本机核对工具 SHA256 %x\n"+
		"目标 /var/lib/fnos-router-lxc 及 /var/lib/fnos-router-lxc-guest-%d。\n"+
		"确认请逐字输入：%s\n> ", s.manager.pid, s.manager.uid, s.manager.gid,
		s.ids.UIDBase, s.ids.GIDBase, s.manager.digest, s.helper, s.ids.GIDBase, answer)
	if err != nil {
		return false
	}
	line, err := readAnswer(ctx, tty)
	return err == nil && line == answer
}

func confirmStorage(ctx context.Context, s setupRequest) bool {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NOCTTY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return false
	}
	defer tty.Close()
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	return isControlTTY(tty) && storagePrompt(ctx, tty, s)
}

type storageAction func(context.Context, lxclocal.Mapping, func() bool, func() bool) (bool, error)

func (c setupChecks) initialize(ctx context.Context, s setupRequest, out io.Writer, action storageAction, confirm func(context.Context, setupRequest) bool) int {
	if reason := c.operator(ctx, &s); reason != "" {
		return storageResult(out, "", reason)
	}
	current := func() bool { return c.unchanged(ctx, &s) }
	created, err := action(ctx, s.ids, func() bool { return current() && confirm(ctx, s) }, current)
	if err != nil {
		return storageResult(out, "", layoutReason(err))
	}
	if !current() || c.layout(ctx, s.ids) != nil || !current() {
		return storageResult(out, "", "storage_pending")
	}
	if created {
		return storageResult(out, "new_empty_storage", "")
	}
	return storageResult(out, "existing_empty_storage", "")
}

func initStorageCLI(ctx context.Context, args []string, out, diag io.Writer) int {
	s, err := setupArgs(args)
	if err != nil {
		fmt.Fprintln(diag, initUsage)
		return 2
	}
	if runtime.GOARCH != "amd64" {
		return storageResult(out, "", "unsupported_architecture")
	}
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	var gateway gatewayPin
	client := lxclocal.New()
	checks := setupChecks{setupConsole, setupImage, gateway.setupManager, setupIdle, client.CheckFreshSetup}
	return checks.initialize(ctx, s, out, client.InitFreshStorage, confirmStorage)
}
