// router-offline is a local administrator-only acceptance tool. It is not
// installed by the FPK and must not be invoked by a web handler or setuid.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"fnos-router/internal/incuslocal"
	"fnos-router/internal/offlinejournal"
)

const help = `用法（独立 Linux 测试机的本地管理员）：
  router-offline reserve <已验证的 Incus 镜像指纹> <本地存储池>
  router-offline status <预留 ID>（只读本地日志，不查实时状态）
  router-offline inspect|create|start|stop <预留 ID>
仅允许关机创建与离线启停，不接网、不安装或删除资源。
出现待处理操作时仅允许 status 或 inspect，不能用重试掩盖未知结果。`

const ledger = "/var/lib/fnos-router-helper"

func main() {
	if err := execute(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func execute(args []string) error {
	if len(args) == 0 || (len(args) == 1 && (args[0] == "--help" || args[0] == "-h")) {
		fmt.Fprintln(os.Stdout, help)
		return nil
	}
	switch args[0] {
	case "reserve":
		if len(args) != 3 {
			return errors.New(help)
		}
	case "status", "inspect", "create", "start", "stop":
		if len(args) != 2 {
			return errors.New(help)
		}
	default:
		return errors.New(help)
	}
	if os.Geteuid() != 0 || os.Getuid() != 0 {
		return errors.New("只能由隔离测试机的本地管理员运行，不向普通 FPK 用户授权")
	}
	if args[0] == "status" {
		return writeStatus(os.Stdout, ledger, args[1])
	}
	s, err := offlinejournal.Open(ledger)
	if err != nil {
		return err
	}
	out := json.NewEncoder(os.Stdout)
	if args[0] == "reserve" {
		id, e := s.Reserve(args[1], args[2])
		if e != nil {
			return e
		}
		return out.Encode(struct {
			ID string `json:"id"`
		}{ID: id})
	}
	cancelCtx, cancelSignal := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancelSignal()
	ctx, cancel := context.WithTimeout(cancelCtx, 2*time.Minute)
	defer cancel()
	res, e := s.Run(ctx, args[1], args[0], incuslocal.New())
	if e != nil {
		if res.Pending != "" {
			fmt.Fprintln(os.Stderr, "待复核动作："+res.Pending)
		}
		return e
	}
	return out.Encode(res)
}

func writeStatus(out io.Writer, root, id string) error {
	st, err := offlinejournal.ReadStatus(root, id)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(st)
}
