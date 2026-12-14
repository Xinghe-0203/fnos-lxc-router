// router-lxc-pending is a standalone, root-only observation tool. It never
// consumes a ticket or returns success as an implicit signal to retry.
package main

import (
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"time"

	"fnos-router/internal/lxclocal"
)

type inspector interface {
	DiagnosePending(context.Context, string) (lxclocal.PendingReport, error)
}

func validID(id string) bool {
	if len(id) != 32 {
		return false
	}
	var b [16]byte
	_, err := hex.Decode(b[:], []byte(id))
	return err == nil && b != [16]byte{} && hex.EncodeToString(b[:]) == id
}

func run(ctx context.Context, args []string, uid, euid int, client inspector, out, diag io.Writer) int {
	if uid != 0 || euid != 0 || len(args) != 2 || args[0] != "inspect" || !validID(args[1]) || client == nil {
		fmt.Fprintln(diag, "仅限本机管理员：router-lxc-pending inspect <实例 ID>")
		return 2
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if ctx.Err() != nil {
		return 2
	}
	r, err := client.DiagnosePending(ctx, args[1])
	if err != nil || ctx.Err() != nil {
		fmt.Fprintln(diag, "无法核实待处理记录，请保留现场；没有执行或重试操作。")
		return 2
	}
	b, err := r.MarshalJSON()
	if err != nil || ctx.Err() != nil {
		return 2
	}
	return publish(out, diag, b)
}

func publish(out, diag io.Writer, b []byte) int {
	b = append(b, '\n')
	if n, err := out.Write(b); err != nil || n != len(b) {
		return 2
	}
	fmt.Fprintln(diag, "仅供诊断：待处理状态仍未解除，请勿重试或删除记录。")
	return 3
}

func main() {
	os.Exit(run(context.Background(), os.Args[1:], os.Getuid(), os.Geteuid(), lxclocal.New(), os.Stdout, os.Stderr))
}
