// router-root-service is a foreground, root-owned metadata observer, not a
// web server or a privileged command dispatcher. Only an explicitly installed
// manual FPK launcher starts it, after the package manager is running.
package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
)

const usage = "用法：router-root-service serve <包UID> <包GID> <管理器PID> <管理器SHA256>"

func run(ctx context.Context, args []string, diag io.Writer, start func(context.Context, enrollment) bool) int {
	e, ok := parse(args)
	if !ok {
		fmt.Fprintln(diag, usage)
		return 2
	}
	if ctx.Err() != nil || !start(ctx, e) {
		fmt.Fprintln(diag, "无法核实本机只读服务的身份、通道或退出状态；请保留现场核对。")
		return 1
	}
	return 0
}

// Stdout belongs to the independent launcher. Keep lifecycle evidence
// separate from diagnostics, never print caller arguments or procfs details.
func receipt(w io.Writer, line string) bool {
	n, err := io.WriteString(w, line)
	if err != nil || n != len(line) {
		return false
	}
	if f, ok := w.(*os.File); ok {
		return f.Sync() == nil
	}
	return true
}

func start(ctx context.Context, e enrollment) bool {
	if !rootProcess() {
		return false
	}
	info, err := os.Stdout.Stat()
	if err != nil || info.Mode() != 0600 || info.Size() != 0 {
		return false
	}
	st := info.Sys().(*syscall.Stat_t)
	if st.Uid != 0 || st.Gid != 0 || st.Nlink != 1 {
		return false
	}
	m, ok := e.enroll()
	if !ok || ctx.Err() != nil {
		return false
	}
	if err := protectArchives(archiveRoot, int(e.peer.Gid)); err != nil {
		fmt.Fprintln(os.Stderr, "无法保护容器归档目录，请核对权限")
		return false
	}
	b, ok := listen(e.peer.Gid)
	if !ok {
		return false
	}
	return supervise(ctx, os.Stdout, b, m.current, request{m.peer, inspect})
}

func main() {
	syscall.Umask(0077)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	code := run(ctx, os.Args[1:], os.Stderr, start)
	stop()
	os.Exit(code)
}
