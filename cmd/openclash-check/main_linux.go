// openclash-check is a standalone, read-only inventory check, not an installer.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"fnos-router/internal/openclashmeta"
)

const usage = `用法：openclash-check --cache-dir <离线 downloads 目录的绝对路径> --rootfs-sha256 <已审查的派生包摘要>
仅核对固定 iStoreOS 样本与 OpenClash 0.48.002 的软件包记录，不安装、不启动、不接网。
只输出清单：0 无缺项，3 存在缺项；1 核验失败，2 参数错误。任何结果都不表示服务可用。`

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	cancel()
	os.Exit(code)
}

func run(ctx context.Context, args []string, out, diag io.Writer) int {
	if len(args) == 1 && (args[0] == "--help" || args[0] == "-h") {
		fmt.Fprintln(out, usage)
		return 0
	}
	// No positional arguments, duplicate pins, URLs or echoed input.
	if len(args) != 4 {
		fmt.Fprintln(diag, usage)
		return 2
	}
	fields := map[string]string{args[0]: args[1], args[2]: args[3]}
	dir, pin := fields["--cache-dir"], fields["--rootfs-sha256"]
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || pin == "" {
		fmt.Fprintln(diag, usage)
		return 2
	}
	r, err := openclashmeta.Check(ctx, dir, pin)
	if err != nil {
		fmt.Fprintln(diag, err)
		return 1
	}
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	if enc.Encode(r) != nil {
		fmt.Fprintln(diag, "无法写出清单")
		return 1
	}
	if len(r.MissingDeclared)+len(r.MissingFirewall4) > 0 {
		return 3
	}
	return 0
}
