// Inventory flags are always read-only. The separate, exact local command
// is never selected by those flags, by the FPK server or by HTTP.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"fnos-router/internal/lxcportable"
	"fnos-router/internal/lxcseed"
	"fnos-router/internal/openclashmeta"
)

const usage = `用法：openclash-check --cache-dir <离线 downloads 目录的绝对路径> --rootfs-sha256 <已审查的派生包摘要>
可选：在末尾加 --ruby24-index-dir <24 版离线索引目录的绝对路径>，核验原生签名及 11 个依赖实包。
上述选项仅核对固定 iStoreOS 样本与 OpenClash 0.48.002 的软件包记录，不安装、不启动、不接网。
只输出清单：0 未发现缺项，3 缺包或 APK 来宾密钥核验未通过；1 核验失败，2 参数错误。任何核验结果均不放行安装。
独立管理命令：openclash-check provision-lxc24（仅前台本机管理员，须独立授权；缺受信发行组合时拒绝）。`

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	cancel()
	os.Exit(code)
}

func run(ctx context.Context, args []string, out, diag io.Writer) int {
	if len(args) == 1 && (args[0] == "--help" || args[0] == "-h") {
		fmt.Fprintln(out, usage)
		return 0
	}
	if len(args) == 1 && args[0] == "provision-lxc24" {
		_, err := openclashmeta.ProvisionConsoleLXC24(ctx, (lxcportable.IStoreSeed{Major: lxcseed.IStore24}).Inspect)
		switch {
		case err == nil:
			fmt.Fprintln(out, "已核对离线安装回执；未启动服务，未接网。")
			return 0
		case errors.Is(err, openclashmeta.ErrUnconfirmed):
			fmt.Fprintln(diag, openclashmeta.ErrUnconfirmed)
			return 4
		case errors.Is(err, openclashmeta.ErrTrust):
			fmt.Fprintln(diag, openclashmeta.ErrTrust)
		case errors.Is(err, openclashmeta.ErrMedia):
			fmt.Fprintln(diag, openclashmeta.ErrMedia)
		default:
			fmt.Fprintln(diag, openclashmeta.ErrDeclined)
		}
		return 1
	}
	// No positional arguments, duplicate pins, URLs or echoed input.
	if len(args) != 4 && (len(args) != 6 || args[4] != "--ruby24-index-dir" || !filepath.IsAbs(args[5]) || filepath.Clean(args[5]) != args[5]) {
		fmt.Fprintln(diag, usage)
		return 2
	}
	fields := map[string]string{args[0]: args[1], args[2]: args[3]}
	dir, pin := fields["--cache-dir"], fields["--rootfs-sha256"]
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || pin == "" {
		fmt.Fprintln(diag, usage)
		return 2
	}
	var r openclashmeta.Report
	var err error
	if len(args) == 6 {
		r, err = openclashmeta.CheckRuby24(ctx, dir, pin, args[5])
	} else {
		r, err = openclashmeta.Check(ctx, dir, pin)
	}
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
	if r.HasGaps() {
		return 3
	}
	return 0
}
