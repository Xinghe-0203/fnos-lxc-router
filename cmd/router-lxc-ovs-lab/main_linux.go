// router-lxc-ovs-lab checks the two private stores only. This separate
// command cannot supply authority, run a controller or contact a switch.
package main

import (
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"strconv"
	"time"

	"fnos-router/internal/lxcnic"
)

func run(ctx context.Context, args []string, out io.Writer, check func(context.Context, lxcnic.Receipt) error) int {
	usage := func() int {
		fmt.Fprintln(out, "仅限本机只读核查：router-lxc-ovs-lab prepare <实例ID> <偶数修订> <已暂存档案SHA256>")
		return 2
	}
	if len(args) != 4 || args[0] != "prepare" || ctx == nil || check == nil {
		return usage()
	}
	rev, err := strconv.ParseUint(args[2], 10, 64)
	var id [16]byte
	var h [32]byte
	if err != nil || rev < 4 || rev%2 != 0 || strconv.FormatUint(rev, 10) != args[2] ||
		len(args[1]) != 32 || len(args[3]) != 64 {
		return usage()
	}
	_, e := hex.Decode(id[:], []byte(args[1]))
	_, f := hex.Decode(h[:], []byte(args[3]))
	if e != nil || f != nil || id == [16]byte{} || h == [32]byte{} ||
		hex.EncodeToString(id[:]) != args[1] || hex.EncodeToString(h[:]) != args[3] {
		return usage()
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if ctx.Err() != nil {
		return 2
	}
	result := check(ctx, lxcnic.Receipt{ID: args[1], Phase: lxcnic.Staged, Revision: rev, Digest: h})
	if ctx.Err() != nil {
		return 2
	}
	switch result {
	case lxcnic.ErrNoLabProvider:
		fmt.Fprintln(out, "档案和独立监督目录匹配。", lxcnic.ErrNoLabProvider)
	case lxcnic.ErrPending:
		fmt.Fprintln(out, "仍有未决记录，须保持隔离并保留现场，不得删除标记或重试。")
	case lxcnic.ErrChanged:
		fmt.Fprintln(out, "已暂存档案与给定回执不符，不能进入隔离演练。")
	case lxcnic.ErrBusy:
		fmt.Fprintln(out, "档案正被使用，未取得独立复核结果。")
	default:
		fmt.Fprintln(out, "无法核实管理员身份、私有目录或回执。未执行接网操作。")
		return 2
	}
	return 3
}
func main() { os.Exit(run(context.Background(), os.Args[1:], os.Stderr, lxcnic.CheckOVSLab)) }
