// prepare/inspect are read-only. The explicit private-pair and private-move
// commands work only with DOWN endpoints in disposable namespaces.
// Only patch-cycle can insert and remove a paired test port on a separately
// enrolled two-bridge OVS instance. It never connects LXC or an uplink.
package main

import (
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"fnos-router/internal/lxcnic"
)

type inspectHold func(context.Context, lxcnic.Receipt, lxcnic.OVSArchiveRef) (lxcnic.OVSHold, error)

func decodeHash(s string, out *[32]byte) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.Decode(out[:], []byte(s))
	return err == nil && *out != [32]byte{} && hex.EncodeToString(out[:]) == s
}

func run(ctx context.Context, args []string, out io.Writer, check func(context.Context, lxcnic.Receipt) error, inspect inspectHold) int {
	usage := func() int {
		fmt.Fprintln(out, "仅限本机只读核查：router-lxc-ovs-lab prepare <实例ID> <偶数修订> <已暂存档案SHA256>")
		fmt.Fprintln(out, "中断核对：router-lxc-ovs-lab inspect <实例ID> <偶数修订> <已暂存档案SHA256> [归档编号 独立留存的归档SHA256]")
		return 2
	}
	if ctx == nil || len(args) != 4 && len(args) != 6 {
		return usage()
	}
	var ref lxcnic.OVSArchiveRef
	switch args[0] {
	case "prepare":
		if len(args) != 4 || check == nil {
			return usage()
		}
	case "inspect":
		if inspect == nil || len(args) == 6 && (!decodeHash(args[4], &ref.Launch) || !decodeHash(args[5], &ref.SHA256)) {
			return usage()
		}
	default:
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
	if e != nil || id == [16]byte{} || hex.EncodeToString(id[:]) != args[1] || !decodeHash(args[3], &h) {
		return usage()
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if ctx.Err() != nil {
		return 2
	}
	r := lxcnic.Receipt{ID: args[1], Phase: lxcnic.Staged, Revision: rev, Digest: h}
	if args[0] == "inspect" {
		return reportHold(ctx, out, r, ref, inspect)
	}
	result := check(ctx, r)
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

func reportHold(ctx context.Context, out io.Writer, r lxcnic.Receipt, ref lxcnic.OVSArchiveRef, inspect inspectHold) int {
	status, err := inspect(ctx, r, ref)
	message := map[lxcnic.OVSHold]string{
		lxcnic.OVSIntentOnly:       "只核实到接入意图，无法判断是否提交。",
		lxcnic.OVSControllerCopy:   "只见协调方的插入回执，缺少监督方副本。",
		lxcnic.OVSSupervisorCopy:   "只见监督方的插入回执，缺少协调方副本。",
		lxcnic.OVSMatchingCopies:   "两份插入回执一致，未见撤回尝试标记。",
		lxcnic.OVSWithdrawalMarker: "已见撤回尝试标记，未核实撤回结果。",
		lxcnic.OVSOrdinaryReadback: "正常撤回的监督读回记录与两份回执相符。",
		lxcnic.OVSLossReadback:     "协调进程异常退出后撤回的监督读回记录与两份回执相符。",
	}[status]
	archived := status == lxcnic.OVSOrdinaryReadback || status == lxcnic.OVSLossReadback
	if err != lxcnic.ErrPending || message == "" || ctx.Err() != nil || archived != (ref != (lxcnic.OVSArchiveRef{})) {
		fmt.Fprintln(out, "无法核实本轮记录。保持隔离，保留现场，不得重试。")
		return 2
	}
	if _, e := fmt.Fprintln(out, message, "仍未结案。未认证来源，当前端口状态未知。保持隔离，禁止重试或清除标记。"); e != nil {
		return 2
	}
	return 3
}

func pairCommand(ctx context.Context, out io.Writer, create func(context.Context) error) int {
	if ctx == nil || ctx.Err() != nil || create == nil || create(ctx) != nil || ctx.Err() != nil {
		fmt.Fprintln(out, "私有双端创建未能完整核验。仅限隔离测试机的本地管理员控制台，禁止据此接网或自动重试。")
		return 2
	}
	if _, err := fmt.Fprintln(out, "已在独立临时网络空间核对一对关闭的 veth，创建进程已退出。未接入宿主或来宾，未接 OVS，未转发流量。"); err != nil {
		return 2
	}
	return 3
}

func moveCommand(ctx context.Context, out io.Writer, move func(context.Context) error) int {
	if ctx == nil || ctx.Err() != nil || move == nil || move(ctx) != nil || ctx.Err() != nil {
		fmt.Fprintln(out, "私有单端迁移未能完整核验。仅限隔离测试机的本地管理员控制台，禁止据此接网或自动重试。")
		return 2
	}
	if _, err := fmt.Fprintln(out, "已核对两个临时网络空间之间的单端迁移，两端均关闭，两个子进程已退出。未接入宿主或来宾，未接 OVS，未转发流量。"); err != nil {
		return 2
	}
	return 3
}

func patchCommand(ctx context.Context, args []string, out io.Writer, check func(context.Context) ([32]byte, error), cycle func(context.Context, [32]byte) error) int {
	if ctx == nil || ctx.Err() != nil {
		return 2
	}
	if len(args) == 1 && args[0] == "patch-check" && check != nil {
		token, err := check(ctx)
		if err != nil || ctx.Err() != nil || token == [32]byte{} {
			fmt.Fprintln(out, "未核实专用双桥、管理员登记或本地控制台；不允许接入。")
			return 2
		}
		if _, err = fmt.Fprintf(out, "仅核实隔离测试双桥，未写入 OVS。单次核对摘要：%x\n", token); err != nil {
			return 2
		}
		return 3
	}
	var token [32]byte
	if len(args) != 2 || args[0] != "patch-cycle" || cycle == nil || !decodeHash(args[1], &token) {
		fmt.Fprintln(out, "仅限另行批准的隔离 OVS：patch-check 或 patch-cycle <本机核对摘要>")
		return 2
	}
	switch cycle(ctx, token) {
	case nil:
		if _, err := fmt.Fprintln(out, "已核对专用双桥的测试端口对接入与撤回。未连接 LXC、物理网口或局域网，未验证转发。"); err != nil {
			return 2
		}
		return 3
	case lxcnic.ErrPatchRemoved:
		fmt.Fprintln(out, "撤回已读回，但未完整核实测试端口生效或控制进程正常结束。保留现场，不得重试。")
	default:
		fmt.Fprintln(out, "未完整核实本次接入与撤回，不能推断端口已清除。保持隔离并保存记录，不得按名称删除或重试。")
	}
	return 2
}

func main() {
	ctx := context.Background()
	if len(os.Args) >= 2 && (os.Args[1] == "patch-check" || os.Args[1] == "patch-cycle") {
		call, stop := signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGHUP, syscall.SIGTERM)
		code := patchCommand(call, os.Args[1:], os.Stderr, lxcnic.CheckIsolatedPatch, lxcnic.RunIsolatedPatch)
		stop()
		os.Exit(code)
	}
	if len(os.Args) == 2 && os.Args[1] == lxcnic.PatchController {
		call, stop := signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGHUP, syscall.SIGTERM)
		err := lxcnic.RunPatchController(call)
		stop()
		if err != nil {
			os.Exit(2)
		}
		return
	}
	if len(os.Args) == 2 {
		switch os.Args[1] {
		case "private-pair":
			os.Exit(pairCommand(ctx, os.Stderr, lxcnic.RunPrivatePair))
		case "private-move":
			os.Exit(moveCommand(ctx, os.Stderr, lxcnic.RunPrivateMove))
		case lxcnic.PrivatePairChild, lxcnic.PrivateMoveSource, lxcnic.PrivateMoveDestination:
			if lxcnic.RunPrivateChild(ctx, os.Args[1]) != nil {
				os.Exit(2)
			}
			return
		}
	}
	os.Exit(run(ctx, os.Args[1:], os.Stderr, lxcnic.CheckOVSLab, lxcnic.InspectOVSHold))
}
