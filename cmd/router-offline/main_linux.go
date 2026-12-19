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
	"fnos-router/internal/offlinediag"
	"fnos-router/internal/offlinejournal"
)

const help = `用法（独立 Linux 测试机的本地管理员）：
  router-offline check-detached <Incus 证书 SHA256> <实验实例 UUID> <镜像 SHA256> <池>
    仅读 fnos-router-lab 关机配置，不证明实际 OVS 隔离，不授权启停或挂网。
  router-offline maintenance hold|status
  router-offline maintenance release <本次 holdId>
  router-offline reserve <已验证的 Incus 镜像指纹> <本地存储池>
  router-offline status <预留 ID>（只读本地日志，不查实时状态）
  router-offline diagnostic <预留 ID>（只读脱敏诊断，不作为维护或升级凭证）
  router-offline panel-pin <预留 ID>（显式登记前单独核对，不写面板文件）
  router-offline panel-sample <预留 ID>（单次核对，只输出非实时快照）
  router-offline inspect|create|start|stop <预留 ID>
  router-offline reconcile <预留 ID> <create|start|stop> <已核对的 UUID> <inspect 返回的 review>
维护暂停仅限制本机执行器写入（含 stop 和 reconcile），不会关机或授权升级、恢复。
仅允许关机创建与离线启停，不接网、不安装或删除资源。
待处理时先用 status 和 inspect 核查。reconcile 只读核对 Incus、更新本机记录，不重发操作。`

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
	var maintenance maintenanceCommand
	switch args[0] {
	case "maintenance":
		maintenance = parseMaintenance(args[1:])
		if maintenance == nil {
			return errors.New(help)
		}
	case "reserve":
		if len(args) != 3 {
			return errors.New(help)
		}
	case "reconcile", "check-detached":
		if len(args) != 5 {
			return errors.New(help)
		}
	case "status", "diagnostic", "panel-pin", "panel-sample", "inspect", "create", "start", "stop":
		if len(args) != 2 {
			return errors.New(help)
		}
	default:
		return errors.New(help)
	}
	if os.Geteuid() != 0 || os.Getuid() != 0 {
		return errors.New("只能由隔离测试机的本地管理员运行，不向普通 FPK 用户授权")
	}
	if maintenance != nil {
		return maintenance.write(os.Stdout, ledger)
	}
	if args[0] == "status" {
		return writeStatus(os.Stdout, ledger, args[1])
	}
	cancelCtx, cancelSignal := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancelSignal()
	ctx, cancel := context.WithTimeout(cancelCtx, 2*time.Minute)
	defer cancel()
	if args[0] == "check-detached" {
		return writeDetached(ctx, os.Stdout, args[1:], incuslocal.New().CheckDetached)
	}
	if args[0] == "panel-pin" || args[0] == "panel-sample" {
		return writePanelObservation(ctx, os.Stdout, ledger, args[1], args[0] == "panel-pin", incuslocal.New().InspectSettled)
	}
	if args[0] == "diagnostic" {
		return writeDiagnostic(ctx, os.Stdout, ledger, args[1], incuslocal.New().InspectSettled)
	}
	if args[0] == "reconcile" {
		return reconcile(ctx, os.Stdout, ledger, args, incuslocal.New().InspectSettled)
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

func reconcile(ctx context.Context, out io.Writer, root string, args []string, probe offlinejournal.Probe) error {
	result, err := offlinejournal.Reconcile(ctx, root, args[1], args[2], args[3], args[4], probe)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(result)
}

// These commands do not construct an Incus client or accept a ledger path.
type maintenanceCommand func(string) (offlinejournal.MaintenanceStatus, error)

func parseMaintenance(args []string) maintenanceCommand {
	switch {
	case len(args) == 1 && args[0] == "hold":
		return offlinejournal.Hold
	case len(args) == 1 && args[0] == "status":
		return offlinejournal.ReadMaintenance
	case len(args) == 2 && args[0] == "release":
		id := args[1]
		return func(root string) (offlinejournal.MaintenanceStatus, error) {
			return offlinejournal.Release(root, id)
		}
	default:
		return nil
	}
}

func (cmd maintenanceCommand) write(out io.Writer, root string) error {
	st, err := cmd(root)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(st)
}

func writeDiagnostic(ctx context.Context, out io.Writer, root, id string, probe offlinejournal.Probe) error {
	snapshot := offlinejournal.Diagnostic(ctx, root, id, probe)
	line, err := offlinediag.Encode(snapshot, time.Now())
	if err != nil {
		return err
	}
	n, err := out.Write(line)
	if err != nil || n != len(line) {
		return errors.New("未能完整写出脱敏诊断")
	}
	return nil
}

func writeDetached(ctx context.Context, out io.Writer, args []string, check func(context.Context, incuslocal.DetachedPin) error) error {
	if len(args) != 4 {
		return errors.New(help)
	}
	p := incuslocal.DetachedPin{ServerSHA256: args[0], InstanceUUID: args[1], ImageSHA256: args[2], Pool: args[3]}
	if err := check(ctx, p); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	const result = `{"scope":"incus-detached-config-only","guest":"stopped","nic":"detached","ovsTopology":"unverified","authorized":false}` + "\n"
	if n, err := io.WriteString(out, result); err != nil || n != len(result) {
		return errors.New("未能完整写出实验配置核对结果")
	}
	return nil
}
