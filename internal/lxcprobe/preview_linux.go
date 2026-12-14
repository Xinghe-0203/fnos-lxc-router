package lxcprobe

import (
	"context"
	"errors"
	"fmt"
	"os/user"
	"slices"
	"strconv"
	"strings"

	"fnos-router/internal/guest"
)

// Plan is a descriptive proposal only. It is neither an LXC config nor an
// executable script. No client field can request a command or a mount.
type Plan struct {
	Backend      string           `json:"backend"`
	Bridge       string           `json:"bridge"`
	Isolated     bool             `json:"isolated"`
	Unprivileged bool             `json:"unprivileged"`
	UIDMap       string           `json:"uidMap"`
	GIDMap       string           `json:"gidMap"`
	Steps        []string         `json:"steps"`
	Warnings     []string         `json:"warnings"`
	Rollback     []string         `json:"rollback"`
	Network      *NetworkEvidence `json:"network,omitempty"`
}

func Preview(ctx context.Context, bridge string) (Plan, error) {
	return host().preview(ctx, bridge, nil)
}

// PreviewNetwork includes local network evidence for this candidate only.
// The returned plan is never executable, even when no matches were seen.
func PreviewNetwork(ctx context.Context, bridge string, n guest.Network) (Plan, error) {
	return host().preview(ctx, bridge, &n)
}

func (r FPKReader) PreviewNetwork(ctx context.Context, bridge string, n guest.Network) (Plan, error) {
	p, err := r.src.preview(ctx, bridge, &n)
	if err == nil {
		p.Warnings = append(p.Warnings, incusNotProbed)
	}
	return p, err
}

func (s source) preview(ctx context.Context, bridge string, n *guest.Network) (Plan, error) {
	if err := ctx.Err(); err != nil {
		return Plan{}, err
	}
	if !bridgeName.MatchString(bridge) || bridge == "lo" {
		return Plan{}, errors.New("请选择有效 OVS 网桥")
	}
	if n != nil {
		if err := guest.Validate(*n); err != nil {
			return Plan{}, err
		}
	}
	report := s.probe(ctx)
	if e := ctx.Err(); e != nil {
		return Plan{}, e
	}
	var name, uid string
	if report.Backend == "lxc" {
		if u, e := user.Current(); e == nil {
			name, uid = u.Username, u.Uid
		}
	}
	p, err := s.plan(report, bridge, name, uid)
	if err != nil || n == nil {
		return p, err
	}
	for _, link := range report.BridgeLinks {
		if link.Bridge != bridge {
			continue
		}
		evidence, err := s.network(ctx, link, *n)
		if err != nil {
			return Plan{}, err
		}
		p.Network = &evidence
		p.Warnings = append(p.Warnings, evidence.warnings()...)
		return p, nil
	}
	return Plan{}, errors.New("本次预览缺少所选 OVS 网桥的链路记录")
}

func (s source) plan(r Report, bridge, name, uid string) (Plan, error) {
	if !bridgeName.MatchString(bridge) || bridge == "lo" || !slices.Contains(r.Bridges, bridge) {
		return Plan{}, errors.New("未能在当前宿主机核实所选 OVS 网桥")
	}
	p := Plan{Backend: r.Backend, Bridge: bridge, Isolated: true, Unprivileged: true, Warnings: []string{
		"仅预览，未创建容器、分配 UID/GID、接入网桥或修改宿主。",
		"共享宿主内核；未验证 rootfs、映射空闲情况、TUN 授权及 OpenClash 转发。",
	}}
	if !r.Ready {
		var absent, unverified []string
		for _, c := range r.Checks {
			if c.Optional || c.OK {
				continue
			}
			if c.Status == missing {
				absent = append(absent, c.ID)
			} else {
				unverified = append(unverified, c.ID)
			}
		}
		if len(absent) != 0 {
			p.Warnings = append(p.Warnings, "当前缺项："+strings.Join(absent, "、")+"。")
		}
		if len(unverified) != 0 {
			p.Warnings = append(p.Warnings, "待核实："+strings.Join(unverified, "、")+"。")
		}
		p.Warnings = append(p.Warnings, "请先复核缺项，不要通过启用特权模式或共享宿主网络绕过限制。")
	}
	switch r.Backend {
	case "incus":
		p.Warnings = append(p.Warnings, "Incus 系统套接字具有宿主管理权限，不应转发到面板或挂载给来宾。")
		p.UIDMap = "由 Incus 隔离分配 65536 个 UID（待核实）"
		p.GIDMap = "由 Incus 隔离分配 65536 个 GID（待核实）"
		p.Steps = append(p.Steps, "拟用 Incus 非特权容器、独立 ID 映射及无继承网卡的专用配置。")
	case "lxc":
		if uid != "0" {
			if flag, e := s.text("proc/sys/kernel/unprivileged_userns_clone"); e == nil && flag == "0" {
				p.Warnings = append(p.Warnings, "当前策略禁止普通账户创建用户命名空间，停止规划，不自动放宽内核策略。")
			}
			p.Warnings = append(p.Warnings, "未核实 lxc-user-nic 和 lxc-usernet 对该账户、网桥与 veth 配额的授权。")
		}
		u, _ := s.text("etc/subuid")
		g, _ := s.text("etc/subgid")
		p.UIDMap = subordinateRange(u, name, uid)
		p.GIDMap = subordinateRange(g, name, uid)
		if p.UIDMap == "" || p.GIDMap == "" {
			p.Warnings = append(p.Warnings, "当前账户没有可核实的 65536 个连续从属 UID/GID，不得改用特权模式。")
		}
		p.Steps = append(p.Steps, "拟用 LXC 独立用户及网络命名空间，首次仅保留回环接口。")
	default:
		p.Warnings = append(p.Warnings, "尚无可核实的 Incus 或原生 LXC 后端。")
	}
	p.Steps = append(p.Steps,
		"先离线准备系统，确认来宾未提供 DHCPv4/v6 服务、不发送 IPv6 RA、未启用 NDP 代理。迁移时旧实例须先断网。",
		"核实 IP/MAC、上联与 VLAN，记录测试终端原网关和 DNS，保留独立的飞牛管理通道。",
		"仅在管理员复核通过后，才考虑把一个来宾端口接入现有桥 "+bridge+"，先用一台测试终端验证；不改宿主或主路由默认设置。")
	p.Rollback = []string{
		"试接异常时，先通过独立管理通道断开本实例网卡。仅撤回已核实归属的来宾端口，不删除已有桥或上联网口。",
		"恢复测试终端原网关、DNS 和自动获取设置，复核飞牛管理页与主路由连通性。",
		"迁移回退时先确认新实例已断网，再恢复原实例，避免同一 IP 或 MAC 同时上线。",
	}
	return p, nil
}

// The first qualifying delegated range is merely a candidate, not proof of
// availability. Do not return unrelated accounts or map host root.
func subordinateRange(text, name, uid string) string {
	if name == "" || uid == "" {
		return ""
	}
	parse := func(line string) (string, uint64, uint64, bool) {
		f := strings.Split(line, ":")
		if len(f) != 3 || f[0] == "" {
			return "", 0, 0, false
		}
		start, e := strconv.ParseUint(f[1], 10, 32)
		count, err := strconv.ParseUint(f[2], 10, 32)
		if e != nil || err != nil || count == 0 || start+count > 1<<32-1 {
			return "", 0, 0, false
		}
		return f[0], start, start + count, true
	}
	lines := strings.Split(text, "\n")
	for _, line := range lines {
		owner, start, end, ok := parse(line)
		if !ok || (owner != name && owner != uid) || start < 65536 || end-start < 65536 {
			continue
		}
		// A conflicting local allocation invalidates this proposal. Do not
		// reveal the other owner, or assume the absence of a local overlap
		// proves the range unused by an existing container.
		for _, other := range lines {
			who, lo, hi, ok := parse(other)
			if ok && who != name && who != uid && lo < start+65536 && hi > start {
				return ""
			}
		}
		return fmt.Sprintf("0–65535 → %d–%d（候选）", start, start+65535)
	}
	return ""
}
