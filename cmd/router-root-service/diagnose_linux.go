package main

import (
	"context"
	_ "embed"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"fnos-router/internal/lxcroot"
)

//go:embed guest/diagnose.sh
var guestDiagnostic string

var guestSummary = regexp.MustCompile(`^net-v1 (ok|failed|skip) ([01]) ([01]) ([01]) ([01]) (absent|unknown|running|stopped|disabled) (unknown|tun|standard) ([01]) ([01]) ([01])$`)

// Accept one fixed-format line. Do not forward guest names, log excerpts,
// subscription URLs, addresses or unknown values from lxc-attach.
func guestFindings(d *lxcroot.Diagnose, out string) bool {
	m := guestSummary.FindStringSubmatch(strings.TrimSpace(out))
	if m == nil || (m[1] == "skip") != (d.Gateway == "") {
		return false
	}
	g := &lxcroot.GuestNetwork{
		Forwarding: m[2] == "1", DefaultRoute: m[3] == "1", Redirects: m[4] == "1", DNSListening: m[5] == "1",
		OpenClash: m[6], Mode: m[7], TunDevice: m[8] == "1", TunInterface: m[9] == "1", TunRoute: m[10] == "1",
	}
	d.Guest = g
	problem := func(text string) { d.Problems = append(d.Problems, text) }
	if d.Gateway != "" {
		d.GuestToGW = m[1]
		if m[1] == "failed" {
			problem("容器未收到上游网关的 ping 回复，请核对网关地址和 ICMP 策略。")
		}
	}
	if !g.Forwarding {
		problem("容器未开启 IPv4 转发，局域网设备无法通过它上网。")
	}
	if !g.DefaultRoute {
		problem("容器主路由表缺少 IPv4 默认路由，请检查上游网关。")
	}
	if g.Redirects {
		problem("单网口旁路由启用了 ICMP 重定向，客户端可能绕过旁路由。请检查 all 和 eth0 的 send_redirects。")
	}
	if !g.DNSListening {
		problem("未检测到面向局域网的 IPv4 UDP 53 监听。如果客户端使用旁路由 DNS，请检查 dnsmasq 的监听地址。")
	}
	if g.OpenClash == "stopped" {
		problem("OpenClash 已配置启用，但未检测到内核进程。请检查 LuCI 启动日志。")
	}
	if g.Mode == "tun" {
		if !g.TunDevice {
			problem("OpenClash 使用 TUN 模式，容器缺少 /dev/net/tun。请检查 TUN 支持和容器启动日志，修复后在 LuCI 重新启用。")
		} else if g.OpenClash == "running" && (!g.TunInterface || !g.TunRoute) {
			problem("OpenClash 内核在运行，未检测到完整的 utun 接口与 IPv4 默认路由。请核对 TUN 和策略路由。")
		}
	}
	return true
}

// Only explicit diagnosis attaches to a running guest, once, with a fixed
// script and an optional IPv4. A stopped guest gets host preflight only.
func diagnoseLXC(ctx context.Context, id string) (lxcroot.Diagnose, error) {
	d, err := inspectNetwork(ctx, id, true)
	if err != nil || d.State != "running" {
		return d, err
	}
	if d.LANIPv4 != "" && d.Gateway == "" {
		d.Problems = append(d.Problems, "已获取 LAN 地址，未确认 eth0 上的上游网关，请检查 DHCP 下发的默认路由。")
	}
	attach := toolPath("lxc-attach")
	gw, parseErr := netip.ParseAddr(d.Gateway)
	if attach != "" && (d.Gateway == "" || (parseErr == nil && gw.Is4())) {
		child, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		out, e := runFixed(child, attach, "-P", lxcStore, "-n", id, "--clear-env", "--", "/bin/sh", "-c", guestDiagnostic, "diagnose", d.Gateway, d.LANIPv4)
		if e == nil && guestFindings(&d, out) {
			return d, nil
		}
	}
	if d.Gateway != "" {
		d.GuestToGW = "unavailable"
	}
	d.Problems = append(d.Problems, "未能完成容器内检查，请确认来宾启动完成后重试。")
	return d, nil
}
