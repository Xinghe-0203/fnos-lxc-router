package lxcprobe

import "strings"

// Firewall4's inet family and IPv4 rules are bools, not loadable modules.
// Conversely, CONFIG_NFT_NAT also builds nft_chain_nat. Seeing nft_nat
// alone is not evidence that nat base chains can be registered.
func (s source) firewall4(r *Report, active, loaded string) {
	checks := [...]struct {
		id, symbol, purpose  string
		configOnly, optional bool
	}{
		{"nf_tables_inet", "CONFIG_NF_TABLES_INET", "Firewall4 的 inet 表", true, false},
		{"ip_multiple_tables", "CONFIG_IP_MULTIPLE_TABLES", "IPv4 策略路由", true, false},
		{"nf_conntrack", "CONFIG_NF_CONNTRACK", "连接跟踪", false, false},
		{"nft_ct", "CONFIG_NFT_CT", "连接状态匹配", false, false},
		{"nf_nat", "CONFIG_NF_NAT", "地址转换", false, false},
		{"nft_chain_nat", "CONFIG_NFT_NAT", "NAT 基础链", false, false},
		{"nft_redir", "CONFIG_NFT_REDIR", "TCP 与 DNS 重定向", false, false},
		{"nft_fib_inet", "CONFIG_NFT_FIB_INET", "inet 表路由查询", false, false},
		// The guest's kmod-inet-diag package covers four distinct capabilities.
		// Never promote their presence or absence to a readiness decision.
		{"inet_diag", "CONFIG_INET_DIAG", "INET 套接字诊断", false, true},
		{"tcp_diag", "CONFIG_INET_TCP_DIAG", "TCP 套接字诊断", false, true},
		{"udp_diag", "CONFIG_INET_UDP_DIAG", "UDP 套接字诊断", false, true},
		{"raw_diag", "CONFIG_INET_RAW_DIAG", "RAW 套接字诊断", false, true},
	}

	// Index only these symbols, not arbitrary lines from the running kernel.
	// No /boot metadata, guest package or kernel version can substitute.
	settings := make(map[string]string, len(checks))
	for _, c := range checks {
		settings[c.symbol] = ""
	}
	for line := range strings.SplitSeq(active, "\n") {
		key, value, assignment := strings.Cut(line, "=")
		if !assignment {
			comment, ok := strings.CutPrefix(line, "# ")
			if !ok {
				continue
			}
			key, ok = strings.CutSuffix(comment, " is not set")
			if !ok {
				continue
			}
			value = "off"
		} else if value != "y" && value != "m" {
			value = "?"
		}
		if old, want := settings[key]; want {
			if old != "" {
				value = "?" // Duplicate or conflicting records are not proof.
			}
			settings[key] = value
		}
	}
	for _, c := range checks {
		state, detail := unknown, c.symbol+" 缺少唯一有效的运行内核配置"
		switch settings[c.symbol] {
		case "off":
			state, detail = missing, c.symbol+" 在运行内核中明确禁用"
		case "y":
			state, detail = available, c.symbol+" 在运行内核中已启用"
		case "m":
			if !c.configOnly {
				state, detail = s.liveModule(c.id, loaded)
				if detail == "" {
					detail = c.id + " 编译为模块，未确认已加载"
				}
			}
		}
		detail = c.purpose + "：" + detail
		if c.optional {
			r.Checks = append(r.Checks, Check{ID: c.id, Optional: true, OK: state == available, Status: state, Detail: detail})
		} else {
			r.add(c.id, state, detail)
		}
	}
}
