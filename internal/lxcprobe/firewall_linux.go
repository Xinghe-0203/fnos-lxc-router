package lxcprobe

import "strings"

// Firewall4's inet family and IPv4 rules are bools, not loadable modules.
// Conversely, CONFIG_NFT_NAT also builds nft_chain_nat. Seeing nft_nat
// alone is not evidence that nat base chains can be registered.
func (s source) firewall4(r *Report, active, loaded string) {
	checks := [...]struct {
		id, symbol, purpose string
		configOnly          bool
	}{
		{"nf_tables_inet", "CONFIG_NF_TABLES_INET", "Firewall4 的 inet 表", true},
		{"ip_multiple_tables", "CONFIG_IP_MULTIPLE_TABLES", "IPv4 策略路由", true},
		{"nf_conntrack", "CONFIG_NF_CONNTRACK", "连接跟踪", false},
		{"nft_ct", "CONFIG_NFT_CT", "连接状态匹配", false},
		{"nf_nat", "CONFIG_NF_NAT", "地址转换", false},
		{"nft_chain_nat", "CONFIG_NFT_NAT", "NAT 基础链", false},
		{"nft_redir", "CONFIG_NFT_REDIR", "TCP 与 DNS 重定向", false},
		{"nft_fib_inet", "CONFIG_NFT_FIB_INET", "inet 表路由查询", false},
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
		r.add(c.id, state, c.purpose+"："+detail)
	}
}
