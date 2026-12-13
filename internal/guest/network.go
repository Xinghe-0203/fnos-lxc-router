// Package guest prepares new, trusted x86 OpenWrt/iStoreOS images offline.
// It never enables an interface, contacts a guest, or executes guest code on
// the host. Every boot still needs a link-down NIC until the operator checks
// first-boot changes, DHCP/RA, the MAC, and the actual LAN for conflicts.
package guest

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
)

// Network describes the single guest adapter. The VM manager sets its MAC.
// These values are not instructions to reconfigure the host bridge.
type Network struct {
	MAC         string   `json:"mac"`
	AddressMode string   `json:"addressMode"`
	Address     string   `json:"address,omitempty"`
	Gateway     string   `json:"gateway,omitempty"`
	DNS         []string `json:"dns,omitempty"`
}

// Validate checks syntax and self-conflicts. This cannot detect conflicts
// with the host, an offline LAN device, or an upstream DHCP pool.
func Validate(n Network) error {
	mac, err := net.ParseMAC(n.MAC)
	if err != nil || len(mac) != 6 || mac[0]&3 != 2 || !strings.EqualFold(n.MAC, mac.String()) {
		return errors.New("请分配本地管理的单播 MAC，例如 02:11:22:33:44:55")
	}
	switch n.AddressMode {
	case "dhcp":
		if n.Address != "" || n.Gateway != "" || len(n.DNS) != 0 {
			return errors.New("DHCP 客户端模式下请留空静态地址、网关及 DNS")
		}
		return nil
	case "static":
	default:
		return errors.New("地址模式须为 dhcp 或 static")
	}

	p, err := netip.ParsePrefix(n.Address)
	if err != nil || !p.Addr().Is4() || p.Bits() > 30 || !p.Addr().IsPrivate() {
		return errors.New("静态地址须使用私有 IPv4 CIDR，例如 192.168.1.2/24")
	}
	first, last := bounds(p)
	if !first.IsPrivate() || !last.IsPrivate() || p.Addr() == first || p.Addr() == last {
		return errors.New("须使用私网内的可用主机地址，不能使用网络地址或广播地址")
	}
	gateway, err := netip.ParseAddr(n.Gateway)
	if err != nil || !p.Contains(gateway) || gateway == p.Addr() || gateway == first || gateway == last {
		return errors.New("上游网关须为同一子网中另一个可用的 IPv4 地址")
	}
	if len(n.DNS) < 1 || len(n.DNS) > 3 {
		return errors.New("静态模式需填写 1–3 个 IPv4 DNS 服务器")
	}
	seen := map[netip.Addr]bool{}
	for _, s := range n.DNS {
		a, err := netip.ParseAddr(s)
		if err != nil || !a.Is4() || !a.IsGlobalUnicast() || a.As4()[0] == 0 || a.As4()[0] >= 224 ||
			a == first || a == last || a == p.Addr() || seen[a] {
			return errors.New("DNS 地址无效、重复或指向来宾自身")
		}
		seen[a] = true
	}
	return nil
}

func bounds(p netip.Prefix) (netip.Addr, netip.Addr) {
	first := p.Masked().Addr()
	b := first.As4()
	for i, m := range net.CIDRMask(p.Bits(), 32) {
		b[i] |= ^m
	}
	return first, netip.AddrFrom4(b)
}

// networkFile and dhcpFile are identical on the manual and automated paths.
// Only validated IPv4 literals enter the templates. Keep DNS forwarding local
// while refusing DHCP, IPv6 router advertisements and NDP proxy service.
func networkFile(n Network) string {
	const base = `config interface 'loopback'
    option device 'lo'
    option proto 'static'
    option ipaddr '127.0.0.1'
    option netmask '255.0.0.0'

config device
    option name 'eth0'
    option ipv6 '0'

config interface 'lan'
    option device 'eth0'
`
	if n.AddressMode == "dhcp" {
		return base + "    option proto 'dhcp'\n"
	}
	p, _ := netip.ParsePrefix(n.Address)
	var text strings.Builder
	text.WriteString(base)
	fmt.Fprintf(&text, "    option proto 'static'\n    option ipaddr '%s'\n    option netmask '%s'\n    option gateway '%s'\n", p.Addr(), net.IP(net.CIDRMask(p.Bits(), 32)), n.Gateway)
	for _, s := range n.DNS {
		fmt.Fprintf(&text, "    list dns '%s'\n", s)
	}
	return text.String()
}

const dhcpFile = `config dnsmasq
    option domainneeded '1'
    option boguspriv '1'
    option rebind_protection '1'
    option localservice '1'
    option nonwildcard '1'
    option resolvfile '/tmp/resolv.conf.d/resolv.conf.auto'

config dhcp 'lan'
    option interface 'lan'
    option ignore '1'
    option dhcpv4 'disabled'
    option dhcpv6 'disabled'
    option ra 'disabled'
    option ndp 'disabled'

config odhcpd 'odhcpd'
    option maindhcp '0'
`
