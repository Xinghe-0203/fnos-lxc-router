package lxcprobe

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"fnos-router/internal/guest"
)

const (
	conflict      = "conflict"
	notSeen       = "not_seen"
	notApplicable = "not_applicable"
	maxInterfaces = 4096
	maxAddresses  = 8192
	maxARPBytes   = 1 << 20
	maxARPRows    = 8192
)

// NetworkEvidence is a comparison against a bounded local snapshot, not an
// address allocation, an active LAN probe, or permission to connect a NIC.
// Only the proposed MAC and match states are returned, not the host inventory.
type NetworkEvidence struct {
	Link        BridgeLink `json:"link"`
	AddressMode string     `json:"addressMode"`
	MAC         string     `json:"mac"`
	HostIP      string     `json:"hostIP"`
	HostGateway string     `json:"hostGateway"`
	HostMAC     string     `json:"hostMAC"`
	ARPIP       string     `json:"arpIP"`
	ARPMAC      string     `json:"arpMAC"`
	Verdict     string     `json:"verdict"`
	Scope       string     `json:"scope"`
}

// Called only for an already validated guest.Network and freshly verified
// bridge. Read local kernel data only; do not send ARP, ICMP, DNS or DHCP.
func (s source) network(ctx context.Context, link BridgeLink, n guest.Network) (NetworkEvidence, error) {
	e := NetworkEvidence{
		Link: link, AddressMode: n.AddressMode, MAC: strings.ToLower(n.MAC),
		HostIP: notApplicable, HostGateway: notApplicable, ARPIP: notApplicable, HostMAC: unknown, ARPMAC: unknown,
		Verdict: "blocked",
		Scope:   "只比对当前网络命名空间的本机接口和所选桥的 IPv4 ARP 缓存。不主动探测，未发现匹配不代表地址可用。",
	}
	if err := ctx.Err(); err != nil {
		return NetworkEvidence{}, err
	}
	mac, _ := net.ParseMAC(n.MAC)
	var ip netip.Addr
	if n.AddressMode == "static" {
		p, _ := netip.ParsePrefix(n.Address)
		ip = p.Addr()
		e.HostIP, e.HostGateway, e.ARPIP = unknown, unknown, unknown
		if s.addresses != nil {
			addrs, err := s.addresses()
			gateway, _ := netip.ParseAddr(n.Gateway)
			e.matchAddresses(addrs, err, ip, gateway)
		}
	}
	if err := ctx.Err(); err != nil {
		return NetworkEvidence{}, err
	}
	if s.interfaces != nil {
		interfaces, err := s.interfaces()
		e.matchInterfaces(interfaces, err, mac)
	} else {
		e.Link.Status = unknown
		e.Link.index = 0
	}
	if err := ctx.Err(); err != nil {
		return NetworkEvidence{}, err
	}
	if e.Link.index != 0 {
		if table, err := s.boundedText("proc/net/arp", maxARPBytes); err == nil {
			e.matchARP(table, ip, mac)
		}
		// An unchanged ifindex does not guarantee an unchanged link. Compare
		// against the initial sysfs observation, not the administrative
		// downgrade in e.Link. Never promote a mixed sample to review.
		if after := s.bridgeLink(link.Bridge); after != link {
			e.Link = BridgeLink{Bridge: link.Bridge, OperState: unknown, Carrier: unknown, Status: unknown}
			if after.index != link.index {
				// Never attribute a replacement interface's neighbors to this bridge.
				e.ARPMAC = unknown
				if ip.IsValid() {
					e.ARPIP = unknown
				}
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return NetworkEvidence{}, err
	}
	if e.Link.Status == "up" && e.HostMAC == notSeen && e.ARPMAC == notSeen &&
		(n.AddressMode == "dhcp" || (ip.Is4() && e.HostIP == notSeen && e.HostGateway == notSeen && e.ARPIP == notSeen)) {
		e.Verdict = "review"
	}
	return e, nil
}

// This topology requires a separate upstream router. Check both the guest
// and its configured next hop in one bounded pass over the same inventory.
func (e *NetworkEvidence) matchAddresses(addrs []net.Addr, err error, ip, gateway netip.Addr) {
	if err == nil && len(addrs) != 0 && len(addrs) <= maxAddresses && ip.Is4() && gateway.Is4() {
		e.HostIP, e.HostGateway = notSeen, notSeen
	}
	for _, addr := range addrs[:min(len(addrs), maxAddresses)] {
		var raw net.IP
		switch a := addr.(type) {
		case *net.IPNet:
			if a != nil {
				raw = a.IP
			}
		case *net.IPAddr:
			if a != nil {
				raw = a.IP
			}
		}
		v, ok := netip.AddrFromSlice(raw)
		if !ok {
			uncertain(&e.HostIP)
			uncertain(&e.HostGateway)
			continue
		}
		switch v.Unmap() {
		case ip:
			e.HostIP = conflict
		case gateway:
			e.HostGateway = conflict
		}
	}
}

func validEthernetMAC(hw net.HardwareAddr) bool {
	return len(hw) == 6 && hw[0]&1 == 0 && !bytes.Equal(hw, []byte{0, 0, 0, 0, 0, 0})
}

func (e *NetworkEvidence) matchInterfaces(interfaces []net.Interface, err error, mac net.HardwareAddr) {
	found := false
	for _, iface := range interfaces[:min(len(interfaces), maxInterfaces)] {
		if bytes.Equal(mac, iface.HardwareAddr) {
			e.HostMAC = conflict
		}
		if iface.Name == e.Link.Bridge && iface.Index == e.Link.index && iface.Index > 0 && validEthernetMAC(iface.HardwareAddr) {
			found = true
			if iface.Flags&net.FlagUp == 0 {
				e.Link.Status = "down"
			}
		}
	}
	if !found || err != nil || len(interfaces) > maxInterfaces {
		if e.Link.Status == "up" {
			e.Link.Status = unknown
		}
		// Do not inspect the ARP cache for a name we could not cross-check.
		e.Link.index = 0
	} else if e.HostMAC != conflict {
		e.HostMAC = notSeen
	}
}

// Do not let a bad or truncated row erase a previously observed match.
func uncertain(state *string) {
	if *state != conflict && *state != notApplicable {
		*state = unknown
	}
}

func (e *NetworkEvidence) matchARP(table string, ip netip.Addr, mac net.HardwareAddr) {
	header, body, _ := strings.Cut(table, "\n")
	if len(header) > 512 || strings.Join(strings.Fields(header), " ") != "IP address HW type Flags HW address Mask Device" {
		return
	}
	e.ARPMAC = notSeen
	if ip.IsValid() {
		e.ARPIP = notSeen
	}
	incomplete := func() {
		uncertain(&e.ARPIP)
		uncertain(&e.ARPMAC)
	}
	rows := 0
	for line := range strings.SplitSeq(body, "\n") {
		rows++
		if rows > maxARPRows {
			incomplete()
			break
		}
		if len(line) > 512 {
			incomplete()
			continue
		}
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 6 {
			incomplete()
			continue
		}
		if fields[5] != e.Link.Bridge {
			continue
		}
		addr, addrErr := netip.ParseAddr(fields[0])
		flags, flagsErr := strconv.ParseUint(fields[2], 0, 32)
		if addrErr != nil || !addr.Is4() || fields[1] != "0x1" || flagsErr != nil {
			incomplete()
			continue
		}
		// ATF_COM is the kernel's lookup-complete bit. An unresolved
		// neighbor does not prove a duplicate or an unused static IP.
		if flags&0x02 == 0 {
			if addr == ip {
				uncertain(&e.ARPIP)
			}
			continue
		}
		hw, err := net.ParseMAC(fields[3])
		if err != nil || !validEthernetMAC(hw) {
			incomplete()
			continue
		}
		if addr == ip {
			e.ARPIP = conflict
		}
		if bytes.Equal(hw, mac) {
			e.ARPMAC = conflict
		}
	}
}

func (e NetworkEvidence) warnings() []string {
	warnings := []string{e.Scope}
	switch e.Link.Status {
	case "down":
		warnings = append(warnings, "所选网桥接口当前未启用或无载波，保持断网；不要自动切换网口。")
	case "unknown":
		warnings = append(warnings, "网桥链路状态未核实，保持断网；请在飞牛中核对原网桥。")
	}
	if e.HostIP == conflict || e.HostMAC == conflict {
		warnings = append(warnings, "候选 IP 或 MAC 与本机接口冲突。更换冲突项后重新预览。")
	}
	if e.HostGateway == conflict {
		warnings = append(warnings, "上游网关与本机地址重合。保持断网；请核对独立主路由地址，不要把飞牛自身设为来宾网关。")
	}
	if e.ARPIP == conflict || e.ARPMAC == conflict {
		warnings = append(warnings, "所选网桥的 ARP 缓存含相同 IP 或 MAC。记录可能已过期，核实前不要接桥。")
	}
	if e.HostIP == unknown || e.HostGateway == unknown || e.HostMAC == unknown || e.ARPIP == unknown || e.ARPMAC == unknown {
		warnings = append(warnings, "本机接口或 ARP 证据不完整，不能排除冲突；请保持断网。")
	}
	if e.AddressMode == "dhcp" {
		warnings = append(warnings, "DHCP 客户端尚未取得地址，本次只核对 MAC。请先复核主路由的保留租约。")
	} else {
		warnings = append(warnings, "请向主路由复核静态地址、DHCP 地址池、保留租约和离线设备。")
	}
	return warnings
}
