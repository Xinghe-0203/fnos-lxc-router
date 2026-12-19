package lxcprobe

import (
	"strconv"
	"strings"
)

const maxBridgeCandidates = 256

// BridgeLink describes only the local netdev with a name returned by OVS.
// Neither an up virtual device nor carrier proves a working physical uplink.
type BridgeLink struct {
	Bridge    string `json:"bridge"`
	OperState string `json:"operState"`
	Carrier   string `json:"carrier"`
	MTU       int    `json:"mtu,omitempty"`
	Status    string `json:"status"`
	index     int
}

func (s source) bridgeIndex(bridge string) int {
	v, err := s.boundedText("sys/class/net/"+bridge+"/ifindex", 32)
	if err != nil {
		return 0
	}
	i, err := strconv.ParseUint(v, 10, 31)
	if err != nil {
		return 0
	}
	return int(i)
}

func (s source) bridgeLink(bridge string) BridgeLink {
	link := BridgeLink{Bridge: bridge, OperState: unknown, Carrier: unknown, Status: unknown}
	if !bridgeName.MatchString(bridge) || bridge == "lo" {
		return link
	}
	link.index = s.bridgeIndex(bridge)
	if link.index == 0 {
		return link
	}
	dir := "sys/class/net/" + bridge + "/"
	state, _ := s.boundedText(dir+"operstate", 32)
	switch state {
	case "notpresent", "down", "lowerlayerdown", "testing", "dormant", "up":
		link.OperState = state
	}
	carrier, _ := s.boundedText(dir+"carrier", 32)
	switch carrier {
	case "0":
		link.Carrier = "off"
	case "1":
		link.Carrier = "on"
	}
	raw, _ := s.boundedText(dir+"mtu", 32)
	if mtu, err := strconv.ParseUint(raw, 10, 31); err == nil && mtu >= 68 {
		link.MTU = int(mtu)
	}
	// OVS internal ports report operstate "unknown" even when the port is
	// administratively up and carries traffic. Confirm with IFF_UP so a
	// working bridge is not shown as "unverified".
	adminUp := false
	if flags, err := s.boundedText(dir+"flags", 32); err == nil {
		raw := strings.TrimSpace(flags)
		raw = strings.TrimPrefix(strings.TrimPrefix(raw, "0x"), "0X")
		if v, err := strconv.ParseUint(raw, 16, 32); err == nil {
			adminUp = v&0x1 != 0
		}
	}
	// A disappearing or replaced interface invalidates the entire sample.
	if s.bridgeIndex(bridge) != link.index {
		return BridgeLink{Bridge: bridge, OperState: unknown, Carrier: unknown, Status: unknown}
	}
	switch {
	case link.Carrier == "off", state == "down", state == "lowerlayerdown", state == "notpresent":
		link.Status = "down"
	case state == "up" && link.Carrier == "on":
		link.Status = "up"
	case adminUp && link.Carrier == "on" && (state == "unknown" || state == ""):
		link.Status = "up"
	}
	return link
}
