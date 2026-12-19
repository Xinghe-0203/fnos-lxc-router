package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"reflect"
	"slices"

	"fnos-router/internal/guest"
	"fnos-router/internal/lxcnic"
)

// Additional private copies from an independently supervised isolated run.
// Never infer a lease, a working interface, or a live network from OVSDB.
// All JSON fields are mandatory; the plan and audit pins must come from
// outside the submitted stream. No collector, network or write path here.
const ovsSchema = "fnos-lxc-ovs-witness/v2"
const maxAudit = 320 << 10

type ovsPlan struct {
	NoNICSHA256, HostSHA256, DHCPConfigSHA256               string
	Schema, Source, Launch, StagedSHA256                    string
	UIDBase, GIDBase                                        uint32
	Reserved                                                guest.Network // expected effective IPv4, also for a reserved DHCP lease
	ClientIP, ClientDNS, ManagementIP, TargetIP, GatewayMAC string
	HostTag, GuestTag, MonitorTag, ClientTag, Challenge     string
}

type hostSample struct {
	Observer                     string
	NetNS                        uint64
	Addresses                    []string
	Gateway                      string
	DNS                          []string
	RoutesSHA256, ResolverSHA256 string
}

type guestSample struct {
	Observer, Device, MAC                             string
	NetNS, LinkNS                                     uint64
	IfIndex, IfLink                                   int
	UDP67, UDP547, DHCPServers, RASenders, NDPProxies uint
}

type controlSample struct {
	Observer, ManagementIP, DHCPServer, DHCPServerMAC, DHCPConfigSHA256 string
	ManagementReplies, MainOffers                                       uint
	OtherOffers, DHCPv6Replies, RouterAdvertisements                    uint
}

type clientSample struct {
	Observer, Address, Gateway, GatewayMAC, DNS string
}

type portSample struct {
	PortUUID, InterfaceUUID, HostName, HostMAC, Bridge, DefaultDevice string
	AccessVLAN                                                        uint16
	HostIndex, HostIfLink, OFPort                                     int
	HostLinkNS                                                        uint64
	LinkUp                                                            bool
	Effective                                                         guest.Network
	LeaseIssuer                                                       string
}

// Compare the same challenge's payload and DNS response at two different
// vantage points. Port counters alone are not a routing or DNS witness.
type packetSample struct {
	Observer, ClientIP, TargetIP, Challenge, PayloadSHA256, DNSAnswerSHA256, Resolver string
}

type ovsSample struct {
	Phase, ReadID     string
	At                int64
	Host              hostSample
	Guest             guestSample
	Monitor           controlSample
	Client            clientSample
	Port              *portSample
	AtClient, AtGuest *packetSample
	RXDelta, TXDelta  uint64
}

type ovsAudit struct {
	PlanSHA256 string
	Archive    lxcnic.OVSArchive
	Samples    [5]ovsSample
}

func distinctDigests(fields ...string) bool {
	for i, s := range fields {
		if !valid(s, 64) || slices.Contains(fields[:i], s) {
			return false
		}
	}
	return true
}

func unicast4(s string) bool {
	ip, err := netip.ParseAddr(s)
	return err == nil && ip.Is4() && ip.IsGlobalUnicast() && ip.As4()[0] != 0 && ip.As4()[0] < 224
}

func (p ovsPlan) matches(run string, prev *traceSummary, id lxcnic.OVSArchiveIdentity) bool {
	r, n := id.Request, p.Reserved
	mac, err := net.ParseMAC(p.GatewayMAC)
	if err != nil || len(mac) != 6 || mac.String() != p.GatewayMAC || mac[0]&1 != 0 || p.GatewayMAC == "00:00:00:00:00:00" ||
		p.GatewayMAC == r.MAC || p.GatewayMAC == id.HostMAC {
		return false
	}
	if p.Schema != ovsSchema || p.Source != "isolated-vm-witness" || p.Launch != run ||
		p.NoNICSHA256 != prev.wireSHA256 ||
		!distinctDigests(run, p.NoNICSHA256, p.HostSHA256, p.DHCPConfigSHA256, p.StagedSHA256,
			p.HostTag, p.GuestTag, p.MonitorTag, p.ClientTag, p.Challenge) ||
		p.StagedSHA256 != fmt.Sprintf("%x", id.ProfileDigest) || id.Revision != 4 ||
		p.UIDBase < 65536 || p.GIDBase < 65536 || p.UIDBase > 4294901759 || p.GIDBase > 4294901759 ||
		prev.subject != tag(run, "subject", fmt.Sprintf("%s:%x:%d:%d", r.ID, id.Identity, p.UIDBase, p.GIDBase)) ||
		guest.Validate(n) != nil || n.AddressMode != "static" || r.MAC != n.MAC {
		return false
	}
	var dns [3]string
	copy(dns[:], n.DNS)
	if r.AddressMode != "dhcp" && (r.AddressMode != "static" || r.Address != n.Address || r.Gateway != n.Gateway || dns != r.DNS) {
		return false
	}
	prefix, _ := netip.ParsePrefix(n.Address)
	target, err := netip.ParseAddr(p.TargetIP)
	client := guest.Network{MAC: n.MAC, AddressMode: "static", Address: fmt.Sprintf("%s/%d", p.ClientIP, prefix.Bits()), Gateway: n.Gateway, DNS: []string{p.ClientDNS}}
	ip := prefix.Addr().String()
	return err == nil && unicast4(p.TargetIP) && target.IsPrivate() && !prefix.Contains(target) &&
		guest.Validate(client) == nil && p.ClientIP != ip && p.ClientDNS != ip && !slices.Contains(n.DNS, p.ClientIP) &&
		unicast4(p.ManagementIP) && !slices.Contains([]string{p.ClientIP, ip, n.Gateway, p.TargetIP}, p.ManagementIP)
}

func (p ovsPlan) stable(s ovsSample, id lxcnic.OVSArchiveIdentity) bool {
	h, g, m := s.Host, s.Guest, s.Monitor
	prefix, _ := netip.ParsePrefix(p.Reserved.Address)
	ip := prefix.Addr().String()
	if h.Observer != p.HostTag || h.NetNS == 0 || !slices.Contains(h.Addresses, p.ManagementIP) ||
		len(h.Addresses) > 64 || !unicast4(h.Gateway) || h.Gateway == ip || len(h.DNS) == 0 || len(h.DNS) > 8 ||
		!distinctDigests(h.RoutesSHA256, h.ResolverSHA256, m.DHCPConfigSHA256) {
		return false
	}
	for i, a := range h.Addresses {
		if !unicast4(a) || slices.Contains(h.Addresses[:i], a) || slices.Contains(p.Reserved.DNS, a) ||
			slices.Contains([]string{p.ClientIP, ip, p.Reserved.Gateway, h.Gateway, p.TargetIP}, a) {
			return false
		}
	}
	for i, d := range h.DNS {
		if !unicast4(d) || d == ip || slices.Contains(h.DNS[:i], d) {
			return false
		}
	}
	return g.Observer == p.GuestTag && g.Device == "eth0" && g.MAC == p.Reserved.MAC && g.NetNS != 0 &&
		g.NetNS != h.NetNS && g.LinkNS == h.NetNS && g.IfIndex > 1 && g.IfIndex <= 2147483647 &&
		g.IfLink == id.HostIndex && g.UDP67 == 0 && g.UDP547 == 0 && g.DHCPServers == 0 &&
		g.RASenders == 0 && g.NDPProxies == 0 && m.Observer == p.MonitorTag &&
		m.ManagementIP == p.ManagementIP && m.ManagementReplies > 0 && m.MainOffers > 0 &&
		m.DHCPServer == p.Reserved.Gateway && m.DHCPServerMAC == p.GatewayMAC && m.DHCPConfigSHA256 == p.DHCPConfigSHA256 && m.OtherOffers == 0 && m.DHCPv6Replies == 0 && m.RouterAdvertisements == 0
}

func (p ovsPlan) port(s ovsSample, id lxcnic.OVSArchiveIdentity) bool {
	v := s.Port
	issuer := ""
	if id.Request.AddressMode == "dhcp" {
		issuer = p.Reserved.Gateway
	}
	return v != nil && v.PortUUID == id.PortUUID && v.InterfaceUUID == id.InterfaceUUID &&
		v.Bridge == id.Request.Bridge && v.AccessVLAN == id.Request.AccessVLAN && v.DefaultDevice == s.Guest.Device &&
		v.HostName == id.HostName && v.HostMAC == id.HostMAC && v.HostIndex == id.HostIndex &&
		v.HostIfLink == s.Guest.IfIndex && v.HostLinkNS == s.Guest.NetNS && v.LinkUp &&
		v.OFPort > 0 && v.OFPort < 0xff00 && v.OFPort != id.UplinkOFPort &&
		reflect.DeepEqual(v.Effective, p.Reserved) && v.LeaseIssuer == issuer
}

func (p ovsPlan) routed(s ovsSample) bool {
	c, g := s.AtClient, s.AtGuest
	prefix, _ := netip.ParsePrefix(p.Reserved.Address)
	if c == nil || g == nil || s.RXDelta == 0 || s.TXDelta == 0 || c.Observer != p.ClientTag || g.Observer != p.GuestTag ||
		c.Resolver != prefix.Addr().String() || !slices.Contains(p.Reserved.DNS, g.Resolver) ||
		c.ClientIP != p.ClientIP || c.TargetIP != p.TargetIP || c.Challenge != p.Challenge ||
		!distinctDigests(c.Challenge, c.PayloadSHA256, c.DNSAnswerSHA256) {
		return false
	}
	want := *c
	want.Observer = p.GuestTag
	want.Resolver = g.Resolver
	return want == *g
}

func verifyOVSRun(p ovsPlan, run string, prev *traceSummary, id lxcnic.OVSArchiveIdentity, samples [5]ovsSample) error {
	if !p.matches(run, prev, id) {
		return errors.New("reservation_or_subject_mismatch")
	}
	first := samples[0]
	base, err := json.Marshal(first.Host)
	if err != nil || digest(base) != p.HostSHA256 {
		return errors.New("host_baseline_mismatch")
	}
	previous := prev.last
	for i, phase := range []string{"isolated", "attached", "client-via-guest", "client-restored", "withdrawn"} {
		s := samples[i]
		if s.Phase != phase || s.At <= previous || s.At-prev.first > 3600000 {
			return errors.New("wrong_network_phase_or_clock")
		}
		previous = s.At
		if !p.stable(s, id) || !reflect.DeepEqual(first.Host, s.Host) || first.Guest != s.Guest {
			return errors.New("host_or_isolation_evidence_changed")
		}
		if i == 0 || i == 4 {
			if s.Port != nil {
				return errors.New("port_not_detached")
			}
		} else if !p.port(s, id) || !reflect.DeepEqual(samples[1].Port, s.Port) {
			return errors.New("port_or_lease_mismatch")
		}
		want := clientSample{p.ClientTag, p.ClientIP, p.Reserved.Gateway, p.GatewayMAC, p.ClientDNS}
		if phase == "client-via-guest" {
			prefix, _ := netip.ParsePrefix(p.Reserved.Address)
			want.Gateway, want.GatewayMAC, want.DNS = prefix.Addr().String(), p.Reserved.MAC, prefix.Addr().String()
			if !p.routed(s) {
				return errors.New("independent_traffic_evidence_missing")
			}
		} else if s.AtClient != nil || s.AtGuest != nil || s.RXDelta != 0 || s.TXDelta != 0 {
			return errors.New("unexpected_traffic_phase")
		}
		if s.Client != want {
			return errors.New("client_path_or_restore_mismatch")
		}
	}
	return nil
}

func checkOVS(in io.Reader, p pins, planPin, auditPin string) (any, error) {
	r := bufio.NewReaderSize(in, maxAudit+1)
	prev, err := nativeSequence(r, p)
	if err != nil {
		return nil, err
	}
	var plan ovsPlan
	line, err := readRow(r, &plan)
	if err != nil || digest(line) != planPin {
		return nil, errors.New("missing_independent_plan")
	}
	raw, err := r.ReadSlice('\n')
	var audit ovsAudit
	if err != nil || len(raw) > maxAudit || digest(raw) != auditPin || json.Unmarshal(raw, &audit) != nil ||
		audit.PlanSHA256 != planPin {
		return nil, errors.New("missing_independent_audit")
	}
	canonical, err := json.Marshal(audit)
	if err != nil || !bytes.Equal(append(canonical, '\n'), raw) || !eof(r) {
		return nil, errors.New("noncanonical_audit")
	}
	id, err := lxcnic.InspectOVSArchive(audit.Archive)
	if err != nil {
		return nil, errors.New("inconsistent_switch_archive")
	}
	reads := audit.Archive.Reads
	for i, expected := range [5]string{reads[0].ID, reads[1].ID, "", "", reads[2].ID} {
		if audit.Samples[i].ReadID != expected {
			return nil, errors.New("switch_observation_mismatch")
		}
	}
	if err = verifyOVSRun(plan, p.launch, prev, id, audit.Samples); err != nil {
		return nil, err
	}
	return map[string]any{"status": "offline_records_consistent_only", "hostPreflightAllSamples": prev.full,
		"sourceAuthenticated": false, "gatewayVerified": false, "forwardingVerified": false, "rollbackVerified": false,
		"releaseAuthorized": false}, nil
}
