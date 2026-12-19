package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"fnos-router/internal/guest"
	"fnos-router/internal/lxcnic"
)

// Completely synthetic. The fixture is only the archived bytes produced by
// internal/lxcnic's capturedCycle test double; it contains no live records.
// A valid-looking simulated set can pass consistency, never authentication.
type ovsFixture struct {
	prior string
	plan  ovsPlan
	audit ovsAudit
	id    lxcnic.OVSArchiveIdentity
}

func ovsExample(t *testing.T) ovsFixture {
	t.Helper()
	b, err := os.ReadFile("testdata/ovs-cycle.synthetic.json")
	var a ovsAudit
	if err != nil || json.Unmarshal(b, &a.Archive) != nil {
		t.Fatal("fixture unreadable")
	}
	id, err := lxcnic.InspectOVSArchive(a.Archive)
	if err != nil {
		t.Fatal(err)
	}
	p := ovsPlan{
		Schema: ovsSchema, Source: "isolated-vm-witness", Launch: testPins.launch, StagedSHA256: fmt.Sprintf("%x", id.ProfileDigest),
		UIDBase: 100000, GIDBase: 200000, Reserved: guest.Network{MAC: id.Request.MAC, AddressMode: "static", Address: "10.77.88.2/24", Gateway: "10.77.88.1", DNS: []string{"10.77.88.1"}},
		ClientIP: "10.77.88.15", ClientDNS: "10.77.88.1", ManagementIP: "10.42.42.42", TargetIP: "10.80.90.8", GatewayMAC: "02:47:36:25:14:03",
		HostTag: digest([]byte("host")), GuestTag: digest([]byte("guest")), MonitorTag: digest([]byte("monitor")),
		ClientTag: digest([]byte("client")), Challenge: digest([]byte("token")), DHCPConfigSHA256: digest([]byte("leases")),
	}
	before := trace(t)
	for _, r := range before {
		if r.Native != nil {
			r.Native.Subject = tag(p.Launch, "subject", fmt.Sprintf("%s:%x:%d:%d", id.Request.ID, id.Identity, p.UIDBase, p.GIDBase))
		}
	}
	prior := wire(before)
	p.NoNICSHA256 = digest([]byte(prior))
	for i, phase := range []string{"isolated", "attached", "client-via-guest", "client-restored", "withdrawn"} {
		s := ovsSample{
			Phase: phase, At: before[8].At + int64(i+1)*1000,
			Host:  hostSample{p.HostTag, 310, []string{p.ManagementIP}, "10.42.42.1", []string{"10.42.42.1"}, digest([]byte("routes")), digest([]byte("resolver"))},
			Guest: guestSample{Observer: p.GuestTag, Device: "eth0", MAC: p.Reserved.MAC, NetNS: 401, LinkNS: 310, IfIndex: 3, IfLink: id.HostIndex},
			Monitor: controlSample{Observer: p.MonitorTag, ManagementIP: p.ManagementIP, DHCPServer: p.Reserved.Gateway,
				DHCPServerMAC: p.GatewayMAC, DHCPConfigSHA256: p.DHCPConfigSHA256, ManagementReplies: 1, MainOffers: 1},
			Client: clientSample{p.ClientTag, p.ClientIP, p.Reserved.Gateway, p.GatewayMAC, p.ClientDNS},
		}
		if i > 0 && i < 4 {
			s.Port = &portSample{PortUUID: id.PortUUID, InterfaceUUID: id.InterfaceUUID, HostName: id.HostName, HostMAC: id.HostMAC, Bridge: id.Request.Bridge,
				DefaultDevice: "eth0", AccessVLAN: id.Request.AccessVLAN, HostIndex: id.HostIndex, HostIfLink: s.Guest.IfIndex, OFPort: 11,
				HostLinkNS: s.Guest.NetNS, LinkUp: true, Effective: p.Reserved}
		}
		if i == 2 {
			s.Client.Gateway, s.Client.GatewayMAC, s.Client.DNS = "10.77.88.2", p.Reserved.MAC, "10.77.88.2"
			c := packetSample{p.ClientTag, p.ClientIP, p.TargetIP, p.Challenge, digest([]byte("echo")), digest([]byte("DNS answer")), s.Client.DNS}
			g := c
			g.Observer, g.Resolver = p.GuestTag, p.Reserved.DNS[0]
			s.AtClient, s.AtGuest, s.RXDelta, s.TXDelta = &c, &g, 17, 12
		}
		a.Samples[i] = s
	}
	for read, phase := range []int{0, 1, 4} {
		a.Samples[phase].ReadID = a.Archive.Reads[read].ID
	}
	host, _ := json.Marshal(a.Samples[0].Host)
	p.HostSHA256 = digest(host)
	return ovsFixture{prior, p, a, id}
}

func (f ovsFixture) stream() ([]string, string) {
	plan, _ := json.Marshal(f.plan)
	plan = append(plan, '\n')
	f.audit.PlanSHA256 = digest(plan)
	audit, _ := json.Marshal(f.audit)
	audit = append(audit, '\n')
	return []string{"verify-ovs", testPins.launch, testPins.manager, testPins.rootfs, digest(plan), digest(audit)}, f.prior + string(plan) + string(audit)
}

func checkOVSCLI(t *testing.T, args []string, stream string, want int) {
	t.Helper()
	var out, diag bytes.Buffer
	got := cli(args, strings.NewReader(stream), &out, &diag)
	if got != want {
		t.Fatalf("exit %d want %d: %s", got, want, out.String())
	}
	if want == 2 {
		return
	}
	text := out.String()
	if diag.Len() != 0 || !strings.Contains(text, `"releaseAuthorized":false`) || strings.Contains(text, "10.") ||
		strings.Contains(text, "02:") || strings.Contains(text, "fnlab") || strings.Contains(text, "b6e286") ||
		strings.Contains(text, "10112233-") || strings.Contains(text, fakeKey) || strings.Contains(text, testPins.launch) {
		t.Fatal("leaked or missing private-result boundary")
	}
	if want == 0 {
		for _, s := range []string{"offline_records_consistent_only", `"sourceAuthenticated":false`, `"forwardingVerified":false`, `"gatewayVerified":false`, `"rollbackVerified":false`} {
			if !strings.Contains(text, s) {
				t.Fatal("missing limitation", s)
			}
		}
	} else if !strings.Contains(text, `"status":"hold"`) {
		t.Fatal("missing hold")
	}
}

func TestOVSCommand(t *testing.T) {
	f := ovsExample(t)
	args, in := f.stream()
	checkOVSCLI(t, args, in, 0)
	checkOVSCLI(t, args[:5], in, 2)
	verify(t, in, 3) // never extend the nine-row command implicitly
	for _, bad := range []string{in + "{}\n", strings.TrimSuffix(in, "\n"), f.prior,
		strings.Replace(in, "fnos-lxc-lab/v2", "fnos-lxc-lab/v1", 1),
		strings.Replace(in, "fnos-lxc-ovs-witness/v2", fakeKey, 1),
		strings.Replace(in, "client-via-guest", fakeKey, 1), f.prior + strings.Repeat("x", maxAudit+1) + "\n"} {
		checkOVSCLI(t, args, bad, 3)
	}
	for _, i := range []int{4, 5} {
		bad := append([]string{}, args...)
		bad[i] = digest([]byte("other"))
		checkOVSCLI(t, bad, in, 3)
	}
	lines := strings.Split(in, "\n")
	lines[10] = strings.Replace(lines[10], `"RXDelta":0`, `"RXDelta":1,"RXDelta":0`, 1)
	args[5] = digest([]byte(lines[10] + "\n"))
	checkOVSCLI(t, args, strings.Join(lines, "\n"), 3)
}

// Even if the submitter recomputes both line hashes, contradictory observations
// cannot be made consistent by editing only one side of a comparison.
func TestOVSIndependentWitnesses(t *testing.T) {
	for name, change := range map[string]func(*ovsPlan, *[5]ovsSample){
		"replayed read":          func(_ *ovsPlan, s *[5]ovsSample) { s[4].ReadID = s[1].ReadID },
		"v1":                     func(p *ovsPlan, _ *[5]ovsSample) { p.Schema = "fnos-lxc-ovs-witness/v1" },
		"demo":                   func(p *ovsPlan, _ *[5]ovsSample) { p.Source = "demo" },
		"other run":              func(p *ovsPlan, _ *[5]ovsSample) { p.Launch = testPins.manager },
		"wrong subject":          func(p *ovsPlan, _ *[5]ovsSample) { p.UIDBase += 65536 },
		"other profile":          func(p *ovsPlan, _ *[5]ovsSample) { p.StagedSHA256 = testPins.rootfs },
		"other no NIC":           func(p *ovsPlan, _ *[5]ovsSample) { p.NoNICSHA256 = testPins.rootfs },
		"same role":              func(p *ovsPlan, _ *[5]ovsSample) { p.ClientTag = p.HostTag },
		"spoof gateway":          func(p *ovsPlan, _ *[5]ovsSample) { p.GatewayMAC = p.Reserved.MAC },
		"off subnet":             func(p *ovsPlan, _ *[5]ovsSample) { p.ClientIP = "10.77.89.15" },
		"on link target":         func(p *ovsPlan, _ *[5]ovsSample) { p.TargetIP = "10.77.88.60" },
		"IP collision":           func(_ *ovsPlan, s *[5]ovsSample) { s[2].Host.Addresses = append(s[2].Host.Addresses, "10.77.88.2") },
		"host gateway":           func(_ *ovsPlan, s *[5]ovsSample) { s[2].Host.Gateway = "10.77.88.2" },
		"host DNS":               func(_ *ovsPlan, s *[5]ovsSample) { s[1].Host.DNS[0] = "10.77.88.2" },
		"routes changed":         func(_ *ovsPlan, s *[5]ovsSample) { s[4].Host.RoutesSHA256 = testPins.rootfs },
		"resolver changed":       func(_ *ovsPlan, s *[5]ovsSample) { s[4].Host.ResolverSHA256 = testPins.rootfs },
		"DHCP config":            func(_ *ovsPlan, s *[5]ovsSample) { s[3].Monitor.DHCPConfigSHA256 = testPins.rootfs },
		"guest offers":           func(_ *ovsPlan, s *[5]ovsSample) { s[2].Monitor.OtherOffers = 1 },
		"no baseline offer":      func(_ *ovsPlan, s *[5]ovsSample) { s[0].Monitor.MainOffers = 0 },
		"no independent control": func(_ *ovsPlan, s *[5]ovsSample) { s[2].Monitor.ManagementReplies = 0 },
		"RA":                     func(_ *ovsPlan, s *[5]ovsSample) { s[1].Monitor.RouterAdvertisements = 1 },
		"UDP67":                  func(_ *ovsPlan, s *[5]ovsSample) { s[0].Guest.UDP67 = 1 },
		"UDP547":                 func(_ *ovsPlan, s *[5]ovsSample) { s[0].Guest.UDP547 = 1 },
		"NDP":                    func(_ *ovsPlan, s *[5]ovsSample) { s[0].Guest.NDPProxies = 1 },
		"wrong veth":             func(_ *ovsPlan, s *[5]ovsSample) { s[2].Port.HostIfLink++ },
		"same netns":             func(_ *ovsPlan, s *[5]ovsSample) { s[1].Guest.NetNS = s[1].Host.NetNS },
		"wrong UUID":             func(_ *ovsPlan, s *[5]ovsSample) { s[1].Port.PortUUID = s[1].Port.InterfaceUUID },
		"wrong VLAN":             func(_ *ovsPlan, s *[5]ovsSample) { s[1].Port.AccessVLAN++ },
		"wrong OF port":          func(_ *ovsPlan, s *[5]ovsSample) { s[1].Port.OFPort = 1 },
		"no link":                func(_ *ovsPlan, s *[5]ovsSample) { s[1].Port.LinkUp = false },
		"wrong default device":   func(_ *ovsPlan, s *[5]ovsSample) { s[2].Port.DefaultDevice = "lo" },
		"own upstream":           func(_ *ovsPlan, s *[5]ovsSample) { s[2].Port.Effective.Gateway = "10.77.88.2" },
		"routing not restored":   func(_ *ovsPlan, s *[5]ovsSample) { s[3].Client = s[2].Client },
		"DNS not restored":       func(_ *ovsPlan, s *[5]ovsSample) { s[4].Client.DNS = s[2].Client.DNS },
		"stale ARP":              func(_ *ovsPlan, s *[5]ovsSample) { s[3].Client.GatewayMAC = s[2].Client.GatewayMAC },
		"leftover port":          func(_ *ovsPlan, s *[5]ovsSample) { s[4].Port = s[3].Port },
		"reordered":              func(_ *ovsPlan, s *[5]ovsSample) { s[2], s[3] = s[3], s[2] },
		"expired":                func(_ *ovsPlan, s *[5]ovsSample) { s[4].At += 3600000 },
		"no client":              func(_ *ovsPlan, s *[5]ovsSample) { s[2].AtClient = nil },
		"no guest":               func(_ *ovsPlan, s *[5]ovsSample) { s[2].AtGuest = nil },
		"no delta":               func(_ *ovsPlan, s *[5]ovsSample) { s[2].RXDelta = 0 },
		"unrelated DNS":          func(_ *ovsPlan, s *[5]ovsSample) { s[2].AtGuest.DNSAnswerSHA256 = testPins.manager },
		"wrong upstream DNS":     func(_ *ovsPlan, s *[5]ovsSample) { s[2].AtGuest.Resolver = "10.77.88.2" },
		"other traffic":          func(_ *ovsPlan, s *[5]ovsSample) { s[2].AtGuest.PayloadSHA256 = testPins.manager },
	} {
		t.Run(name, func(t *testing.T) {
			f := ovsExample(t)
			change(&f.plan, &f.audit.Samples)
			args, in := f.stream()
			checkOVSCLI(t, args, in, 3)
		})
	}
}

func TestOVSReservedDHCP(t *testing.T) {
	f := ovsExample(t)
	prev, err := nativeSequence(bufio.NewReader(strings.NewReader(f.prior)), testPins)
	if err != nil {
		t.Fatal(err)
	}
	f.id.Request.AddressMode, f.id.Request.Address, f.id.Request.Gateway, f.id.Request.DNS = "dhcp", "", "", [3]string{}
	check := func(want bool) {
		t.Helper()
		if err := verifyOVSRun(f.plan, testPins.launch, prev, f.id, f.audit.Samples); (err == nil) != want {
			t.Fatalf("lease check: %v", err)
		}
	}
	check(false)
	for i := 1; i <= 3; i++ {
		f.audit.Samples[i].Port.LeaseIssuer = f.plan.Reserved.Gateway
	}
	check(true)
	f.audit.Samples[1].Port.LeaseIssuer = "10.77.88.2"
	check(false)
	f.audit.Samples[1].Port.LeaseIssuer = f.plan.Reserved.Gateway
	f.audit.Samples[2].Port.Effective.Address = "10.77.88.4/24"
	check(false)
}
