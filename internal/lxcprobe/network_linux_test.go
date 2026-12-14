package lxcprobe

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"strings"
	"testing"
	"testing/fstest"

	"fnos-router/internal/guest"
)

const arpHeader = "IP address       HW type     Flags       HW address            Mask     Device\n"

func candidate() guest.Network {
	return guest.Network{AddressMode: "static", MAC: "02:AB:CD:44:55:66", Address: "192.168.40.57/24", Gateway: "192.168.40.1", DNS: []string{"192.168.40.1"}}
}

func networkFixture(t *testing.T) (source, fstest.MapFS) {
	t.Helper()
	s, f := fixture(t)
	// The real daemon, user database, network namespace and ARP table must
	// never be consulted by these tests.
	f["usr/bin/incus"] = &fstest.MapFile{Mode: 0755}
	s.incus = func(context.Context) error { return nil }
	for name, value := range map[string]string{"mtu": "1500", "ifindex": "11", "operstate": "up", "carrier": "1"} {
		f["sys/class/net/lan0/"+name] = &fstest.MapFile{Data: []byte(value + "\n")}
	}
	f["proc/net/arp"] = &fstest.MapFile{Data: []byte(arpHeader +
		"192.168.40.223 0x1 0x02 02:01:02:03:04:05 * lan0\n" +
		"192.168.40.57 0x1 0x02 02:ab:cd:44:55:66 * lan0.1\n")}
	s.interfaces = func() ([]net.Interface, error) {
		return []net.Interface{
			{Name: "lan0", Flags: net.FlagUp, Index: 11, HardwareAddr: net.HardwareAddr{2, 1, 2, 3, 4, 6}},
			{Name: "other-nic", Index: 12, HardwareAddr: net.HardwareAddr{2, 1, 2, 3, 4, 7}},
		}, nil
	}
	s.addresses = func() ([]net.Addr, error) {
		return []net.Addr{
			&net.IPNet{IP: net.ParseIP("192.168.40.233"), Mask: net.CIDRMask(24, 32)},
			&net.IPAddr{IP: net.ParseIP("2001:db8::123")},
		}, nil
	}
	return s, f
}

func networkPlan(t *testing.T, s source, n guest.Network) Plan {
	t.Helper()
	p, err := s.preview(context.Background(), "lan0", &n)
	if err != nil || p.Network == nil {
		t.Fatalf("missing evidence: %+v, %v", p, err)
	}
	return p
}

func TestPreviewNetworkNeverMeansFree(t *testing.T) {
	s, _ := networkFixture(t)
	r := s.probe(context.Background())
	if len(r.BridgeLinks) != 2 || r.BridgeLinks[0].Bridge != "lan0" || r.BridgeLinks[0].Status != "up" || r.BridgeLinks[1].Status != unknown {
		t.Fatal(r.BridgeLinks)
	}
	p := networkPlan(t, s, candidate())
	e := p.Network
	if e.HostIP != notSeen || e.HostMAC != notSeen || e.ARPIP != notSeen || e.ARPMAC != notSeen || e.Verdict != "review" ||
		e.MAC != "02:ab:cd:44:55:66" || e.Link.Carrier != "on" || e.Link.OperState != "up" || e.Link.MTU != 1500 ||
		!strings.Contains(e.Scope, "不代表地址可用") || !p.Isolated || !p.Unprivileged {
		t.Fatal(p, e)
	}
	if len(p.Rollback) != 3 || !strings.Contains(p.Rollback[0], "不删除已有桥") || !strings.Contains(p.Rollback[1], "DNS") || !strings.Contains(p.Rollback[2], "断网") {
		t.Fatal("incomplete rollback advice", p.Rollback)
	}
	// No local address listing or unrelated neighbor information in the API.
	data, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	for _, private := range []string{"192.168.40.223", "02:01:02:03:04", "other-nic", "192.168.40.233", "2001:db8", "lan0.1"} {
		if strings.Contains(string(data), private) {
			t.Fatal("host inventory exposed", private)
		}
	}
	for _, required := range []string{`"network":`, `"addressMode":"static"`, `"hostIP":"not_seen"`, `"arpMAC":"not_seen"`, `"rollback":[`, `"verdict":"review"`} {
		if !strings.Contains(string(data), required) {
			t.Fatal("missing API field", required)
		}
	}
}

func TestPreviewFindsLocalConflictsEvenOnAnotherInterface(t *testing.T) {
	s, _ := networkFixture(t)
	interfaces := s.interfaces
	s.interfaces = func() ([]net.Interface, error) {
		items, _ := interfaces()
		items[1].HardwareAddr, _ = net.ParseMAC(candidate().MAC)
		return items, nil
	}
	s.addresses = func() ([]net.Addr, error) {
		return []net.Addr{&net.IPAddr{IP: net.ParseIP("::ffff:192.168.40.57")}}, nil
	}
	p := networkPlan(t, s, candidate())
	if e := p.Network; e.Verdict != "blocked" || e.HostIP != conflict || e.HostMAC != conflict ||
		e.ARPIP != notSeen || e.ARPMAC != notSeen || !strings.Contains(strings.Join(p.Warnings, ""), "本机接口冲突") {
		t.Fatal(p, e)
	}
}

// Replay the isolated Linux internal port from docs/offline-ovsdb.zh-CN.md.
// A down device can still own a /32 and a MAC. Neither a missing carrier
// signal nor an empty ARP cache should hide either kind of local conflict.
func TestPreviewDownBridgeKeepsConflictEvidence(t *testing.T) {
	s, f := networkFixture(t)
	delete(f, "usr/bin/incus")
	delete(f, "usr/bin/lxc-start")
	delete(f, "sys/class/net/lan0/carrier")
	f["sys/class/net/lan0/operstate"].Data = []byte("down\n")
	f["proc/net/arp"].Data = []byte(arpHeader)
	s.listOVS = func(context.Context, string) (string, error) { return "lan0\n", nil }
	localMAC := net.HardwareAddr{2, 1, 2, 3, 4, 6}
	s.interfaces = func() ([]net.Interface, error) {
		return []net.Interface{{Name: "lan0", Index: 11, HardwareAddr: localMAC}}, nil
	}
	s.addresses = func() ([]net.Addr, error) {
		return []net.Addr{&net.IPNet{IP: net.ParseIP("192.168.40.9"), Mask: net.CIDRMask(32, 32)}}, nil
	}
	r := s.probe(context.Background())
	check(t, r, "ovs", available)
	if r.Ready || len(r.Bridges) != 1 || r.Bridges[0] != "lan0" {
		t.Fatal("OVS visibility is not backend readiness", r)
	}
	for _, tc := range []struct{ name, address, mac, hostIP, hostMAC string }{
		{"neither", candidate().Address, candidate().MAC, notSeen, notSeen},
		{"IPv4 only", "192.168.40.9/24", candidate().MAC, conflict, notSeen},
		{"MAC only", candidate().Address, localMAC.String(), notSeen, conflict},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := candidate()
			n.Address, n.MAC = tc.address, tc.mac
			e := networkPlan(t, s, n).Network
			if e.Link.Status != "down" || e.Link.Carrier != unknown || e.Verdict != "blocked" ||
				e.HostIP != tc.hostIP || e.HostMAC != tc.hostMAC || e.ARPIP != notSeen || e.ARPMAC != notSeen {
				t.Fatal(e)
			}
		})
	}
	t.Run("database denied despite visible interface", func(t *testing.T) {
		s.listOVS = func(context.Context, string) (string, error) { return "lan0\n", fs.ErrPermission }
		s.interfaces = func() ([]net.Interface, error) { t.Fatal("unexpected interface inventory"); return nil, nil }
		s.addresses = func() ([]net.Addr, error) { t.Fatal("unexpected address inventory"); return nil, nil }
		check(t, s.probe(context.Background()), "ovs", unknown)
		n := candidate()
		if p, err := s.preview(context.Background(), "lan0", &n); err == nil || p.Network != nil {
			t.Fatalf("unverified bridge produced a preview: %+v, %v", p, err)
		}
	})
}

func TestPreviewOnlyConsidersSelectedBridgeARP(t *testing.T) {
	for _, tc := range []struct{ name, row, ip, mac, verdict string }{
		{"empty", "", notSeen, notSeen, "review"},
		{"other bridge", "192.168.40.57 0x1 0x2 02:AB:CD:44:55:66 * lan0.1", notSeen, notSeen, "review"},
		{"static IP", "192.168.40.57 0x1 0x2 6c:01:02:03:04:05 * lan0", conflict, notSeen, "blocked"},
		{"MAC only", "192.168.40.58 0x1 0x6 02:ab:cd:44:55:66 * lan0", notSeen, conflict, "blocked"},
		{"both", "192.168.40.57 0x1 0x2 02:ab:cd:44:55:66 * lan0", conflict, conflict, "blocked"},
		{"pending", "192.168.40.57 0x1 0x0 00:00:00:00:00:00 * lan0", unknown, notSeen, "blocked"},
		{"unrelated pending", "192.168.40.58 0x1 0x0 00:00:00:00:00:00 * lan0", notSeen, notSeen, "review"},
		{"proxy", "192.168.40.57 0x1 0xc 00:00:00:00:00:00 * lan0", unknown, notSeen, "blocked"},
		{"malformed", "192.168.40.57 0x1 bad 02:ab:cd:44:55:66 * lan0", unknown, unknown, "blocked"},
		{"bad link layer", "192.168.40.57 0x1 0x2 00:00:00:00:00:00 * lan0", unknown, unknown, "blocked"},
		{"oversized line", strings.Repeat("x", 513), unknown, unknown, "blocked"},
		{"known conflict beats bad rows", "bad\n192.168.40.57 0x1 0x2 02:ab:cd:44:55:66 * lan0\nbad", conflict, conflict, "blocked"},
		{"over row budget", strings.Repeat("192.168.40.58 0x1 0x2 6c:01:02:03:04:05 * lan0\n", maxARPRows+1), unknown, unknown, "blocked"},
		{"over byte budget", strings.Repeat("x", maxARPBytes+1), unknown, unknown, "blocked"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, f := networkFixture(t)
			f["proc/net/arp"].Data = []byte(arpHeader + tc.row + "\n")
			e := networkPlan(t, s, candidate()).Network
			if e.ARPIP != tc.ip || e.ARPMAC != tc.mac || e.Verdict != tc.verdict {
				t.Fatal(e)
			}
		})
	}
}

func TestDHCPDoesNotClaimAnIPAddress(t *testing.T) {
	s, f := networkFixture(t)
	n := guest.Network{AddressMode: "dhcp", MAC: candidate().MAC}
	s.addresses = func() ([]net.Addr, error) { t.Fatal("queried IP for DHCP client"); return nil, nil }
	e := networkPlan(t, s, n).Network
	if e.HostIP != notApplicable || e.ARPIP != notApplicable || e.Verdict != "review" {
		t.Fatal(e)
	}
	f["proc/net/arp"].Data = []byte(arpHeader + "192.168.40.57 0x1 0x2 02:ab:cd:44:55:66 * lan0")
	e = networkPlan(t, s, n).Network
	if e.ARPIP != notApplicable || e.ARPMAC != conflict || e.Verdict != "blocked" {
		t.Fatal(e)
	}
}

func TestPreviewUnknownsNeverPass(t *testing.T) {
	for _, tc := range []struct{ name, field, value, state string }{
		{"down", "operstate", "down", "down"},
		{"lower layer down", "operstate", "lowerlayerdown", "down"},
		{"dormant", "operstate", "dormant", unknown},
		{"carrier lost", "carrier", "0", "down"},
		{"malformed", "carrier", "1 2", unknown},
		{"missing signal", "carrier", "", unknown},
		{"no index", "ifindex", "0", unknown},
		{"other namespace", "ifindex", "42", unknown},
		{"untrusted state", "operstate", "<untrusted>", unknown},
		{"bounded", "operstate", "up" + strings.Repeat(" ", 64), unknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, f := networkFixture(t)
			path := "sys/class/net/lan0/" + tc.field
			if tc.value == "" {
				delete(f, path)
			} else {
				f[path].Data = []byte(tc.value)
			}
			// A healthy host can list a single bridge whose local link cannot
			// be used. Keep it inspectable, but never promote a plan to review.
			s.listOVS = func(context.Context, string) (string, error) { return "lan0\n", nil }
			r := s.probe(t.Context())
			check(t, r, "ovs", available)
			if !r.Ready || len(r.Bridges) != 1 || r.Bridges[0] != "lan0" ||
				len(r.BridgeLinks) != 1 || r.BridgeLinks[0].Bridge != "lan0" {
				t.Fatal("lost host or bridge evidence", r)
			}
			e := networkPlan(t, s, candidate()).Network
			if e.Link.Status != tc.state || e.Verdict != "blocked" || strings.Contains(e.Link.OperState, "<") {
				t.Fatal(e)
			}
		})
	}
	s, f := networkFixture(t)
	s.addresses = func() ([]net.Addr, error) { return nil, errors.New("sensitive diagnostic") }
	f["proc/net/arp"].Data = []byte("unrecognized header")
	p := networkPlan(t, s, candidate())
	b, _ := json.Marshal(p)
	if e := p.Network; e.HostIP != unknown || e.HostMAC != notSeen || e.ARPIP != unknown || e.ARPMAC != unknown || e.Verdict != "blocked" || strings.Contains(string(b), "sensitive diagnostic") {
		t.Fatal(e)
	}
	delete(f, "proc/net/arp")
	s.interfaces = func() ([]net.Interface, error) { return nil, fs.ErrPermission }
	if e := networkPlan(t, s, candidate()).Network; e.HostMAC != unknown || e.ARPMAC != unknown || e.Link.Status != unknown || e.Verdict != "blocked" {
		t.Fatal(e)
	}
}

func TestPreviewDoesNotMixSnapshotsOfReplacedBridge(t *testing.T) {
	s, f := networkFixture(t)
	interfaces := s.interfaces
	s.interfaces = func() ([]net.Interface, error) {
		f["sys/class/net/lan0/ifindex"].Data = []byte("12")
		return interfaces()
	}
	e := networkPlan(t, s, candidate()).Network
	if e.Link.Status != unknown || e.Link.MTU != 0 || e.ARPMAC != unknown || e.ARPIP != unknown || e.Verdict != "blocked" {
		t.Fatal(e)
	}
}

func TestPreviewChecksInputAndCancellationBeforeGathering(t *testing.T) {
	s, _ := networkFixture(t)
	n := candidate()
	s.addresses = func() ([]net.Addr, error) { t.Fatal("unexpected addresses lookup"); return nil, nil }
	s.interfaces = func() ([]net.Interface, error) { t.Fatal("unexpected interfaces lookup"); return nil, nil }
	if _, err := s.preview(context.Background(), "br-local", &n); err == nil {
		t.Fatal("non-OVS bridge")
	}
	if p, err := s.preview(context.Background(), "lan0", nil); err != nil || p.Network != nil {
		t.Fatal("bridge-only API unexpectedly inspected guest", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.addresses = func() ([]net.Addr, error) { cancel(); return nil, nil }
	if _, err := s.preview(ctx, "lan0", &n); !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation was ignored", err)
	}
	s.listOVS = func(context.Context, string) (string, error) { t.Fatal("unvalidated OVS call"); return "", nil }
	n.MAC = "not-a-mac"
	if _, err := s.preview(context.Background(), "lan0", &n); err == nil {
		t.Fatal("invalid MAC")
	}
	if _, err := PreviewNetwork(context.Background(), "../etc", candidate()); err == nil {
		t.Fatal("invalid bridge")
	}
}

func TestBridgeAndInventoryWorkBounds(t *testing.T) {
	s, _ := networkFixture(t)
	var names strings.Builder
	names.WriteString("lan0\n")
	for i := range maxBridgeCandidates {
		fmt.Fprintf(&names, "br%d\n", i)
	}
	s.listOVS = func(context.Context, string) (string, error) { return names.String(), nil }
	if b, err := s.bridges(context.Background()); err == nil || len(b) != 0 {
		t.Fatal("unexpected partial inventory", b, err)
	}
	s, _ = networkFixture(t)
	interfaces := s.interfaces
	s.interfaces = func() ([]net.Interface, error) {
		items, _ := interfaces()
		return append(items, make([]net.Interface, maxInterfaces)...), nil
	}
	s.addresses = func() ([]net.Addr, error) {
		items := make([]net.Addr, maxAddresses+1)
		for i := range items {
			items[i] = &net.IPAddr{IP: net.IPv4(10, 1, 2, 3)}
		}
		return items, nil
	}
	if e := networkPlan(t, s, candidate()).Network; e.HostIP != unknown || e.HostMAC != unknown || e.Verdict != "blocked" {
		t.Fatal(e)
	}
}

func TestConflictingLinkAndAddressEvidenceIsConservative(t *testing.T) {
	for _, tc := range []struct {
		name       string
		change     func(*net.Interface)
		wantStatus string
	}{
		{"admin disabled", func(i *net.Interface) { i.Flags &^= net.FlagUp }, "down"},
		{"invalid MAC", func(i *net.Interface) { i.HardwareAddr = make(net.HardwareAddr, 6) }, unknown},
		{"renamed", func(i *net.Interface) { i.Name = "renamed0" }, unknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _ := networkFixture(t)
			interfaces := s.interfaces
			s.interfaces = func() ([]net.Interface, error) {
				items, _ := interfaces()
				tc.change(&items[0])
				return items, nil
			}
			e := networkPlan(t, s, candidate()).Network
			if e.Link.Status != tc.wantStatus || e.Verdict != "blocked" {
				t.Fatal(e)
			}
		})
	}
	s, _ := networkFixture(t)
	s.addresses = func() ([]net.Addr, error) { return []net.Addr{(*net.IPAddr)(nil), nil}, nil }
	e := networkPlan(t, s, candidate()).Network
	if e.HostIP != unknown || e.Verdict != "blocked" {
		t.Fatal(e)
	}
}
