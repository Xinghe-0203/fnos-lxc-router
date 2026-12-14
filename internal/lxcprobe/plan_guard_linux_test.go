package lxcprobe

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"testing"

	"fnos-router/internal/guest"
)

// Replay through the entry point used for FPK plans. All observations,
// including the late link changes, come from in-memory test snapshots.
func fpkTrial(t *testing.T, s source, n guest.Network) Plan {
	t.Helper()
	s.incus = func(context.Context) error { t.Fatal("unexpected API lookup"); return nil }
	p, err := s.forFPK().PreviewNetwork(t.Context(), "lan0", n)
	if err != nil || p.Network == nil {
		t.Fatalf("missing FPK evidence: %+v, %v", p, err)
	}
	return p
}

func TestFPKUpstreamGatewayIsNotTheHost(t *testing.T) {
	for _, tc := range []struct {
		name, host, guestAddress     string
		incomplete                   bool
		verdict, hostIP, hostGateway string
	}{
		{"normal", "192.168.40.233", "192.168.40.57/24", false, "review", notSeen, notSeen},
		{"gateway on another local interface", "192.168.40.1", "192.168.40.57/24", false, "blocked", notSeen, conflict},
		{"mapped IPv4", "::ffff:192.168.40.1", "192.168.40.57/24", false, "blocked", notSeen, conflict},
		{"incomplete inventory with positive match", "192.168.40.1", "192.168.40.57/24", true, "blocked", unknown, conflict},
		{"incomplete inventory without match", "192.168.40.233", "192.168.40.57/24", true, "blocked", unknown, unknown},
		{"host IP hit does not imply gateway hit", "192.168.40.233", "192.168.40.233/24", false, "blocked", conflict, notSeen},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, f := networkFixture(t)
			delete(f, "usr/bin/lxc-start") // Avoid even the native-LXC account lookup.
			n := candidate()
			n.Address = tc.guestAddress
			calls := 0
			s.addresses = func() ([]net.Addr, error) {
				calls++
				var err error
				if tc.incomplete {
					err = errors.New("private detail")
				}
				return []net.Addr{&net.IPAddr{IP: net.ParseIP(tc.host)}}, err
			}
			p := fpkTrial(t, s, n)
			if calls != 1 || p.Network.Verdict != tc.verdict || p.Network.HostIP != tc.hostIP {
				t.Fatalf("unexpected gateway decision: calls=%d, evidence=%+v", calls, p.Network)
			}
			data, err := json.Marshal(p)
			if err != nil || strings.Contains(string(data), tc.host) || strings.Contains(string(data), "private detail") {
				t.Fatal("disclosed inventory or raw diagnostic")
			}
			if !strings.Contains(string(data), `"hostGateway":"`+tc.hostGateway+`"`) {
				t.Fatal("incorrect or missing hostGateway evidence")
			}
			if tc.hostGateway == conflict && !strings.Contains(strings.Join(p.Warnings, " "), "上游网关与本机地址重合") {
				t.Fatal("missing operator guidance")
			}
		})
	}
}

func TestFPKLinkChangeDuringAddressComparison(t *testing.T) {
	for _, tc := range []struct{ name, field, latest string }{
		{"carrier lost", "carrier", "0"},
		{"carrier no longer readable", "carrier", ""},
		{"interface down", "operstate", "down"},
		{"state ambiguous", "operstate", "dormant"},
		{"MTU changed", "mtu", "1280"},
		{"MTU no longer readable", "mtu", ""},
	} {
		for _, mode := range []string{"static", "dhcp"} {
			t.Run(tc.name+"/"+mode, func(t *testing.T) {
				s, f := networkFixture(t)
				delete(f, "usr/bin/lxc-start")
				n := candidate()
				if mode == "dhcp" {
					n = guest.Network{AddressMode: mode, MAC: n.MAC}
					s.addresses = func() ([]net.Addr, error) { t.Fatal("queried DHCP IP"); return nil, nil }
				}
				original := s.interfaces
				s.interfaces = func() ([]net.Interface, error) {
					path := "sys/class/net/lan0/" + tc.field
					if tc.latest == "" {
						delete(f, path)
					} else {
						f[path].Data = []byte(tc.latest + "\n")
					}
					return original()
				}
				p := fpkTrial(t, s, n)
				e := p.Network
				if e.Verdict != "blocked" || e.Link.Status == "up" || e.Link.Carrier == "on" || e.Link.MTU != 0 {
					t.Fatalf("stale link promoted: %+v", e)
				}
				if !strings.Contains(strings.Join(p.Warnings, " "), "保持断网") {
					t.Fatal("operator did not receive hold instruction")
				}
			})
		}
	}
}

func TestFPKDriftPreservesObservedConflicts(t *testing.T) {
	s, f := networkFixture(t)
	delete(f, "usr/bin/lxc-start")
	n := candidate()
	// A partial record must not erase either positive hit, even when the
	// interface subsequently loses carrier without being replaced.
	s.addresses = func() ([]net.Addr, error) {
		return []net.Addr{
			&net.IPNet{IP: net.ParseIP("192.168.40.57"), Mask: net.CIDRMask(24, 32)},
			&net.IPAddr{IP: net.ParseIP(n.Gateway)}, nil,
		}, nil
	}
	f["proc/net/arp"].Data = []byte(arpHeader + "192.168.40.57 0x1 0x2 02:ab:cd:44:55:66 * lan0\n")
	original := s.interfaces
	s.interfaces = func() ([]net.Interface, error) {
		f["sys/class/net/lan0/carrier"].Data = []byte("0\n")
		return original()
	}
	e := fpkTrial(t, s, n).Network
	if e.Link.Status != unknown || e.Verdict != "blocked" || e.HostGateway != conflict ||
		e.HostIP != conflict || e.ARPIP != conflict || e.ARPMAC != conflict {
		t.Fatalf("lost conflict while rejecting stale link: %+v", e)
	}
}

func TestFPKDHCPHasNoUpstreamEvidence(t *testing.T) {
	s, f := networkFixture(t)
	delete(f, "usr/bin/lxc-start")
	s.addresses = func() ([]net.Addr, error) { t.Fatal("unexpected IP query"); return nil, nil }
	e := fpkTrial(t, s, guest.Network{AddressMode: "dhcp", MAC: candidate().MAC}).Network
	if e.HostGateway != notApplicable || e.Verdict != "review" {
		t.Fatalf("invented a gateway for an unleased client: %+v", e)
	}
}
