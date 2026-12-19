package coldlan

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"fnos-router/internal/guest"
)

func sample(t *testing.T) (ColdCopy, guest.Network) {
	t.Helper()
	b, err := os.ReadFile("../../testdata/service-policy.json")
	if err != nil {
		t.Fatal(err)
	}
	var lab struct{ Source, Target guest.Network }
	if err := json.Unmarshal(b, &lab); err != nil {
		t.Fatal(err)
	}
	network, dhcp, err := guest.InitialLAN(lab.Source)
	if err != nil {
		t.Fatal(err)
	}
	// Pin from the synthetic source before any R0 mutation, not from the
	// bytes being reviewed. The archive round trip is in the parent package.
	return ColdCopy{Network: network, DHCP: dhcp, ExpectedSHA256: sha256.Sum256([]byte(network)), Source: lab.Source}, lab.Target
}

func reject(t *testing.T, r0 ColdCopy, target guest.Network, want error) {
	t.Helper()
	p, err := Preview(r0, target)
	if !errors.Is(err, want) || !reflect.DeepEqual(p, Proposal{}) {
		t.Fatalf("want %v with no proposal; got %v, empty=%t", want, err, reflect.DeepEqual(p, Proposal{}))
	}
}

// Historical network file pins from the pre-planner service-policy fixture.
// They are not archive digests and must not be reused for a real copy.
func TestFixturePinsAndByteDrift(t *testing.T) {
	source, target := sample(t)
	p, err := Preview(source, target)
	if err != nil ||
		hex.EncodeToString(p.BeforeSHA256[:]) != "50e3f25367f876c3f63dd40198096bc3859848ed6cd2b6278a4b0739583fb48b" ||
		hex.EncodeToString(p.AfterSHA256[:]) != "9b57c620e4a9e89424bc04eba1884ec5939da2ad47aaf7e5fda50011891f2f1f" {
		t.Fatal("unexpected change to historical fixture bytes", err)
	}
	for i := range len(source.Network) {
		r0 := source
		b := []byte(r0.Network)
		b[i] ^= 1
		r0.Network = string(b)
		reject(t, r0, target, ErrSource)
	}
	for i := range len(source.DHCP) {
		r0 := source
		b := []byte(r0.DHCP)
		b[i] ^= 1
		r0.DHCP = string(b)
		reject(t, r0, target, ErrLayout)
	}
	t.Logf("rejected one-bit drift at each of %d network and %d DHCP byte positions", len(source.Network), len(source.DHCP))
}

func TestExactPreviewAndOrderedDNS(t *testing.T) {
	r0, target := sample(t)
	target.Address = "10.91.2.19/25"
	target.DNS = []string{"10.91.2.4", "10.91.2.1", "10.91.2.3"}
	p, err := Preview(r0, target)
	if err != nil {
		t.Fatal(err)
	}
	want := []Change{
		{14, "    option ipaddr '10.91.1.9'\n", "    option ipaddr '10.91.2.19'\n"},
		{15, "    option netmask '255.255.255.0'\n", "    option netmask '255.255.255.128'\n"},
		{16, "    option gateway '10.91.1.1'\n", "    option gateway '10.91.2.1'\n"},
		{17, "    list dns '10.91.1.1'\n", "    list dns '10.91.2.4'\n"},
		{18, "", "    list dns '10.91.2.1'\n"},
		{19, "", "    list dns '10.91.2.3'\n"},
	}
	if !slices.Equal(p.Changes, want) || p.BeforeSHA256 != r0.ExpectedSHA256 ||
		p.AfterSHA256 != sha256.Sum256([]byte(p.Network)) || p.AfterSHA256 == p.BeforeSHA256 {
		t.Fatal("inexact line changes, order or digest")
	}
	// Reconstruct the proposal using only the reviewed edits and old bytes.
	lines := strings.SplitAfter(r0.Network, "\n")
	lines = append(lines, "", "")
	for _, c := range want {
		if lines[c.Line-1] != c.Before {
			t.Fatal("old line mismatch", c.Line)
		}
		lines[c.Line-1] = c.After
	}
	if strings.Join(lines, "") != p.Network {
		t.Fatal("unreported byte change")
	}

	back, err := Preview(ColdCopy{Network: p.Network, DHCP: r0.DHCP, ExpectedSHA256: p.AfterSHA256, Source: target}, r0.Source)
	if err != nil || back.Network != r0.Network || back.AfterSHA256 != r0.ExpectedSHA256 || len(back.Changes) != len(want) {
		t.Fatal("reverse preview lost original bytes", err)
	}
	for i, c := range want {
		if back.Changes[i] != (Change{c.Line, c.After, c.Before}) {
			t.Fatal("wrong DNS tail deletion or reverse edit")
		}
	}
}

func TestDNSOrderAndNoOp(t *testing.T) {
	r0, target := sample(t)
	r0.Source.DNS = []string{"10.91.1.1", "10.91.1.4"}
	net, _, err := guest.InitialLAN(r0.Source)
	if err != nil {
		t.Fatal(err)
	}
	r0.Network, r0.ExpectedSHA256 = net, sha256.Sum256([]byte(net))
	next := r0.Source
	next.MAC = target.MAC // host-only change must not appear as a UCI edit
	reject(t, r0, next, ErrUnchanged)
	next.DNS = []string{"10.91.1.4", "10.91.1.1"}
	p, err := Preview(r0, next)
	if err != nil || len(p.Changes) != 2 || p.Changes[0].Line != 17 || p.Changes[1].Line != 18 ||
		!strings.HasSuffix(p.Network, "    list dns '10.91.1.4'\n    list dns '10.91.1.1'\n") {
		t.Fatal("DNS preference was reordered", err)
	}
	next.DNS[0] = "10.91.1.8"
	if p.Changes[0].After != "    list dns '10.91.1.4'\n" || p.AfterSHA256 != sha256.Sum256([]byte(p.Network)) {
		t.Fatal("proposal retained mutable input")
	}
}

func TestRefuseUnpinnedAndNoncanonicalCopies(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*ColdCopy)
		want error
	}{
		{"missing-pin", func(c *ColdCopy) { c.ExpectedSHA256 = [32]byte{} }, ErrSource},
		{"stale-pin", func(c *ColdCopy) { c.ExpectedSHA256[0] ^= 1 }, ErrSource},
		{"missing-dhcp", func(c *ColdCopy) { c.DHCP = "" }, ErrSource},
		{"empty", func(c *ColdCopy) { c.Network = "" }, ErrSource},
		{"oversize", func(c *ColdCopy) { c.DHCP = strings.Repeat("x", 4097) }, ErrSource},
		{"old-tuple-mismatch", func(c *ColdCopy) { c.Source.Gateway = "10.91.1.3" }, ErrLayout},
		{"old-client-mode", func(c *ColdCopy) { c.Source = guest.Network{MAC: c.Source.MAC, AddressMode: "dhcp"} }, ErrLayout},
		{"dhcp-mismatch", func(c *ColdCopy) { c.DHCP = strings.Replace(c.DHCP, "ignore '1'", "ignore '0'", 1) }, ErrLayout},
		{"extra-uci", func(c *ColdCopy) { c.Network += "config interface 'custom'\n" }, ErrLayout},
		{"duplicate-ip", func(c *ColdCopy) { c.Network += "    option ipaddr '10.91.1.9'\n" }, ErrLayout},
		{"comment", func(c *ColdCopy) { c.Network += "# keep custom setting\n" }, ErrLayout},
		{"crlf", func(c *ColdCopy) { c.Network = strings.ReplaceAll(c.Network, "\n", "\r\n") }, ErrLayout},
		{"truncated", func(c *ColdCopy) { c.Network = strings.TrimSuffix(c.Network, "\n") }, ErrLayout},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source, target := sample(t)
			tc.edit(&source)
			if tc.want == ErrLayout {
				// Model a custom origin pinned at source before transfer.
				source.ExpectedSHA256 = sha256.Sum256([]byte(source.Network))
			}
			restored := source
			reject(t, restored, target, tc.want)
		})
	}
}

func TestSmallestSupportedStaticSubnet(t *testing.T) {
	r0, target := sample(t)
	target.Address, target.Gateway = "10.91.2.18/30", "10.91.2.17"
	// Like guest.Validate, the DNS list need not share the LAN subnet.
	target.DNS = []string{"10.91.3.1", "10.91.2.17"}
	p, err := Preview(r0, target)
	if err != nil || !strings.Contains(p.Network, "    option netmask '255.255.255.252'\n") {
		t.Fatal("valid /30 rejected", err)
	}
}

func TestRefuseInvalidTarget(t *testing.T) {
	for name, edit := range map[string]func(*guest.Network){
		"dhcp-client":      func(n *guest.Network) { *n = guest.Network{MAC: n.MAC, AddressMode: "dhcp"} },
		"non-private":      func(n *guest.Network) { n.Address = "192.0.2.9/24"; n.Gateway = "192.0.2.1" },
		"oversized-prefix": func(n *guest.Network) { n.Address = "10.91.2.19/31" },
		"network-address":  func(n *guest.Network) { n.Address = "10.91.2.0/24" },
		"gateway-off-link": func(n *guest.Network) { n.Gateway = "10.91.1.1" },
		"gateway-self":     func(n *guest.Network) { n.Gateway = "10.91.2.19" },
		"missing-dns":      func(n *guest.Network) { n.DNS = nil },
		"too-many-dns":     func(n *guest.Network) { n.DNS = []string{"10.91.2.1", "10.91.2.2", "10.91.2.3", "10.91.2.4"} },
		"duplicate-dns":    func(n *guest.Network) { n.DNS = []string{"10.91.2.1", "10.91.2.1"} },
		"dns-self":         func(n *guest.Network) { n.DNS = []string{"10.91.2.19"} },
		"dns-overlong":     func(n *guest.Network) { n.DNS = []string{strings.Repeat("0", 16)} },
		"dns-extra-line":   func(n *guest.Network) { n.DNS = []string{"10.91.2.1\n"} },
		"broadcast":        func(n *guest.Network) { n.DNS = []string{"10.91.2.255"} },
		"bad-mac":          func(n *guest.Network) { n.MAC = "03:00:00:00:02:19" },
	} {
		t.Run(name, func(t *testing.T) {
			r0, target := sample(t)
			edit(&target)
			reject(t, r0, target, ErrTarget)
		})
	}
}

func TestDiffRefusesOtherRendererChanges(t *testing.T) {
	r0, _ := sample(t)
	for _, bad := range []string{
		strings.Replace(r0.Network, "127.0.0.1", "127.0.0.2", 1),
		strings.Replace(r0.Network, "eth0", "eth1", 1),
		strings.Replace(r0.Network, "proto 'static'", "proto 'dhcp'", 1),
		strings.Replace(r0.Network, "    option gateway '", "    option metric '", 1),
		r0.Network + "    option mtu '1500'\n",
	} {
		if changes, err := lineChanges(r0.Network, bad); !errors.Is(err, ErrLayout) || changes != nil {
			t.Fatal("unknown field escaped renderer guard", err)
		}
	}
}
