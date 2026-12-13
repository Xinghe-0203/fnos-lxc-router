package guest

import (
	"os/exec"
	"strings"
	"testing"
)

func lan() Network {
	return Network{MAC: "52:54:00:12:34:56", AddressMode: "static", Address: "192.168.1.2/24", Gateway: "192.168.1.1", DNS: []string{"192.168.1.1", "1.1.1.1"}}
}

func TestGuestNetworkValidation(t *testing.T) {
	tests := []struct {
		name string
		edit func(*Network)
	}{
		{"nonlocal", func(n *Network) { n.MAC = "00:11:22:33:44:55" }},
		{"multicast", func(n *Network) { n.MAC = "03:11:22:33:44:55" }},
		{"malformed", func(n *Network) { n.MAC = "52-54-00-12-34-56" }},
		{"empty", func(n *Network) { n.MAC = "" }},
		{"unknownMode", func(n *Network) { n.AddressMode = "auto" }},
		{"mixedModes", func(n *Network) { n.AddressMode = "dhcp" }},
		{"public", func(n *Network) { n.Address = "8.8.8.8/24"; n.Gateway = "8.8.8.1" }},
		{"ipv6", func(n *Network) { n.Address = "fd00::2/64"; n.Gateway = "fd00::1" }},
		{"ipv4Mapped", func(n *Network) { n.Address = "::ffff:192.168.1.2/120" }},
		{"noCidr", func(n *Network) { n.Address = "192.168.1.2" }},
		{"spillsPublic", func(n *Network) { n.Address = "192.168.1.2/15" }},
		{"network", func(n *Network) { n.Address = "192.168.1.0/24" }},
		{"broadcast", func(n *Network) { n.Address = "192.168.1.255/24" }},
		{"pointToPoint", func(n *Network) { n.Address = "192.168.1.2/31" }},
		{"gatewayIsSelf", func(n *Network) { n.Gateway = "192.168.1.2" }},
		{"gatewayOffSubnet", func(n *Network) { n.Gateway = "192.168.2.1" }},
		{"gatewayBroadcast", func(n *Network) { n.Gateway = "192.168.1.255" }},
		{"dnsSelf", func(n *Network) { n.DNS = []string{"192.168.1.2"} }},
		{"dnsDuplicate", func(n *Network) { n.DNS = []string{"1.1.1.1", "1.1.1.1"} }},
		{"dnsMissing", func(n *Network) { n.DNS = nil }},
		{"dnsLocal", func(n *Network) { n.DNS = []string{"127.0.0.1"} }},
		{"dnsBroadcast", func(n *Network) { n.DNS = []string{"192.168.1.255"} }},
		{"dnsMulticast", func(n *Network) { n.DNS = []string{"224.0.0.1"} }},
		{"dnsZone", func(n *Network) { n.DNS = []string{"fe80::1%eth0"} }},
		{"dnsInjection", func(n *Network) { n.DNS = []string{"1.1.1.1'\nFNOS_NETWORK\ninvalid"} }},
		{"gatewayInjection", func(n *Network) { n.Gateway = "192.168.1.1\ninvalid" }},
		{"macInjection", func(n *Network) { n.MAC += "; invalid" }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			n := lan()
			tt.edit(&n)
			if s, err := ConsoleScript(n); err == nil || s != "" {
				t.Fatalf("accepted invalid plan: %s", s)
			}
		})
	}
}

func TestConsolePlan(t *testing.T) {
	for _, n := range []Network{lan(), {AddressMode: "dhcp", MAC: "02:AB:CD:EF:00:01"}, {MAC: lan().MAC, AddressMode: "static", Address: "172.31.255.254/30", Gateway: "172.31.255.253", DNS: []string{"9.9.9.9"}}} {
		script, err := ConsoleScript(n)
		if err != nil {
			t.Fatal(err)
		}
		for _, token := range []string{"set -eu", "test -x /sbin/uci", "/sys/class/net/eth0/carrier", strings.ToLower(n.MAC), "mkdir \"$save\"", "option ignore '1'", "option ra 'disabled'", "option dhcpv4 'disabled'", "option dhcpv6 'disabled'", "option ndp 'disabled'", "option proto '" + n.AddressMode + "'", "/etc/init.d/odhcpd disable", networkFile(n), dhcpFile} {
			if !strings.Contains(script, token) {
				t.Errorf("missing %q", token)
			}
		}
		if n.AddressMode == "dhcp" && strings.Contains(script, "option gateway") {
			t.Error("DHCP client assigned static gateway")
		}
		if n.Address == lan().Address && !strings.Contains(script, "option netmask '255.255.255.0'") {
			t.Error("wrong netmask")
		}
		if strings.Contains(n.Address, "/30") && !strings.Contains(script, "option netmask '255.255.255.252'") {
			t.Error("wrong /30 netmask")
		}
		if strings.Contains(script, "wget") || strings.Contains(script, "curl") || strings.Contains(script, "ovs-vsctl") {
			t.Error("unexpected host or download tooling")
		}
		// Syntax only: never run router configuration commands on the host.
		if shell, e := exec.LookPath("sh"); e == nil {
			cmd := exec.Command(shell, "-n")
			cmd.Stdin = strings.NewReader(script + CheckScript)
			if out, e := cmd.CombinedOutput(); e != nil {
				t.Fatalf("invalid shell syntax: %s", out)
			}
		}
	}
}
