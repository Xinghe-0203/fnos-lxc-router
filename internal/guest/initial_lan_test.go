package guest

import (
	"strings"
	"testing"
)

func TestInitialLAN(t *testing.T) {
	for _, n := range []Network{
		{MAC: "02:ab:cd:10:20:30", AddressMode: "dhcp"},
		{MAC: "02:ab:cd:10:20:30", AddressMode: "static", Address: "10.0.0.2/24", Gateway: "10.0.0.1", DNS: []string{"10.0.0.1"}},
	} {
		network, dhcp, err := InitialLAN(n)
		if err != nil || network != networkFile(n) || dhcp != dhcpFile+"    option piodir '/tmp/odhcpd-piodir'\n    option hostsdir '/tmp/hosts'\n" || !strings.Contains(network, "device 'eth0'") {
			t.Fatal(err)
		}
		for _, item := range []string{"ignore '1'", "dhcpv4 'disabled'", "dhcpv6 'disabled'", "ra 'disabled'", "ndp 'disabled'", "maindhcp '0'"} {
			if !strings.Contains(dhcp, item) {
				t.Fatal(item)
			}
		}
	}
	if network, dhcp, err := InitialLAN(Network{}); err == nil || network != "" || dhcp != "" {
		t.Fatal("invalid data yielded configuration")
	}
}
