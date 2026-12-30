package main

import (
	"context"
	"os"
	"testing"
)

func TestDHCPRoutesUseOnlyEth0LocalAndMainDefault(t *testing.T) {
	const local = `{"type":"local","dst":"192.0.2.12","table":"local","scope":"host"}`
	const def = `{"dst":"default","gateway":"192.0.2.1","prefsrc":"192.0.2.12"}`
	const subnet = `{"dst":"192.0.2.0/24","protocol":"kernel","scope":"link","prefsrc":"192.0.2.12"}`
	for _, tc := range []struct{ label, raw, lan, gw string }{
		{"lease", "[" + def + "," + subnet + "," + local + "]", "192.0.2.12", "192.0.2.1"},
		{"no address yet", "[" + def + "," + subnet + "]", "", ""},
		{"no default", "[" + local + "]", "192.0.2.12", ""},
		{"policy route", "[" + local + `,{"dst":"default","gateway":"192.0.2.10","table":"100"}]`, "192.0.2.12", ""},
		{"lease changed", "[" + local + `,{"dst":"default","gateway":"192.0.2.1","prefsrc":"192.0.2.13"}]`, "192.0.2.12", ""},
		{"ambiguous gateway", "[" + def + "," + local + `,{"dst":"default","gateway":"192.0.2.2"}]`, "192.0.2.12", ""},
		{"multiple local addresses", "[" + local + `,{"type":"local","dst":"192.0.2.13","table":"local","scope":"host"}]`, "", ""},
		{"loopback", `[{"type":"local","dst":"127.0.0.1","table":"local","scope":"host"}]`, "", ""},
		{"partial output", "[" + local + ",", "", ""},
	} {
		t.Run(tc.label, func(t *testing.T) {
			lan, gw := parseDHCPRoutes(tc.raw)
			if lan != tc.lan || gw != tc.gw {
				t.Fatalf("got (%q, %q), want (%q, %q)", lan, gw, tc.lan, tc.gw)
			}
		})
	}
}

func TestDHCPIgnoresHostNamespace(t *testing.T) {
	for _, pid := range []int{0, 1, os.Getpid()} {
		if lan, gw := dhcpLAN(context.Background(), pid); lan != "" || gw != "" {
			t.Fatalf("read host network for pid %d", pid)
		}
	}
}
