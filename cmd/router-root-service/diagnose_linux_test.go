package main

import (
	"fnos-router/internal/lxcroot"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestGuestFindings(t *testing.T) {
	for _, tc := range []struct{ name, raw, problem string }{
		{"running", "ok 1 1 0 1 running tun 1 1 1", ""},
		{"no-tun-auto-disabled", "ok 1 1 0 1 disabled tun 0 0 0", "缺少 /dev/net/tun"},
		{"no-route", "ok 1 1 0 1 running tun 1 1 0", "utun"},
		{"process-only", "ok 1 1 0 1 running tun 1 0 0", "utun"},
		{"disabled-standard", "ok 1 1 0 1 disabled standard 0 0 0", ""},
		{"not-installed", "ok 1 1 0 1 absent unknown 0 0 0", ""},
		{"forwarding", "ok 0 1 0 1 running standard 0 0 0", "IPv4 转发"},
		{"default", "ok 1 0 0 1 running standard 0 0 0", "默认路由"},
		{"redirects", "ok 1 1 1 1 running standard 0 0 0", "重定向"},
		{"dns", "ok 1 1 0 0 running standard 0 0 0", "UDP 53"},
		{"stopped", "ok 1 1 0 1 stopped tun 1 0 0", "未检测到内核进程"},
		{"ping", "failed 1 1 0 1 running tun 1 1 1", "ping"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := lxcroot.Diagnose{Gateway: "192.0.2.1"}
			if !guestFindings(&d, "net-v1 "+tc.raw) || d.Guest == nil || d.GuestToGW != strings.Fields(tc.raw)[0] {
				t.Fatal("lost diagnostic")
			}
			if tc.problem == "" && len(d.Problems) != 0 || tc.problem != "" && (len(d.Problems) != 1 || !strings.Contains(d.Problems[0], tc.problem)) {
				t.Errorf("%+v", d)
			}
		})
	}
	const valid = "net-v1 skip 1 1 0 1 running tun 1 1 1"
	for _, bad := range []string{valid + " extra", "private\n" + valid, valid + "\n" + valid, "net-v1 ok 1 1 0 1 running tun 1 1 1", strings.Replace(valid, "running", "private", 1), strings.Replace(valid, "1", "2", 1), valid[:len(valid)-1]} {
		d := lxcroot.Diagnose{}
		if guestFindings(&d, bad) || d.Guest != nil || len(d.Problems) > 0 {
			t.Error("accepted malformed or inconsistent guest output")
		}
	}
	d := lxcroot.Diagnose{}
	if !guestFindings(&d, valid) || d.GuestToGW != "" || d.Guest.OpenClash != "running" {
		t.Fatal("DHCP diagnosis")
	}
}

// Run the actual guest script with simulated command output and /proc.
// There is no container, live interface, network traffic or kernel change.
func TestGuestDiagnosticRouteSelection(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{"on": "1\n", "off": "0\n", "openclash": "present"} {
		if err := os.WriteFile(dir+"/"+name, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	script := strings.NewReplacer(
		"/proc/sys/net/ipv4/ip_forward", dir+"/on",
		"/proc/sys/net/ipv4/conf/all/send_redirects", dir+"/off",
		"/proc/sys/net/ipv4/conf/eth0/send_redirects", dir+"/off",
		"/proc/net/udp", dir+"/udp", "/etc/init.d/openclash", dir+"/openclash",
		"/dev/net/tun", "/dev/null", "/sys/class/net/utun", dir,
	).Replace(guestDiagnostic)
	// Test with and without a rule that directs marked packets to the TUN table.
	stub := `
ping() { return 0; }
pidof() { return 0; }
uci() { case "$3" in *.enable) echo 1 ;; *.en_mode) echo fake-ip-tun ;; esac; }
ip() {
  case "$*" in
     "-4 rule show") echo "1888: from all fwmark 0x162 lookup $tbl";;
     "-4 route show") echo "default via 192.0.2.1 dev eth0";;
     "-4 addr show dev eth0 scope global") echo "inet 192.0.2.2/24 scope global eth0";;
     "-4 route show table all") echo "default dev utun table 354 scope link";;
     *) return 1;;
  esac
}
`
	for _, tc := range []struct {
		table, ip, bind string
		dns             bool
	}{
		{"354", "192.0.2.2", "020200C0:0035", true},
		{"355", "192.0.2.2", "00000000:0035", true},
		{"354", "192.0.2.2", "0100007F:0035", false},
		{"354", "192.0.2.2", "010011AC:0035", false},
		{"354", "192.0.2.3", "020200C0:0035", false},
		{"354", "192.0.2.2", "020200C0:1EC2", false},
		{"354", "", "020200C0:0035", true},
		{"354", "", "0100007F:0035", false},
	} {
		udp := "000: " + tc.bind + " 00000000:0000 07\n"
		if err := os.WriteFile(dir+"/udp", []byte(udp), 0600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("/bin/sh", "-c", stub+script, "diagnose", "192.0.2.1", tc.ip)
		cmd.Env = []string{"tbl=" + tc.table}
		out, err := cmd.CombinedOutput()
		d := lxcroot.Diagnose{Gateway: "192.0.2.1"}
		if err != nil || !guestFindings(&d, string(out)) || !d.Guest.TunDevice || !d.Guest.TunInterface ||
			d.Guest.DNSListening != tc.dns || d.Guest.TunRoute != (tc.table == "354") || (len(d.Problems) == 0) != (tc.dns && tc.table == "354") {
			t.Fatalf("bindings %+v: %s %v %v", tc, out, d.Problems, err)
		}
	}
}

func TestObservedAddressesKeepRealLANFirst(t *testing.T) {
	const raw = "IP: 172.17.0.1\nIP: 198.18.0.1\nIP: 192.0.2.2\nIP: 192.0.2.2\nIP: invalid\n"
	if got := strings.Join(observedAddresses(raw, "192.0.2.2"), ","); got != "192.0.2.2,172.17.0.1,198.18.0.1" {
		t.Fatal(got)
	}
	for _, ip := range []string{"", "192.0.2.99"} {
		if got := strings.Join(observedAddresses(raw, ip), ","); got != "172.17.0.1,198.18.0.1,192.0.2.2" {
			t.Fatal(got)
		}
	}
}
