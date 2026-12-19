package lxcprobe

import (
	"context"
	"errors"
	"io/fs"
	"net"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"fnos-router/internal/guest"
)

const (
	bridgeRow = "e893c1c3-a4f8-4000-90af-b214d8472571"
	ifaceRow  = "58832484-8c4b-4d98-9a10-936ef24d8fcb"
	portRow   = "71ead202-c1fa-49c4-aa69-3fb9321fa817"
	ovsRows   = bridgeRow + "\n[]\n[]\n\"\"\n[" + portRow + "]\n" + ifaceRow + "\ninternal\n11\n"
)

func TestSelectedQueryIsFixedAndReadOnly(t *testing.T) {
	runs := 0
	invoke := func(cmd *exec.Cmd) error {
		runs++
		if !slices.Equal(cmd.Args, []string{"/usr/bin/ovs-vsctl", "--timeout=4", "--dry-run", "--no-wait", "get", "Bridge", "lan0", "_uuid", "controller", "fail_mode", "datapath_type", "ports", "--", "get", "Interface", "lan0", "_uuid", "type", "ifindex"}) ||
			!slices.Equal(cmd.Env, []string{"LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}) || cmd.WaitDelay != 500*time.Millisecond || cmd.Stdin != nil {
			t.Fatalf("不允许改变查询范围或参数: %q", cmd.Args)
		}
		_, err := cmd.Stdout.Write([]byte(ovsRows))
		return err
	}
	if got, err := selectedQuery(t.Context(), "/usr/bin/ovs-vsctl", "lan0", invoke); err != nil || got != ovsRows {
		t.Fatal(got, err)
	}
	for _, name := range []string{"", "lo", "--", "-x", "@ref", "lan0\n", "eth0;bad", "0123456789abcdef"} {
		if _, err := selectedQuery(t.Context(), "/usr/bin/ovs-vsctl", name, invoke); err == nil {
			t.Fatal(name)
		}
	}
	if runs != 1 {
		t.Fatal(runs)
	}
	for _, run := range []func(*exec.Cmd) error{
		func(cmd *exec.Cmd) error { cmd.Stdout.Write([]byte(ovsRows)); return fs.ErrPermission },
		func(cmd *exec.Cmd) error { cmd.Stdout.Write(make([]byte, maxOVSBytes+1)); return nil },
	} {
		if got, err := selectedQuery(t.Context(), "/usr/bin/ovs-vsctl", "lan0", run); got != "" || err != ErrSelection {
			t.Fatal("partial output", err)
		}
	}
}

func TestSelectedRows(t *testing.T) {
	s, _ := networkFixture(t)
	link := s.bridgeLink("lan0")
	for name, raw := range map[string]string{
		"missing interface": strings.Replace(ovsRows, ifaceRow, "[]", 1),
		"wrong device":      strings.Replace(ovsRows, "internal", "system", 1),
		"wrong index":       strings.Replace(ovsRows, "\n11\n", "\n12\n", 1),
		"controller":        strings.Replace(ovsRows, "[]", "["+portRow+"]", 1),
		"secure mode":       strings.Replace(ovsRows, "[]\n[]", "[]\nsecure", 1),
		"empty ports":       strings.Replace(ovsRows, portRow, "", 1),
		"duplicate port":    strings.Replace(ovsRows, portRow, portRow+", "+portRow, 1),
		"unbounded port":    strings.Replace(ovsRows, "["+portRow+"]", portRow, 1),
		"unknown datapath":  strings.Replace(ovsRows, "\"\"", "netdev", 1),
		"invalid UUID":      strings.Replace(ovsRows, bridgeRow, "lan0", 1),
		"unexpected extra":  ovsRows + "\n",
		"truncated":         strings.TrimSuffix(ovsRows, "\n"),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := selection(raw, link); err == nil {
				t.Fatal("invalid OVS record")
			}
		})
	}
	ok := strings.Replace(ovsRows, "[]\n\"\"", "standalone\nsystem", 1)
	if _, err := selection(ok, link); err != nil {
		t.Fatal(err)
	}
}

func TestObserveSelected(t *testing.T) {
	for _, name := range []string{"static", "dhcp", "changed record", "port replaced", "changed interface", "ARP", "MAC", "gateway", "address", "missing OVS", "fake bridge", "unreadable", "cancelled", "link lost", "no MTU"} {
		t.Run(name, func(t *testing.T) {
			s, f := networkFixture(t)
			s.incus = func(context.Context) error { t.Fatal("unexpected Incus"); return nil }
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			n := candidate()
			switch name {
			case "dhcp":
				n = guest.Network{MAC: n.MAC, AddressMode: "dhcp"}
			case "ARP":
				f["proc/net/arp"].Data = []byte(arpHeader + "192.168.40.57 0x1 0x2 02:01:02:03:04:06 * lan0\n")
			case "MAC":
				n.MAC = "02:01:02:03:04:07"
			case "gateway", "address":
				ip := n.Gateway
				if name == "address" {
					ip = "192.168.40.57"
				}
				s.addresses = func() ([]net.Addr, error) { return []net.Addr{&net.IPAddr{IP: net.ParseIP(ip)}}, nil }
			case "missing OVS":
				delete(f, "usr/bin/ovs-vsctl")
			case "fake bridge":
				s.listOVS = func(context.Context, string) (string, error) { return "not-lan0\n", nil }
			case "no MTU":
				delete(f, "sys/class/net/lan0/mtu")
			}
			calls := 0
			got, err := s.selected(ctx, "lan0", n, func(_ context.Context, path, bridge string) (string, error) {
				calls++
				if path != "/usr/bin/ovs-vsctl" || bridge != "lan0" {
					t.Fatal(path, bridge)
				}
				if calls == 2 {
					switch name {
					case "port replaced":
						return strings.Replace(ovsRows, portRow, "19169246-17cc-4cd0-b7f6-14db97043ebc", 1), nil
					case "changed record":
						return strings.Replace(ovsRows, bridgeRow, portRow, 1), nil
					case "changed interface":
						f["sys/class/net/lan0/ifindex"].Data = []byte("14\n")
					case "link lost":
						f["sys/class/net/lan0/carrier"].Data = []byte("0\n")
					case "unreadable":
						return ovsRows, errors.New("private detail")
					case "cancelled":
						cancel()
					}
				}
				return ovsRows, nil
			})
			if name == "static" || name == "dhcp" {
				if err != nil || got.Name != "lan0" || got.IfIndex != 11 || got.MTU != 1500 || got.Fingerprint == ([32]byte{}) || calls != 2 {
					t.Fatal(got, err, calls)
				}
			} else if err != ErrSelection || got != (SelectedBridge{}) {
				t.Fatal(got, err)
			}
		})
	}
}

func TestCancelledObserveSelected(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := ObserveSelected(ctx, "lan0", candidate()); err != ErrSelection || got != (SelectedBridge{}) {
		t.Fatal(got, err)
	}
}
