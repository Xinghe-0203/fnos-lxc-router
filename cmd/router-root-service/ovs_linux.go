package main

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"fnos-router/internal/lxcroot"
)

// ovsInfo reads the real host state of every OVS bridge: sysfs facts for the
// bridge netdev plus the OVSDB port list with OpenFlow port numbers and link
// state. It is read-only and never changes a bridge, port or flow.
func ovsInfo(ctx context.Context) ([]lxcroot.BridgeInfo, error) {
	names, err := rootBridges(ctx)
	if err != nil {
		return nil, err
	}
	ovs := toolPath("ovs-vsctl")
	if ovs == "" {
		return nil, errors.New("未找到 ovs-vsctl")
	}
	items := make([]lxcroot.BridgeInfo, 0, len(names))
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		b := lxcroot.BridgeInfo{Name: name, Status: "unknown", Ports: []lxcroot.PortInfo{}}
		b.OperState = sysfsText(name, "operstate")
		b.Carrier = sysfsText(name, "carrier")
		b.MAC = sysfsText(name, "address")
		b.Flags = sysfsText(name, "flags")
		if raw := sysfsText(name, "mtu"); raw != "" {
			if mtu, err := strconv.Atoi(raw); err == nil && mtu > 0 {
				b.MTU = mtu
			}
		}
		if flags := strings.TrimPrefix(strings.TrimPrefix(b.Flags, "0x"), "0X"); flags != "" {
			if v, err := strconv.ParseUint(flags, 16, 32); err == nil {
				b.AdminUp = v&0x1 != 0
			}
		}
		if iface, err := net.InterfaceByName(name); err == nil {
			if addrs, err := iface.Addrs(); err == nil {
				for _, a := range addrs {
					if ipnet, ok := a.(*net.IPNet); ok && ipnet.IP != nil {
						b.Addresses = append(b.Addresses, ipnet.String())
					}
				}
			}
		}
		switch {
		case b.Carrier == "0", b.OperState == "down", b.OperState == "lowerlayerdown", b.OperState == "notpresent":
			b.Status = "down"
		case b.Carrier == "1" && b.AdminUp && (b.OperState == "up" || b.OperState == "unknown" || b.OperState == ""):
			b.Status = "up"
		}
		out, err := runFixed(ctx, ovs, "--timeout=4", "list-ports", name)
		if err == nil {
			for _, port := range strings.Fields(out) {
				if !lxcBridge.MatchString(port) {
					continue
				}
				p := lxcroot.PortInfo{Name: port, Ofport: -1}
				raw, perr := runFixed(ctx, ovs, "--timeout=4", "get", "Interface", port, "ofport", "link_state", "admin_state", "type")
				if perr == nil {
					fields := strings.Fields(strings.ReplaceAll(raw, `"`, ""))
					if len(fields) > 0 {
						if n, err := strconv.Atoi(fields[0]); err == nil {
							p.Ofport = n
						}
					}
					if len(fields) > 1 {
						p.Link = fields[1]
					}
					if len(fields) > 2 {
						p.Admin = fields[2]
					}
					if len(fields) > 3 {
						p.Type = fields[3]
					}
				}
				p.MAC = sysfsText(port, "address")
				b.Ports = append(b.Ports, p)
			}
		}
		items = append(items, b)
	}
	return items, nil
}

func sysfsText(iface, leaf string) string {
	raw, err := os.ReadFile(filepath.Join("/sys/class/net", iface, leaf))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(raw))
}
