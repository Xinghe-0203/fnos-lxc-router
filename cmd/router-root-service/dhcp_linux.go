package main

import (
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"strconv"
	"time"
)

// lxc-info lists IPs without their interface names. Inspect only eth0 with
// host tools in a child process. Pin the network namespace before starting
// nsenter and never enter the guest's mount namespace or execute guest code.
func dhcpLAN(ctx context.Context, pid int) (string, string) {
	enter, ip := toolPath("nsenter"), toolPath("ip")
	if pid <= 1 || enter == "" || ip == "" {
		return "", ""
	}
	path := "/proc/" + strconv.Itoa(pid) + "/ns/net"
	ns, err := os.Open(path)
	if err != nil {
		return "", ""
	}
	defer ns.Close()
	pinned, err := ns.Stat()
	host, hostErr := os.Stat("/proc/self/ns/net")
	if err != nil || hostErr != nil || os.SameFile(pinned, host) {
		return "", ""
	}
	child, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	out, err := runFixedInput(child, ns, enter, "--net=/proc/self/fd/0", "--", ip,
		"-j", "-4", "route", "show", "table", "all", "dev", "eth0")
	current, statErr := os.Stat(path)
	if err != nil || statErr != nil || !os.SameFile(pinned, current) {
		return "", ""
	}
	return parseDHCPRoutes(out)
}

func parseDHCPRoutes(out string) (string, string) {
	var routes []struct {
		Type, Dst, Table, Scope, Gateway, PrefSrc string
	}
	if json.Unmarshal([]byte(out), &routes) != nil {
		return "", ""
	}
	valid := func(s string) bool {
		ip, err := netip.ParseAddr(s)
		return err == nil && ip.Is4() && ip.IsGlobalUnicast()
	}
	var lan, gw, source string
	ambiguous := false
	for _, r := range routes {
		switch {
		case r.Type == "local" && r.Table == "local" && r.Scope == "host" && valid(r.Dst):
			if lan != "" && lan != r.Dst {
				return "", ""
			}
			lan = r.Dst
		case r.Dst == "default" && (r.Table == "" || r.Table == "main") && valid(r.Gateway):
			ambiguous = ambiguous || gw != "" && gw != r.Gateway
			gw, source = r.Gateway, r.PrefSrc
		}
	}
	if lan == "" || ambiguous || gw == lan || source != "" && source != lan {
		return lan, ""
	}
	return lan, gw
}
