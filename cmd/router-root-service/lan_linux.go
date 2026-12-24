package main

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"

	"fnos-router/internal/lxcroot"
)

var unsafeLAN = errors.New("无法安全定位唯一的 lan 接口或受管字段有歧义，请在 LuCI 核对网络配置，未覆盖原文件")

// Only accept single-line UCI directives. Do not evaluate escapes, shell
// expressions or statement separators when identifying section boundaries.
func uciLine(line string) ([]string, string, error) {
	var words []string
	for {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' {
			return words, line, nil
		}
		n := strings.IndexAny(line, " \t\r\n#;'\"\\")
		if n < 0 {
			return append(words, line), "", nil
		}
		if n > 0 {
			words = append(words, line[:n])
			line = line[n:]
		} else if line[0] == '\'' || line[0] == '"' {
			end := strings.IndexByte(line[1:], line[0])
			if end < 0 || strings.Contains(line[1:end+1], "\\") {
				return nil, "", unsafeLAN
			}
			words = append(words, line[1:end+1])
			line = line[end+2:]
		} else {
			return nil, "", unsafeLAN
		}
		if line != "" && !strings.ContainsRune(" \t\r\n#", rune(line[0])) {
			return nil, "", unsafeLAN
		}
	}
}

func changedLAN(old, next lxcroot.InstanceSpec) bool {
	return old.AddressMode != next.AddressMode || old.Address != next.Address ||
		old.Gateway != next.Gateway || !slices.Equal(old.DNS, next.DNS)
}

// Edit only changed fields in config interface 'lan'. Keep unrelated bytes,
// including device bindings, other LAN options, VLANs, routes and comments.
func mergeLAN(raw []byte, old, next lxcroot.InstanceSpec) ([]byte, error) {
	if !changedLAN(old, next) {
		return raw, nil
	}
	if len(raw) == 0 || strings.IndexByte(string(raw), 0) >= 0 {
		return nil, unsafeLAN
	}
	mode := old.AddressMode != next.AddressMode
	change := map[string]bool{
		"proto": mode, "ipaddr": mode || old.Address != next.Address,
		"netmask": mode || old.Address != next.Address,
		"gateway": mode || old.Gateway != next.Gateway,
		"dns":     mode || !slices.Equal(old.DNS, next.DNS),
	}
	var out strings.Builder
	lines := strings.SplitAfter(string(raw), "\n")
	inLAN, found := false, false
	seen := map[string]bool{}
	flush := func() error {
		if !seen["proto"] {
			return unsafeLAN
		}
		if !strings.HasSuffix(out.String(), "\n") {
			out.WriteByte('\n')
		}
		put := func(key, value string) {
			if change[key] {
				fmt.Fprintf(&out, "    option %s '%s'\n", key, value)
			}
		}
		put("proto", next.AddressMode)
		if next.AddressMode == "static" {
			p, err := netip.ParsePrefix(next.Address)
			if err != nil || !p.Addr().Is4() {
				return unsafeLAN
			}
			put("ipaddr", p.Addr().String())
			put("netmask", net.IP(net.CIDRMask(p.Bits(), 32)).String())
			put("gateway", next.Gateway)
			if change["dns"] {
				for _, d := range next.DNS {
					fmt.Fprintf(&out, "    list dns '%s'\n", d)
				}
			}
		}
		return nil
	}
	for _, line := range lines {
		w, comment, err := uciLine(line)
		if err != nil {
			return nil, err
		}
		if len(w) == 0 {
			out.WriteString(line)
			continue
		}
		switch w[0] {
		case "config":
			if len(w) < 2 || len(w) > 3 {
				return nil, unsafeLAN
			}
			if inLAN {
				if err := flush(); err != nil {
					return nil, err
				}
			}
			inLAN = len(w) == 3 && w[2] == "lan"
			if inLAN {
				if found || w[1] != "interface" {
					return nil, unsafeLAN
				}
				found = true
			}
		case "option", "list":
			if len(w) != 3 {
				return nil, unsafeLAN
			}
			k := w[1]
			if inLAN && (change[k] || k == "proto") {
				if k != "dns" && (seen[k] || w[0] != "option") {
					return nil, unsafeLAN
				}
				if k == "ipaddr" && len(strings.Fields(w[2])) != 1 {
					return nil, unsafeLAN
				}
				if k == "proto" && w[2] != old.AddressMode {
					return nil, unsafeLAN
				}
				seen[k] = true
				if change[k] {
					if comment != "" {
						out.WriteString("    " + comment + "\n")
					}
					continue
				}
			}
		default:
			return nil, unsafeLAN
		}
		out.WriteString(line)
	}
	if !found {
		return nil, unsafeLAN
	}
	if inLAN {
		if err := flush(); err != nil {
			return nil, err
		}
	}
	return []byte(out.String()), nil
}

var lanFiles = []string{"etc/config/network", "etc/fnos-router-network"}

func editedLAN(root, name string, old, next lxcroot.InstanceSpec) ([]byte, error) {
	raw, err := readGuestFile(root, name, 1<<20)
	if err != nil {
		return nil, unsafeLAN
	}
	return mergeLAN(raw, old, next)
}

// A restored guest may contain arbitrary custom network and DHCP sections.
// Only explicit address overrides authorize a LAN edit in this private staging tree.
func updateImportedLAN(root string, old, next lxcroot.InstanceSpec) error {
	if !changedLAN(old, next) {
		return nil
	}
	for _, name := range lanFiles {
		raw, err := editedLAN(root, name, old, next)
		if err != nil {
			return err
		}
		if err := writeGuestFile(root, name, raw); err != nil {
			return err
		}
	}
	return nil
}
