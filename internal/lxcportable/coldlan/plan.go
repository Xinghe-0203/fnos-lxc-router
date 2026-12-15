// Package coldlan previews a narrow static LAN change for an independently
// verified, offline native LXC copy. It does not read or write files, inspect
// a guest, approve an operation, or interact with a host network.
package coldlan

import (
	"crypto/sha256"
	"errors"
	"strings"

	"fnos-router/internal/guest"
)

var (
	ErrSource    = errors.New("原样恢复副本的网络文件无效或与源端独立摘要不符")
	ErrLayout    = errors.New("仅支持已核实的规范静态 LAN 与 DHCP 文件；自定义配置须另行复核")
	ErrTarget    = errors.New("目标静态 IPv4、前缀、网关、DNS 或网卡参数无效")
	ErrUnchanged = errors.New("没有需要变更的来宾 LAN 字段")
)

// ColdCopy contains exact file bytes as immutable strings. The caller pins
// ExpectedSHA256 for /etc/config/network independently from the source record,
// not by hashing the untrusted received file. Source is the known old tuple.
type ColdCopy struct {
	Network, DHCP  string
	ExpectedSHA256 [sha256.Size]byte
	Source         guest.Network
}

// Change is a one-based positional line difference including the newline.
// An empty Before or After denotes a DNS tail addition or removal respectively.
type Change struct {
	Line          int
	Before, After string
}

// Proposal contains sensitive local review data, never an execution token.
// The hashes cover only /etc/config/network, not the bridge, VLAN or MAC.
type Proposal struct {
	BeforeSHA256, AfterSHA256 [sha256.Size]byte
	Network                   string
	Changes                   []Change
}

// Preview requires the exact canonical static pair, even for comments and
// whitespace. It renders reference strings only; no initialization script is
// run. The caller must verify cold-copy provenance and independently review
// the target. A successful proposal says nothing about IP availability.
func Preview(r0 ColdCopy, reviewedTarget guest.Network) (Proposal, error) {
	const maxFile = 4096
	if len(r0.Network) == 0 || len(r0.Network) > maxFile || len(r0.DHCP) == 0 || len(r0.DHCP) > maxFile ||
		r0.ExpectedSHA256 == ([sha256.Size]byte{}) || sha256.Sum256([]byte(r0.Network)) != r0.ExpectedSHA256 {
		return Proposal{}, ErrSource
	}
	old, dhcp, err := StaticPair(r0.Source)
	if err != nil || old != r0.Network || dhcp != r0.DHCP {
		return Proposal{}, ErrLayout
	}
	next, nextDHCP, err := StaticPair(reviewedTarget)
	if err != nil {
		return Proposal{}, ErrTarget
	}
	if dhcp != nextDHCP || len(next) > maxFile {
		return Proposal{}, ErrLayout
	}
	if next == old {
		return Proposal{}, ErrUnchanged
	}
	changes, err := lineChanges(old, next)
	if err != nil {
		return Proposal{}, err
	}
	return Proposal{
		BeforeSHA256: r0.ExpectedSHA256, AfterSHA256: sha256.Sum256([]byte(next)),
		Network: next, Changes: changes,
	}, nil
}

// StaticPair bounds inputs before calling the same validator and renderer used by the
// detached NIC check. Neither DHCP client mode nor an implied DNS is allowed.
func StaticPair(n guest.Network) (string, string, error) {
	if n.AddressMode != "static" || len(n.MAC) != 17 || len(n.Address) > 18 ||
		len(n.Gateway) > 15 || len(n.DNS) < 1 || len(n.DNS) > 3 {
		return "", "", ErrLayout
	}
	for _, d := range n.DNS {
		if len(d) > 15 {
			return "", "", ErrLayout
		}
	}
	return guest.InitialLAN(n)
}

// Compare already validated renderer output, never parse or patch arbitrary
// UCI. Static fields keep fixed positions and DNS is the only variable tail.
func lineChanges(old, next string) ([]Change, error) {
	a, b := strings.SplitAfter(old, "\n"), strings.SplitAfter(next, "\n")
	var edits []Change
	inLAN := false
	for i := range max(len(a), len(b)) {
		var from, to string
		if i < len(a) {
			from = a[i]
		}
		if i < len(b) {
			to = b[i]
		}
		if from == to {
			if strings.HasPrefix(from, "config ") {
				inLAN = from == "config interface 'lan'\n"
			}
			continue
		}
		if !inLAN || !allowedEdit(from, to) {
			return nil, ErrLayout
		}
		edits = append(edits, Change{Line: i + 1, Before: from, After: to})
	}
	return edits, nil
}

func allowedEdit(from, to string) bool {
	const dns = "    list dns '"
	if from == "" || to == "" {
		return strings.HasPrefix(from+to, dns)
	}
	for _, prefix := range []string{"    option ipaddr '", "    option netmask '", "    option gateway '", dns} {
		if strings.HasPrefix(from, prefix) && strings.HasPrefix(to, prefix) {
			return true
		}
	}
	return false
}
