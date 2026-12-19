package lxcprobe

import (
	"context"
	"crypto/sha256"
	"errors"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"fnos-router/internal/guest"
)

// SelectedBridge is an offline staging anchor, not a permit to connect.
// Do not expose OVS or interface identifiers to an unprivileged client.
type SelectedBridge struct {
	Name        string
	IfIndex     int
	MTU         int
	Fingerprint [32]byte
}

var (
	ErrSelection = errors.New("无法核实独立 OVS 网桥、接口或候选地址；保持断网")
	rowUUID      = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

// ObserveSelected reuses the read-only, real-bridge and conflict checks. It
// additionally requires matching OVSDB and kernel interface indexes, stable
// OVS row identities and port membership, and a standalone system datapath.
// Neither a switch's VLAN policy nor address availability follows from this.
func ObserveSelected(ctx context.Context, bridge string, n guest.Network) (SelectedBridge, error) {
	return host().selected(ctx, bridge, n, func(ctx context.Context, path, name string) (string, error) {
		path, err := trustedOVS(path)
		if err != nil {
			return "", ErrSelection
		}
		return selectedQuery(ctx, path, name, (*exec.Cmd).Run)
	})
}

func selectedQuery(ctx context.Context, path, name string, run func(*exec.Cmd) error) (string, error) {
	if ctx.Err() != nil || !bridgeName.MatchString(name) || name == "lo" {
		return "", ErrSelection
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	// Read only this existing real bridge and its local internal interface
	// in one dry-run transaction. No implicit creation, update or fallback.
	cmd := exec.CommandContext(ctx, path, "--timeout=4", "--dry-run", "--no-wait",
		"get", "Bridge", name, "_uuid", "controller", "fail_mode", "datapath_type", "ports",
		"--", "get", "Interface", name, "_uuid", "type", "ifindex")
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	cmd.WaitDelay = 500 * time.Millisecond
	out := &commandOutput{cancel: cancel}
	cmd.Stdout = out
	if run(cmd) != nil || ctx.Err() != nil {
		return "", ErrSelection
	}
	return string(out.buf), nil
}

func validRow(s string) bool {
	return rowUUID.MatchString(s) && s != "00000000-0000-0000-0000-000000000000"
}

// Unknown formatting is not evidence; in particular do not accept a missing
// switch, a missing local interface, or a controller-defined VLAN policy.
func selection(raw string, link BridgeLink) (SelectedBridge, error) {
	if len(raw) > maxOVSBytes || !strings.HasSuffix(raw, "\n") || link.index <= 1 ||
		link.Status != "up" || link.Carrier != "on" || link.OperState != "up" || link.MTU < 1280 || link.MTU > 65535 {
		return SelectedBridge{}, ErrSelection
	}
	fields := strings.Split(strings.TrimSuffix(raw, "\n"), "\n")
	if len(fields) != 8 || !validRow(fields[0]) || fields[1] != "[]" ||
		(fields[2] != "[]" && fields[2] != "standalone") ||
		(fields[3] != "\"\"" && fields[3] != "system") || !validRow(fields[5]) || fields[0] == fields[5] ||
		fields[6] != "internal" || fields[7] != strconv.Itoa(link.index) {
		return SelectedBridge{}, ErrSelection
	}
	ports := fields[4]
	if !strings.HasPrefix(ports, "[") || !strings.HasSuffix(ports, "]") {
		return SelectedBridge{}, ErrSelection
	}
	ports = ports[1 : len(ports)-1]
	seen := make(map[string]bool)
	for p := range strings.SplitSeq(ports, ", ") {
		if !validRow(p) || seen[p] || len(seen) >= 1024 {
			return SelectedBridge{}, ErrSelection
		}
		seen[p] = true
	}
	return SelectedBridge{Name: link.Bridge, IfIndex: link.index, MTU: link.MTU, Fingerprint: sha256.Sum256([]byte(raw))}, nil
}

func (s source) selected(ctx context.Context, name string, n guest.Network, get func(context.Context, string, string) (string, error)) (SelectedBridge, error) {
	if ctx.Err() != nil || !bridgeName.MatchString(name) || name == "lo" || guest.Validate(n) != nil || get == nil {
		return SelectedBridge{}, ErrSelection
	}
	path, err := s.tool("ovs-vsctl")
	if err != nil {
		return SelectedBridge{}, ErrSelection
	}
	before, err := get(ctx, path, name)
	if err != nil || ctx.Err() != nil {
		return SelectedBridge{}, ErrSelection
	}
	names, err := s.bridges(ctx)
	if err != nil || !slices.Contains(names, name) {
		return SelectedBridge{}, ErrSelection
	}
	link := s.bridgeLink(name)
	anchor, err := selection(before, link)
	if err != nil {
		return SelectedBridge{}, ErrSelection
	}
	e, err := s.network(ctx, link, n)
	if err != nil || e.Link != link || e.Verdict != "review" || ctx.Err() != nil {
		return SelectedBridge{}, ErrSelection
	}
	after, err := get(ctx, path, name)
	if err != nil || before != after || s.bridgeLink(name) != link || ctx.Err() != nil {
		return SelectedBridge{}, ErrSelection
	}
	return anchor, nil
}
