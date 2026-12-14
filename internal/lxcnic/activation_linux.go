package lxcnic

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"os"
	"regexp"
	"syscall"
	"time"

	"fnos-router/internal/lxcprobe"
)

var (
	ErrActivationTopology = errors.New("未核实精确的专用接入拓扑；保持断网")
	ErrActivationDisabled = errors.New("静态复核完成，但运行时没有受管接网与独立撤回事务；仍未接网")
	activationUUID        = regexp.MustCompile("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
)

// AccessMember binds both sides of a Port -> Interface reference. A Linux
// name, ifindex or OVS port number alone is insufficient to prove ownership.
type AccessMember struct {
	Name, PortUUID, InterfaceUUID, MAC string
	AccessVLAN                         uint16
	IfIndex, OFPort                    int
}

// AccessPin must be independently obtained by the local operator. A stored
// v1 profile pins only bridge row, member Port UUIDs and the local interface;
// it contains no historical uplink interface, MAC or tag evidence. This
// deliberately narrow preflight accepts only a two-port, dedicated lab bridge.
type AccessPin struct {
	DatabaseUUID, BridgeUUID           string
	FailMode, DatapathType, UplinkType string
	MTU                                int
	Local, Uplink                      AccessMember
}

// BlockedActivation carries only a digest of the observations and fixed
// blockers, never an action, raw topology, authorization or success bit.
type BlockedActivation struct {
	Observation [32]byte
	Blockers    [3]string
}

func validOVSID(s string) bool {
	return activationUUID.MatchString(s) && s != "00000000-0000-0000-0000-000000000000"
}
func (p AccessPin) ids() [6]string {
	return [6]string{p.DatabaseUUID, p.BridgeUUID, p.Local.PortUUID, p.Local.InterfaceUUID, p.Uplink.PortUUID, p.Uplink.InterfaceUUID}
}
func (p AccessPin) valid() bool {
	if p.MTU < 1280 || p.MTU > 65535 || (p.FailMode != "" && p.FailMode != "standalone") ||
		(p.DatapathType != "" && p.DatapathType != "system") || (p.UplinkType != "" && p.UplinkType != "system") {
		return false
	}
	seen := make(map[string]bool)
	for _, id := range p.ids() {
		if !validOVSID(id) || seen[id] {
			return false
		}
		seen[id] = true
	}
	for _, port := range []AccessMember{p.Local, p.Uplink} {
		if !bridgePattern.MatchString(port.Name) || port.Name == "lo" || port.Name == "ovs-system" ||
			port.IfIndex <= 1 || port.IfIndex > 2147483647 || port.AccessVLAN < 1 || port.AccessVLAN > 4094 || len(port.MAC) != 17 {
			return false
		}
		hw, err := net.ParseMAC(port.MAC)
		if err != nil || len(hw) != 6 || hw.String() != port.MAC || hw[0]&1 != 0 || port.MAC == "00:00:00:00:00:00" {
			return false
		}
	}
	return p.Local.Name != p.Uplink.Name && p.Local.IfIndex != p.Uplink.IfIndex &&
		p.Local.OFPort == 65534 && p.Uplink.OFPort > 0 && p.Uplink.OFPort < 0xff00 && p.Local.AccessVLAN != p.Uplink.AccessVLAN
}

// Match the exact eight ovs-vsctl lines already bound by ObserveSelected.
// Do not accept an arbitrary second bridge from a caller, or downgrade a
// formatting/ordering discrepancy to a partial match.
func (p AccessPin) anchor() lxcprobe.SelectedBridge {
	mode, data := p.FailMode, p.DatapathType
	if mode == "" {
		mode = "[]"
	}
	if data == "" {
		data = "\"\""
	}
	a, b := p.Local.PortUUID, p.Uplink.PortUUID
	if b < a {
		a, b = b, a
	}
	raw := fmt.Sprintf("%s\n[]\n%s\n%s\n[%s, %s]\n%s\ninternal\n%d\n", p.BridgeUUID, mode, data, a, b, p.Local.InterfaceUUID, p.Local.IfIndex)
	return lxcprobe.SelectedBridge{Name: p.Local.Name, IfIndex: p.Local.IfIndex, MTU: p.MTU, Fingerprint: sha256.Sum256([]byte(raw))}
}

type activationReader interface {
	sample(context.Context, AccessPin) ([32]byte, error)
}
type localActivationReader struct{}

// PreflightActivation is opt-in and read-only. It ALWAYS returns an error.
// ErrActivationDisabled with a nonzero Observation means only that the
// detached profile and two current measurements agreed. The lease has ended.
// No code here can select another LXC config, create a veth or submit a write.
func (m *Manager) PreflightActivation(ctx context.Context, r Receipt, pin AccessPin) (BlockedActivation, error) {
	return m.preflight(ctx, r, pin, localActivationReader{})
}
func (m *Manager) preflight(ctx context.Context, r Receipt, pin AccessPin, reader activationReader) (BlockedActivation, error) {
	var none BlockedActivation
	if m == nil || m.native == nil || m.observe == nil || reader == nil || ctx == nil || !validID(r.ID) || r.Phase != Staged ||
		r.Revision < 4 || r.Revision%2 != 0 || r.Digest == [32]byte{} || !pin.valid() {
		return none, ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return none, err
	}
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	d, err := m.store.lock()
	if err != nil {
		return none, err
	}
	defer d.close()
	before, err := d.f.Stat()
	if err != nil {
		return none, ErrPrivate
	}
	saved, err := d.read(r.ID)
	if err != nil || saved.receipt() != r || !saved.Profile.valid() {
		return none, ErrChanged
	}
	p := saved.Profile
	if p.Anchor != pin.anchor() || p.Request.AccessVLAN != pin.Uplink.AccessVLAN ||
		p.Request.MAC == pin.Local.MAC || p.Request.MAC == pin.Uplink.MAC {
		return none, ErrActivationTopology
	}
	n, err := p.Request.network()
	if err != nil {
		return none, ErrInvalid
	}
	var first [32]byte
	err = m.underLease(ctx, r.ID, func(root string, id [32]byte, rev uint64) error {
		if id != p.Identity || rev != r.Revision {
			return ErrChanged
		}
		for i := 0; i < 2; i++ {
			if !sameProfile(d, before, saved) {
				return ErrChanged
			}
			if readLAN(root, n) != nil {
				return ErrLAN
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			anchor, err := m.observe(ctx, p.Request.Bridge, n)
			if err != nil || anchor != p.Anchor {
				return ErrChanged
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			sample, err := reader.sample(ctx, pin)
			if err != nil || sample == [32]byte{} {
				return ErrActivationTopology
			}
			if i == 0 {
				first = sample
			} else if sample != first {
				return ErrChanged
			}
		}
		if readLAN(root, n) != nil {
			return ErrLAN
		}
		return ctx.Err()
	})
	if err != nil {
		return none, err
	}
	if !sameProfile(d, before, saved) || first == [32]byte{} {
		return none, ErrChanged
	}
	if err := ctx.Err(); err != nil {
		return none, err
	}
	observation := digest(struct {
		Scope    string
		Stored   Receipt
		Expected AccessPin
		Sample   [32]byte
	}{
		"fnos-lxc-disabled-observation/v1", r, pin, first,
	})
	return BlockedActivation{observation, [3]string{
		"runtime-empty-network-only", "separate-ovs-port-and-vlan-steps", "missing-owned-loss-of-management-rollback",
	}}, ErrActivationDisabled
}

func sameProfile(d *lockedDir, before os.FileInfo, saved record) bool {
	if !d.pinned() {
		return false
	}
	reread, err := d.decode(saved.Profile.Request.ID + ".json")
	if err != nil || reread != saved {
		return false
	}
	after, err := d.f.Stat()
	if err != nil || !os.SameFile(before, after) {
		return false
	}
	x, y := before.Sys().(*syscall.Stat_t), after.Sys().(*syscall.Stat_t)
	return x.Ctim == y.Ctim && x.Mtim == y.Mtim
}
