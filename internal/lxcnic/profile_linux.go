// Package lxcnic stages and withdraws a detached, private native LXC NIC
// profile. A record is neither a live port nor an authorization to connect.
package lxcnic

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"fnos-router/internal/guest"
	"fnos-router/internal/lxcprobe"
)

var (
	ErrInvalid    = errors.New("实例、网桥、VLAN 或地址无效")
	ErrLease      = errors.New("未核实同一受管实例的断网首启与正常关机")
	ErrLAN        = errors.New("来宾网络与 DHCP 配置未通过离线核对")
	ErrConflict   = errors.New("已有未撤回的网卡记录或地址冲突")
	ErrReview     = errors.New("需要管理员在独立本机通道核对完整网卡方案")
	ErrChanged    = errors.New("实例、地址、网桥或记录已变化；须重新核对")
	ErrPrivate    = errors.New("无法核实网卡记录的归属、权限或完整性")
	ErrPending    = errors.New("网卡记录结果不明；保持断网，保留现场，禁止重试")
	ErrBusy       = errors.New("另一个网卡操作正在进行")
	idPattern     = regexp.MustCompile(`^[a-f0-9]{32}$`)
	bridgePattern = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}$`)
)

const (
	Staged    = "staged-offline"
	Withdrawn = "withdrawn-offline"
	schema    = "fnos-lxc-nic/v1"
)

func validID(id string) bool {
	return idPattern.MatchString(id) && id != "00000000000000000000000000000000"
}

// Native must be the local runtime helper. It verifies ownership, immutable
// disk-only config, no pending mutation and a stable stopped state before AND
// after the synchronous callback under its own exclusive lock. Revision 2
// means created; 4 is the first successful stop following a disk-only boot.
type Native interface {
	WithStoppedIdentity(context.Context, string, func(string, [32]byte, uint64) error) error
}

// Request is copied by value, including DNS. No script, path, host-side port
// name or arbitrary LXC/OVS option can be supplied.
type Request struct {
	ID, Bridge                         string
	AccessVLAN                         uint16
	MAC, AddressMode, Address, Gateway string
	DNS                                [3]string
}

func (r Request) network() (guest.Network, error) {
	if !validID(r.ID) || !bridgePattern.MatchString(r.Bridge) || r.Bridge == "lo" ||
		r.AccessVLAN < 1 || r.AccessVLAN > 4094 || len(r.MAC) != 17 || strings.ToLower(r.MAC) != r.MAC ||
		len(r.Address) > 18 || len(r.Gateway) > 15 || len(r.AddressMode) > 6 {
		return guest.Network{}, ErrInvalid
	}
	n := guest.Network{MAC: r.MAC, AddressMode: r.AddressMode, Address: r.Address, Gateway: r.Gateway}
	for i, d := range r.DNS {
		if d == "" {
			continue
		}
		if len(d) > 15 || i != len(n.DNS) {
			return guest.Network{}, ErrInvalid
		}
		n.DNS = append(n.DNS, d)
	}
	if guest.Validate(n) != nil {
		return guest.Network{}, ErrInvalid
	}
	return n, nil
}

// This stanza is data inside a detached JSON object. Never append it to a
// default config or pass that object to a runtime. Keep the host veth name
// runtime-assigned and all addresses and DNS in the guest only.
func (r Request) stanza() string {
	return fmt.Sprintf("lxc.net.0.type = veth\n"+
		"lxc.net.0.veth.mode = bridge\n"+
		"lxc.net.0.link = %s\n"+
		"lxc.net.0.veth.vlan.id = %d\n"+
		"lxc.net.0.name = eth0\n"+
		"lxc.net.0.hwaddr = %s\n", r.Bridge, r.AccessVLAN, r.MAC)
}

type approvalTarget struct {
	Schema   string
	Request  Request
	Identity [32]byte
	Revision uint64
	Anchor   lxcprobe.SelectedBridge
	UCI      [32]byte
	Veth     string
	Nonce    [16]byte
	Prior    [32]byte
}

func (p approvalTarget) valid() bool {
	n, err := p.Request.network()
	return err == nil && p.Schema == schema && p.Identity != ([32]byte{}) && p.Revision >= 4 && p.Revision%2 == 0 &&
		p.Anchor.Name == p.Request.Bridge && p.Anchor.IfIndex > 1 && p.Anchor.MTU >= 1280 && p.Anchor.MTU <= 65535 &&
		p.Anchor.Fingerprint != ([32]byte{}) && p.UCI == lanDigest(n) && p.Veth == p.Request.stanza() && p.Nonce != ([16]byte{})
}

func digest(v any) [32]byte {
	// Only bounded primitive fields, arrays and structs.
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return sha256.Sum256(b)
}

// Review is for a separate, authenticated local operator, outside all locks.
// The caller cannot treat an FPK session, stored approval or browser field
// as the required manual review. It must display this exact target.
type Review struct {
	Request   Request
	Identity  [32]byte
	Revision  uint64
	Anchor    lxcprobe.SelectedBridge
	Challenge [32]byte
}

type Consent struct {
	Challenge                                                                             [32]byte
	IsolatedAccessVLAN, ReservedIPAndMAC, NoGuestDHCPServerRAOrNDP, IndependentManagement bool
}

type Ask func(context.Context, Review) (Consent, error)

// Receipt names one historical profile only; it is not a live NIC status.
type Receipt struct {
	ID, Phase string
	Revision  uint64
	Digest    [32]byte
}

type Manager struct {
	native  Native
	store   storage
	observe func(context.Context, string, guest.Network) (lxcprobe.SelectedBridge, error)
}

// New is for the independent administrator helper only. It does not create
// the private store, install dependencies, open a socket or start a worker.
func New(native Native) *Manager {
	return &Manager{native: native, store: storage{dir: filepath.Join("/var/lib", DirectoryName), owner: 0}, observe: lxcprobe.ObserveSelected}
}

func (m *Manager) underLease(ctx context.Context, id string, fn func(string, [32]byte, uint64) error) error {
	if m == nil || m.native == nil || m.observe == nil || !validID(id) || ctx == nil {
		return ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	var called bool
	var result error
	err := m.native.WithStoppedIdentity(ctx, id, func(root string, identity [32]byte, revision uint64) error {
		if called || result != nil || filepath.Base(root) != id || !filepath.IsAbs(root) || filepath.Clean(root) != root || identity == ([32]byte{}) || revision < 4 || revision%2 != 0 || ctx.Err() != nil {
			result = ErrLease
			return result
		}
		called = true
		result = fn(root, identity, revision)
		return result
	})
	if result != nil {
		return result
	}
	if err != nil || !called {
		return ErrLease
	}
	return ctx.Err()
}

func (m *Manager) sample(ctx context.Context, r Request, nonce [16]byte, dir *lockedDir, expected *approvalTarget) (approvalTarget, error) {
	n, err := r.network()
	if err != nil {
		return approvalTarget{}, err
	}
	var p approvalTarget
	err = m.underLease(ctx, r.ID, func(root string, identity [32]byte, revision uint64) error {
		prior, err := dir.conflicts(r)
		if err != nil {
			return err
		}
		if old, ok := dir.records[r.ID]; ok && (old.Profile.Identity != identity || old.Profile.Revision > revision) {
			return ErrChanged
		}
		if readLAN(root, n) != nil {
			return ErrLAN
		}
		anchor, err := m.observe(ctx, r.Bridge, n)
		if err != nil {
			return lxcprobe.ErrSelection
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if readLAN(root, n) != nil {
			return ErrLAN
		}
		p = approvalTarget{schema, r, identity, revision, anchor, lanDigest(n), r.stanza(), nonce, prior}
		if !p.valid() {
			return ErrInvalid
		}
		if expected == nil {
			return nil
		}
		if p != *expected {
			return ErrChanged
		}
		return dir.pending(record{Staged, p})
	})
	if err != nil {
		return approvalTarget{}, dir.outcome(err)
	}
	return p, nil
}

// Stage does not attach a guest. The immutable runtime config is untouched.
// A pending transaction is not published if the native post-check fails.
func (m *Manager) Stage(ctx context.Context, r Request, ask Ask) (Receipt, error) {
	if m == nil || ctx == nil || ask == nil {
		return Receipt{}, ErrReview
	}
	if _, err := r.network(); err != nil {
		return Receipt{}, err
	}
	if ctx.Err() != nil {
		return Receipt{}, ctx.Err()
	}
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	var nonce [16]byte
	rand.Read(nonce[:])
	d, err := m.store.lock()
	if err != nil {
		return Receipt{}, err
	}
	before, statErr := d.f.Stat()
	if statErr != nil {
		d.close()
		return Receipt{}, ErrPrivate
	}
	p, err := m.sample(ctx, r, nonce, d, nil)
	d.close()
	if err != nil {
		return Receipt{}, err
	}
	challenge := digest(p)
	consent, err := ask(ctx, Review{r, p.Identity, p.Revision, p.Anchor, challenge})
	if err != nil || ctx.Err() != nil || consent != (Consent{challenge, true, true, true, true}) {
		return Receipt{}, ErrReview
	}
	d, err = m.store.lock()
	if err != nil {
		return Receipt{}, err
	}
	defer d.close()
	after, statErr := d.f.Stat()
	if statErr != nil || !os.SameFile(before, after) {
		return Receipt{}, ErrChanged
	}
	if _, err = m.sample(ctx, r, nonce, d, &p); err != nil {
		return Receipt{}, err
	}
	return d.commit(ctx, record{Staged, p})
}

// Current returns the stored receipt even when the bridge is unavailable.
// Staged means recorded in the past, never that it is still applicable.
func (m *Manager) Current(ctx context.Context, id string) (Receipt, error) {
	if m == nil || !validID(id) {
		return Receipt{}, ErrInvalid
	}
	d, err := m.store.lock()
	if err != nil {
		return Receipt{}, err
	}
	defer d.close()
	var saved record
	err = m.underLease(ctx, id, func(_ string, identity [32]byte, rev uint64) error {
		var err error
		saved, err = d.read(id)
		if err != nil {
			return err
		}
		if saved.Profile.Identity != identity || saved.Profile.Revision > rev {
			return ErrChanged
		}
		return nil
	})
	if err != nil {
		return Receipt{}, err
	}
	return saved.receipt(), nil
}

// Recheck compares a staged receipt with fresh measured evidence. A nil
// result is not a permit to run, because the stopped lease has ended.
func (m *Manager) Recheck(ctx context.Context, r Receipt) error {
	if m == nil || !validID(r.ID) || r.Phase != Staged {
		return ErrInvalid
	}
	d, err := m.store.lock()
	if err != nil {
		return err
	}
	defer d.close()
	return m.underLease(ctx, r.ID, func(root string, identity [32]byte, rev uint64) error {
		saved, err := d.read(r.ID)
		if err != nil {
			return err
		}
		p := saved.Profile
		if saved.receipt() != r || p.Identity != identity || p.Revision != rev {
			return ErrChanged
		}
		n, err := p.Request.network()
		if err != nil {
			return err
		}
		if readLAN(root, n) != nil {
			return ErrLAN
		}
		anchor, err := m.observe(ctx, p.Request.Bridge, n)
		if err != nil || anchor != p.Anchor {
			return ErrChanged
		}
		return readLAN(root, n)
	})
}

// Withdraw replaces one exact staged profile with a persistent tombstone.
// It cannot remove a live OVS port. No functioning bridge or matching UCI
// files are needed, but the stopped guest's identity must still match.
func (m *Manager) Withdraw(ctx context.Context, r Receipt) (Receipt, error) {
	if m == nil || !validID(r.ID) || r.Phase != Staged {
		return Receipt{}, ErrInvalid
	}
	d, err := m.store.lock()
	if err != nil {
		return Receipt{}, err
	}
	defer d.close()
	var next record
	err = m.underLease(ctx, r.ID, func(_ string, identity [32]byte, rev uint64) error {
		saved, err := d.read(r.ID)
		if err != nil {
			return err
		}
		if saved.receipt() != r || saved.Profile.Identity != identity || saved.Profile.Revision > rev {
			return ErrChanged
		}
		next = record{Withdrawn, saved.Profile}
		return d.pending(next)
	})
	if err != nil {
		return Receipt{}, d.outcome(err)
	}
	return d.commit(ctx, next)
}
