package ovscontain

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"fnos-router/internal/lxcnic"
)

// Stable wire values from lxcnic's controllerInsert and supervisorWithdraw.
const (
	controllerRole uint8 = 1
	supervisorRole uint8 = 2
)

// Loss of the controller alone is distinct from a loss of containment.
// It can stop that lane without revoking the independent supervisor.
var errRequesterGone = errors.New("保管问询进程或其专有通道失效")

// Never inferred from a request. The guardian's own approval registry
// supplies a full fixed entry for the supervisor BEFORE the first question.
// Four distinct verifier pins in the same order as labPins are committed by
// Round. Only the guardian's secret can be provisioned here.
type custodyEntry struct {
	Round, Transfer             [32]byte
	Until                       time.Time
	Plan                        plan
	Ledger                      node
	Guardian, Owner, Supervisor lxcnic.CustodyPeer
	Keys                        [4][ed25519.PublicKeySize]byte // owner, guardian, reviewer, approver
}

// A supervisor must obtain custody before it can launch the controller.
// The independent registry may admit the controller exactly once, and must
// keep its original pin even after exit (supervisor withdrawal).
type custodySnapshot struct {
	Entry      custodyEntry
	Controller lxcnic.CustodyPeer
}

type custodyLookup func(context.Context) (custodySnapshot, error)

// Source of both facts: trusted local entry and live authenticated sender.
// It is fixed at bind time, never chosen per request.
type custodyIdentity struct {
	custodySnapshot
	peer lxcnic.CustodyPeer
}
type custodySource func(context.Context, *lxcnic.CustodyLink) (custodyIdentity, error)

type custodyAuthority struct {
	g        *guard
	entry    custodyEntry
	identify custodySource
	ledger   custodyLedger
	deadline time.Time // monotonic cap fixed once at admission
	// The original guard mutex covers revocation, both actors and all
	// nonces. Never copy or reopen an authority after uncertainty.
	key       ed25519.PrivateKey
	child     lxcnic.CustodyPeer
	admitted  bool
	childGone bool
	links     [2]struct {
		original *lxcnic.CustodyLink
		pinned   lxcnic.CustodyLink
	}
	used map[[32]byte]struct{}
}

func (e custodyEntry) valid() bool {
	p := e.Plan
	if !p.valid() || e.Until != e.Until.UTC() || e.Until.After(p.Until) || time.Until(e.Until) <= 0 ||
		time.Until(p.Until) > 2*time.Minute || e.Ledger.Device == 0 || e.Ledger.Inode == 0 ||
		e.Ledger == p.Namespace || e.Ledger == p.Device || e.Ledger == p.Socket {
		return false
	}
	ids := [][32]byte{e.Round, e.Transfer, p.Generation, p.Epoch, p.Fence, p.Baseline}
	for i, d := range ids {
		if d == [32]byte{} || slices.Contains(ids[:i], d) {
			return false
		}
	}
	for i, k := range e.Keys {
		if k == [32]byte{} || slices.Contains(e.Keys[:i], k) {
			return false
		}
	}
	actors := []lxcnic.CustodyPeer{e.Guardian, e.Owner, e.Supervisor}
	for i, v := range actors {
		if v.Cred.Pid <= 1 || v.Cred.Uid != 0 || v.Cred.Gid != 0 || v.Born == 0 || v.Device == 0 ||
			v.Inode == 0 || v.Changed.Sec <= 0 || v.SHA256 == [32]byte{} {
			return false
		}
		for _, u := range actors[:i] {
			if u.Cred.Pid == v.Cred.Pid || u.SHA256 == v.SHA256 || (v.Device == u.Device && v.Inode == u.Inode) {
				return false
			}
		}
	}
	return true
}

func (s custodySnapshot) valid() bool {
	if !s.Entry.valid() {
		return false
	}
	c := s.Controller
	if c == (lxcnic.CustodyPeer{}) {
		return true
	}
	e := s.Entry
	p := e.Supervisor
	// The controller is re-exec of the exact supervisor image, not another
	// copy of the guardian or owner. Identity is checked again on every use.
	return c.Cred.Pid > 1 && c.Cred.Pid != p.Cred.Pid && c.Cred.Pid != e.Owner.Cred.Pid &&
		c.Cred.Pid != e.Guardian.Cred.Pid && c.Cred.Uid == p.Cred.Uid && c.Cred.Gid == p.Cred.Gid &&
		c.Born >= p.Born && c.Device == p.Device && c.Inode == p.Inode && c.Changed == p.Changed && c.SHA256 == p.SHA256
}

// Bind only AFTER an independent arm, never as part of receiving a question.
// No CLI, environment, listener, worker or FPK supplies these arguments.
// The caller retains ownership of its own key bytes and original directory.
func (g *guard) bindCustody(ctx context.Context, lookup custodyLookup, dir *os.File, key ed25519.PrivateKey) (*custodyAuthority, error) {
	if g == nil || ctx == nil || ctx.Err() != nil || lookup == nil || len(key) != ed25519.PrivateKeySize || !g.mu.TryLock() {
		return nil, errUnwitnessed
	}
	defer g.mu.Unlock()
	if !g.used || !g.live || g.issuer != nil || !g.stable(ctx) {
		return nil, errUnwitnessed
	}
	s, err := lookup(ctx)
	e := s.Entry
	l := custodyLedger{dir, e.Ledger}
	if err != nil || !s.valid() || s.Controller != (lxcnic.CustodyPeer{}) || e.Plan != g.want ||
		int(e.Guardian.Cred.Pid) != os.Getpid() || !l.hold(func(int) bool { return true }) || !g.stable(ctx) {
		return nil, errUnwitnessed
	}
	// Validate both halves of the provided key, not only its public suffix.
	// No key generation, trust-on-first-use or fallback signing identity.
	if [32]byte(key[:32]) == [32]byte{} || [32]byte(key[32:]) != e.Keys[1] {
		return nil, errUnwitnessed
	}
	checked := ed25519.NewKeyFromSeed(key[:ed25519.SeedSize])
	now := time.Now()
	if !checked.Equal(key) || ctx.Err() != nil || !now.Before(e.Until) {
		clear(checked)
		return nil, errUnwitnessed
	}
	a := &custodyAuthority{g: g, entry: e, identify: e.authenticated(lookup), ledger: l, key: checked, used: make(map[[32]byte]struct{}),
		deadline: minTime(g.deadline, now.Add(e.Until.Sub(now)))}
	g.issuer = a
	return a, nil
}

// Forget our copy, never lift DROP, release custody or allow re-binding.
func (a *custodyAuthority) close() {
	if a != nil && a.g != nil {
		a.g.mu.Lock()
		defer a.g.mu.Unlock()
		if a.g.issuer == a {
			a.retireLocked()
		}
	}
}

func (a *custodyAuthority) retireLocked() {
	clear(a.key)
	a.key = nil
}

func childOf(p, parent lxcnic.CustodyPeer) bool {
	id := strconv.Itoa(int(p.Cred.Pid))
	raw, err := os.ReadFile("/proc/" + id + "/stat")
	if err != nil || len(raw) > 4096 || !bytes.HasPrefix(raw, []byte(id+" (")) {
		return false
	}
	end := bytes.LastIndex(raw, []byte(") "))
	if end < 0 {
		return false
	}
	fields := strings.Fields(string(raw[end+2:]))
	return len(fields) >= 20 && fields[1] == strconv.Itoa(int(parent.Cred.Pid)) &&
		fields[19] == strconv.FormatUint(p.Born, 10)
}

func (e custodyEntry) authenticated(lookup custodyLookup) custodySource {
	return func(ctx context.Context, link *lxcnic.CustodyLink) (custodyIdentity, error) {
		s, err := lookup(ctx)
		peer := link.Peer()
		if err != nil || s.Entry != e || !s.valid() || int(e.Guardian.Cred.Pid) != os.Getpid() ||
			!e.Guardian.Current() || !e.Owner.Current() || !e.Supervisor.Current() || ctx.Err() != nil {
			return custodyIdentity{}, errUnwitnessed
		}
		if !link.Current() || (peer != e.Supervisor && (peer != s.Controller || !childOf(peer, e.Supervisor))) {
			return custodyIdentity{}, errRequesterGone
		}
		return custodyIdentity{s, peer}, nil
	}
}

// One connected, pre-admitted peer; no accept, dial or endpoint choice.
// CustodyLink validates both connection and per-message credentials and
// closes permanently on any ambiguous frame or reply. No key leaves here.
func (a *custodyAuthority) answer(ctx context.Context, link *lxcnic.CustodyLink) error {
	if a == nil || a.g == nil || a.identify == nil || link == nil {
		link.Close()
		return errUnwitnessed
	}
	return link.Answer(ctx, func(call context.Context, q lxcnic.VethCustodyQuestion) ([ed25519.SignatureSize]byte, error) {
		return a.decide(call, q, link)
	})
}

// Only the pre-bound source authenticates the connection, sender, approved
// catalog and actor. It gets no query, asserted PID, paths or raw bytes.
func (a *custodyAuthority) decide(ctx context.Context, q lxcnic.VethCustodyQuestion, link *lxcnic.CustodyLink) ([ed25519.SignatureSize]byte, error) {
	var none [ed25519.SignatureSize]byte
	if a == nil || a.g == nil || ctx == nil || ctx.Err() != nil || link == nil || a.identify == nil || !a.g.mu.TryLock() {
		return none, errUnwitnessed
	}
	g := a.g
	defer g.mu.Unlock()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	e := a.entry
	if g.issuer != a || len(a.key) != ed25519.PrivateKeySize {
		return none, errUnwitnessed
	}
	if !g.live || g.want != e.Plan || !time.Now().Before(a.deadline) || !time.Now().Before(e.Until) {
		a.retireLocked()
		return none, errUnwitnessed
	}
	if q.Generation != e.Plan.Generation || q.Round != e.Round || q.Transfer != e.Transfer ||
		q.Until != e.Until || (q.Role != controllerRole && q.Role != supervisorRole) ||
		(q.Role == controllerRole && a.childGone) {
		return none, errUnwitnessed
	}
	if _, err := q.MarshalBinary(); err != nil {
		return none, errUnwitnessed
	}
	_, reserved := g.seen[q.Nonce]
	if _, seen := a.used[q.Nonce]; reserved || seen || len(a.used) >= 4095 {
		return none, errUnwitnessed
	}
	ctx, cancel := context.WithDeadline(ctx, minTime(a.deadline, time.Now().Add(2*time.Second)))
	defer cancel()
	lane := &a.links[q.Role-1]
	if lane.original != nil && (lane.original != link || lane.pinned != *link) {
		return none, errUnwitnessed
	}
	deny := func(cause error) ([ed25519.SignatureSize]byte, error) {
		if cause == errRequesterGone && q.Role == controllerRole {
			a.childGone = true
		} else {
			a.retireLocked()
		}
		return none, errUnwitnessed
	}
	s, err := a.identify(ctx, link)
	if err != nil || s.Entry != e || !s.valid() || !g.stable(ctx) ||
		(a.child != (lxcnic.CustodyPeer{}) && a.child != s.Controller) ||
		(!a.admitted && s.Controller != (lxcnic.CustodyPeer{})) {
		return deny(err)
	}
	if q.PID != int(s.peer.Cred.Pid) || (q.Role == controllerRole && (!a.admitted || s.peer != s.Controller)) ||
		(q.Role == supervisorRole && s.peer != e.Supervisor) {
		return none, errUnwitnessed
	}
	lane.original, lane.pinned = link, *link
	a.child = s.Controller
	h := q.SignatureInput()
	a.used[q.Nonce] = struct{}{}
	// Consume BEFORE any live observation or signature. Crash, replay,
	// partial durable record or readback loss never authorizes a retry.
	if !a.ledger.consume(ctx, q.Nonce, h) {
		a.retireLocked()
		return none, errUnwitnessed
	}
	// Exact same GET-only path as guard.observe. The original mutex stays
	// held across the inspection, both identity rechecks and signature.
	before := g.bound
	obs, err := g.runLocked(ctx, h, false)
	if err != nil || obs != (observation{e.Plan, h, before}) {
		return deny(errUnwitnessed)
	}
	stable := func() error {
		again, err := a.identify(ctx, link)
		if !g.stable(ctx) || !time.Now().Before(e.Until) || !time.Now().Before(a.deadline) ||
			!a.ledger.hold(func(int) bool { return true }) || lane.pinned != *link || ctx.Err() != nil {
			return errUnwitnessed
		}
		if err != nil {
			return err
		}
		if again != s {
			return errUnwitnessed
		}
		return nil
	}
	if err = stable(); err != nil {
		return deny(err)
	}
	sig := [ed25519.SignatureSize]byte(ed25519.Sign(a.key, h[:]))
	if !ed25519.Verify(e.Keys[1][:], h[:], sig[:]) {
		return deny(errUnwitnessed)
	}
	if err = stable(); err != nil {
		return deny(err)
	}
	a.admitted = true
	return sig, nil
}
