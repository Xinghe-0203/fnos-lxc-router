package ovscontain

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"slices"
	"syscall"
	"time"
)

// A different wire domain from the rehearsal (FVR-MW01). The two channels
// and the authorities' independent one-round registries must exist before
// the guardian receives its descriptors. A question cannot carry commands,
// endpoints, scripts, keys or a configuration selected by a worker.
const (
	probeConfirmDetached byte = 0x81 + iota
	probeConfirmLinked
	probeConfirmRetention
	probeConfirmWithdrawn
	probeOwnerLinked
	probeOwnerSampled
	probeOwnerWithdrawn
)

type probeQuestion [105]byte

func newProbeQuestion(phase byte, binding, nonce, cut [32]byte) probeQuestion {
	var q probeQuestion
	if phase < probeConfirmDetached || phase > probeOwnerWithdrawn ||
		binding == [32]byte{} || nonce == [32]byte{} || cut == [32]byte{} || binding == nonce || binding == cut || nonce == cut {
		return q
	}
	copy(q[:8], "FVR-PW01")
	q[8] = phase
	copy(q[9:41], binding[:])
	copy(q[41:73], nonce[:])
	copy(q[73:], cut[:])
	return q
}

func (q probeQuestion) verified(key [32]byte, reply []byte) bool {
	return string(q[:8]) == "FVR-PW01" && q[8] >= probeConfirmDetached && q[8] <= probeOwnerWithdrawn &&
		key != [32]byte{} && len(reply) == ed25519.SignatureSize && ed25519.Verify(key[:], q[:], reply)
}

// One pre-bound Unix packet connection per role. Any ambiguity poisons this
// lane; an independent healthy lane may still narrow a matching grant.
type probeLane struct {
	w       measurementWitness
	owner   bool
	failed  bool
	binding [32]byte
}

func (l *probeLane) confirm(parent context.Context, phase byte, cut [32]byte) bool {
	if l == nil || l.failed || parent == nil || parent.Err() != nil || l.owner != (phase >= probeOwnerLinked) {
		return false
	}
	l.failed = true
	ctx, cancel := context.WithTimeout(parent, 2*time.Second)
	defer cancel()
	until, _ := ctx.Deadline()
	w := l.w
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil || !w.current() || ctx.Err() != nil {
		return false
	}
	q := newProbeQuestion(phase, l.binding, nonce, cut)
	if q == (probeQuestion{}) || w.conn.SetDeadline(until) != nil {
		return false
	}
	n, m, err := w.conn.WriteMsgUnix(q[:], nil, nil)
	if err != nil || n != len(q) || m != 0 || ctx.Err() != nil {
		return false
	}
	var reply [ed25519.SignatureSize]byte
	oob := make([]byte, syscall.CmsgSpace(syscall.SizeofUcred))
	n, m, flags, _, err := w.conn.ReadMsgUnix(reply[:], oob)
	if m < 0 || m > len(oob) || !w.sender(oob[:m], flags) || err != nil || n != len(reply) ||
		!q.verified(w.public, reply[:]) || !w.current() || ctx.Err() != nil || !time.Now().Before(until) {
		return false
	}
	l.failed = false
	return true
}

func (p probePlan) matchesAnchor(a measurementAnchor) bool {
	if !p.valid() || !a.valid(p.Link) || a.Master.ID != p.Master || a.Master.Index != p.MasterIndex ||
		a.Peer.ID != p.PeerDevice || a.Peer.MAC != p.Guest.MAC || a.ProbeIPv4 != p.Guest.IP.As4() || int(a.ProbePrefix) != p.PrefixBits {
		return false
	}
	for _, d := range a.devices(p.Link) {
		if d.MAC == p.Client.MAC || d.MAC == p.Gateway.MAC || d.ID == p.Ledger {
			return false
		}
	}
	return true
}

func (p probePlan) channels(a measurementAnchor, observer, owner measurementWitness) bool {
	if !p.matchesAnchor(a) || p.Ledger == a.GuestNS || p.Ledger == a.Init || p.Ledger == a.Resolver ||
		slices.Contains(a.Routes[:], p.Ledger) || observer.fence() != p.Link.Fence || owner.fence() != p.OwnerBinding ||
		observer.policy != owner.policy || observer.roles != owner.roles || observer.public == owner.public ||
		observer.peer.Cred.Pid == owner.peer.Cred.Pid || observer.peer.SHA256 == owner.peer.SHA256 ||
		(observer.peer.Device == owner.peer.Device && observer.peer.Inode == owner.peer.Inode) ||
		observer.socket == owner.socket || observer.conn == owner.conn {
		return false
	}
	for _, d := range a.devices(p.Link) {
		if observer.socket == d.ID || owner.socket == d.ID {
			return false
		}
	}
	for _, w := range []measurementWitness{observer, owner} {
		if w.conn == nil || w.socket == p.Link.Socket || w.socket == p.Ledger || w.socket == a.Resolver ||
			w.socket == a.Init || w.socket == a.GuestNS || w.socket == p.Link.Namespace || slices.Contains(a.Routes[:], w.socket) ||
			w.peer.Cred.Pid == a.PID {
			return false
		}
	}
	return true
}

// Only this native adapter selects exchangeProbe. Requires both separately
// authenticated, preconnected services and the measured local cut. It does
// not open a listener, start the owner, supply approvals or permit a caller
// to replace measurements. No production bootstrap supplies these pins yet.
func (m *measurementPins) runIsolatedProbe(ctx context.Context, g probeGrant, ledger custodyLedger, observer, owner measurementWitness) (probeResult, error) {
	var none probeResult
	p := g.Plan
	keys := probeKeys{observer.roles[2], observer.roles[3]}
	if m == nil || ctx == nil || ctx.Err() != nil || os.Getuid() != 0 || os.Geteuid() != 0 || ledger.identity != p.Ledger ||
		!g.valid(keys) || !p.channels(m.anchor, observer, owner) || !observer.current() || !owner.current() {
		return none, errProbePending
	}
	files := *m
	binding := measureDigest("fnos-positive-binding/v1", struct {
		Grant  probeGrant
		Anchor measurementAnchor
	}{g, files.anchor})
	verify := probeLane{w: observer, binding: binding}
	control := probeLane{w: owner, owner: true, binding: binding}
	evidence := func(call context.Context, phase measurementPhase, purpose byte) (probePlan, error) {
		if !hold(files.original.socket, p.Link.Socket, syscall.S_IFSOCK, 0x534f434b, func(fd int) bool { return p.Link.owns(fd) && empty(fd) }) {
			return probePlan{}, errProbePending
		}
		cut, err := files.read(call, p.Link, phase)
		if err != nil || cut.Phase != phase || cut.Baseline != p.Link.Baseline || cut.Host.ID != p.Link.Device ||
			cut.Peer != files.anchor.Peer || phase.joined() && cut.Master != files.anchor.Master ||
			!phase.joined() && cut.Master != (measurementDevice{}) || !verify.confirm(call, purpose, measureDigest("fnos-positive-cut/v1", cut)) {
			return probePlan{}, errProbePending
		}
		observed := p
		observed.Link.Baseline, observed.Link.Device, observed.Link.Index, observed.Link.MTU, observed.Link.MAC = cut.Baseline, cut.Host.ID, cut.Host.Index, cut.Host.MTU, cut.Host.MAC
		observed.PeerDevice, observed.Link.Peer, observed.Guest.MAC = cut.Peer.ID, cut.Peer.Index, cut.Peer.MAC
		return observed, nil
	}
	var closed probeResult
	a := probeAuthority{keys: keys, ledger: ledger}
	a.measure = func(call context.Context, detached bool) (probePlan, error) {
		if !owner.current() {
			return probePlan{}, errProbePending
		}
		if detached {
			return evidence(call, measureDetached, probeConfirmDetached)
		}
		return evidence(call, measureProbe, probeConfirmLinked)
	}
	a.retain = func(call context.Context) (probePlan, error) {
		return evidence(call, measureProbe, probeConfirmRetention)
	}
	a.attach = func(call context.Context, objects probeObjects, gen uint32) error {
		closed = probeResult{Scope: p.digest(), Objects: objects, Prearmed: gen}
		if !control.confirm(call, probeOwnerLinked, measureDigest("fnos-positive-closed/v1", closed)) {
			return errProbePending
		}
		return nil
	}
	a.sample = func(call context.Context, challenge [32]byte) error {
		if challenge != p.Challenge || !control.confirm(call, probeOwnerSampled, measureDigest("fnos-positive-sample/v1", closed)) {
			return errProbePending
		}
		return nil
	}
	out, err := runProbe(ctx, g, a, files.original.exchangeProbe)
	if err != nil || ctx.Err() != nil || out.Scope != closed.Scope || out.Objects != closed.Objects ||
		out.Prearmed != closed.Prearmed || out.Reclosed != closed.Prearmed+2 ||
		!control.confirm(ctx, probeOwnerWithdrawn, measureDigest("fnos-positive-reclosed/v1", out)) {
		return none, errProbePending
	}
	got, err := evidence(ctx, measureWithdrawn, probeConfirmWithdrawn)
	if err != nil || got != p || ctx.Err() != nil || !time.Now().Before(p.Link.Until) {
		return none, errProbePending
	}
	return out, nil
}
