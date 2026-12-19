package lxcnic

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"os"
	"slices"
	"strconv"
	"syscall"
)

// A reviewed host build pins four public (never private) Ed25519 keys in
// order. An unprovisioned build cannot even open the rendezvous. There is
// no runtime flag, provider path, configuration file or TOFU mode.
var nativeTrust string

func decodeNativePins(raw string) labPins {
	var keys labPins
	if len(raw) != 2*ed25519.PublicKeySize*len(keys) {
		return labPins{}
	}
	for i := range keys {
		key := raw[i*64 : (i+1)*64]
		if _, err := hex.Decode(keys[i][:], []byte(key)); err != nil ||
			hex.EncodeToString(keys[i][:]) != key || keys[i] == [32]byte{} ||
			keys[i] == [32]byte{1} || slices.Contains(keys[:i], keys[i]) {
			return labPins{}
		}
	}
	return keys
}

type NativeAuthority uint8

const (
	NativeOwner    NativeAuthority = labOwner
	NativeGuardian NativeAuthority = labGuardian
	NativeReviewer NativeAuthority = labReviewer
	NativeApprover NativeAuthority = labApprover
)

// Assembled by the original owner only, with the supervisor actually
// blocked on its private startup barrier. Approval of this proposal does
// NOT replace either of the two later, nonce-bound operator decisions.
type NativeLaunchProposal struct {
	Assignment          labAssignment
	Boot                [32]byte
	Supervisor          CustodyPeer
	Capture             CustodyPeer
	CaptureKey          [ed25519.PublicKeySize]byte
	PeerIDs             [2]uint32
	Rendezvous, Archive vethNode
}

// The four processes approve one immutable launch cut independently.
// GuardPlan is SHA256 of the canonical privileged guard plan, including
// the external fence, bound kernel objects, expiry and original attempt.
type NativePermit struct {
	Proposal    NativeLaunchProposal
	Authorities [labKeyCount]CustodyPeer
	GuardPlan   [32]byte
	GuardLedger vethNode
}
type NativeGrant struct {
	Permit     NativePermit
	Signatures [labKeyCount][ed25519.SignatureSize]byte
}

func (p NativePermit) approval(keys labPins) custodyApproval {
	a := p.Proposal.Assignment
	return custodyApproval{a, keys, a.id(keys), [2]CustodyPeer{p.Authorities[labOwner], p.Authorities[labGuardian]}}
}

func (p NativePermit) valid(keys labPins) bool {
	a := p.approval(keys)
	sup := p.Proposal.Supervisor
	if p.Proposal.PeerIDs[0] > 1<<31-1 || p.Proposal.PeerIDs[1] > 1<<31-1 || p.Proposal.Boot == [32]byte{} || p.Proposal.CaptureKey == [32]byte{} || p.Proposal.CaptureKey == [32]byte{1} || slices.Contains(keys[:], p.Proposal.CaptureKey) || !a.permits(custodyWorker{supervisorWithdraw, sup}) || p.GuardPlan == [32]byte{} ||
		p.GuardPlan == a.Round || p.GuardPlan == a.Assignment.Containment {
		return false
	}
	o := a.Assignment.Generation.Owner
	actors := append(p.Authorities[:], sup, p.Proposal.Capture)
	objects := a.Assignment.Generation.custodyIDs()
	used := objects[:]
	for _, v := range []switchFile{a.Assignment.Prepared.Catalog, a.Assignment.Prepared.Vault,
		a.Assignment.Transfer.Ledger, a.Assignment.Transfer.Entry, o.Target.Link.Switch.Socket, o.Target.Link.Switch.Executable} {
		used = append(used, vethNode{v.Device, v.Inode})
	}
	for i, actor := range actors {
		if !actor.configured() || actor.Cred.Pid == o.PID || actor.Cred.Pid == o.Target.Link.Switch.PID {
			return false
		}
		for _, prior := range actors[:i] {
			if actor.Cred.Pid == prior.Cred.Pid || actor.SHA256 == prior.SHA256 {
				return false
			}
		}
		file := vethNode{actor.Device, actor.Inode}
		if slices.Contains(used, file) {
			return false
		}
		used = append(used, file)
	}
	for _, dir := range []vethNode{p.GuardLedger, p.Proposal.Rendezvous, p.Proposal.Archive} {
		if !dir.valid() || slices.Contains(used, dir) {
			return false
		}
		used = append(used, dir)
	}
	return true
}

func (p NativePermit) challenge(role NativeAuthority, keys labPins) [32]byte {
	if role >= labKeyCount || !p.valid(keys) {
		return [32]byte{}
	}
	return digest(struct {
		Domain string
		Role   NativeAuthority
		Permit NativePermit
		Keys   labPins
	}{"fnos-ovs-no-forward-launch/v1", role, p, keys})
}

// SignatureInput is for an independently authenticated installation only.
// A valid digest is not evidence of service ownership or operator approval.
func (p NativePermit) SignatureInput(role NativeAuthority) ([32]byte, error) {
	h := p.challenge(role, decodeNativePins(nativeTrust))
	if h == [32]byte{} {
		return h, ErrNoLabProvider
	}
	return h, nil
}

func (g NativeGrant) valid(keys labPins) bool {
	for i, k := range keys {
		h := g.Permit.challenge(NativeAuthority(i), keys)
		if h == [32]byte{} || !ed25519.Verify(k[:], h[:], g.Signatures[i][:]) {
			return false
		}
	}
	return true
}

// Verification includes original process births and executable content.
// No public key or PID is learned from a socket. A different build must
// independently provision the identical trust set to join the round.
func (g NativeGrant) Verify() (keys [labKeyCount][ed25519.PublicKeySize]byte, round, generation [32]byte, err error) {
	k := decodeNativePins(nativeTrust)
	p := g.Permit
	if !g.valid(k) || p.Proposal.Boot != nativeBoot() || !p.Proposal.Supervisor.Current() || !p.Proposal.Capture.Current() {
		err = ErrNoLabProvider
		return
	}
	for _, actor := range p.Authorities {
		if !actor.Current() {
			err = ErrNoLabProvider
			return
		}
	}
	a := p.approval(k)
	return k, a.Round, digest(a.Assignment.Generation), nil
}

func (p NativePermit) live() bool {
	a := p.Proposal.Assignment
	return a.id(decodeNativePins(nativeTrust)) != [32]byte{} && p.Proposal.Supervisor.live() &&
		p.Authorities[labOwner].live() && p.Authorities[labGuardian].live()
}

func (p NativePermit) directory() string {
	return nativeRuntime + "/" + strconv.Itoa(int(p.Proposal.Supervisor.Cred.Pid))
}

// The purpose and exact proposed verdict are visible before the independent
// authority consents. Signs a TURN-SPECIFIC decision, not a worker-provided
// byte string. A callback failure consumes this lane permanently.
type NativeDecision struct {
	Permit             NativePermit
	Authority          NativeAuthority
	Worker, Controller CustodyPeer
	Question           labQuestion
	Verdict            labVerdict
}

func (d NativeDecision) SignatureInput() [32]byte { return d.Verdict.signed() }

type NativeDecider func(context.Context, NativeDecision) ([ed25519.SignatureSize]byte, error)

// Command names, identities and rights are never negotiated by a requester.
// Give provisioned services names for the closed set of authorized actions.
const (
	NativeAdmit    = labAdmit
	NativeReview   = labReview
	NativeApprove  = labApprove
	NativeAcquire  = labAcquire
	NativeWitness  = labWitness
	NativeBind     = labBind
	NativeContain  = labContain
	NativeRetained = labRetained
	NativeRelease  = labRelease
)

// Pin an independently selected process after exec. Never call this with
// a PID taken from a packet or from SO_PEERCRED.
func nativeActor(pid int32, sha [32]byte) (CustodyPeer, error) {
	if pid <= 1 || sha == [32]byte{} {
		return CustodyPeer{}, ErrPrivate
	}
	actor := CustodyPeer{Cred: syscall.Ucred{Pid: pid}, Born: labProcessBorn(pid), SHA256: sha}
	st, err := os.Stat(actor.executable())
	if err != nil {
		return CustodyPeer{}, ErrPrivate
	}
	f := switchIdentity(st)
	actor.Device, actor.Inode, actor.Changed = f.Device, f.Inode, f.Changed
	if !actor.Current() {
		return CustodyPeer{}, ErrPrivate
	}
	return actor, nil
}
