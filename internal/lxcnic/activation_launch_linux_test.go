package lxcnic

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Pure codec tests reuse existing unit fixtures, not an installed trust
// root. In particular no test enables the launcher's build pin set.
func nativeFixture(t *testing.T) (NativeGrant, labPins) {
	t.Helper()
	a, w, _ := demoCustody(t)
	p := NativePermit{
		Proposal:  NativeLaunchProposal{Assignment: a.Assignment, Boot: [32]byte{29}, Supervisor: w.Process, Rendezvous: vethNode{713, 1}, Archive: vethNode{713, 2}, CaptureKey: [32]byte{117}},
		GuardPlan: [32]byte{34}, GuardLedger: vethNode{713, 3},
	}
	p.Proposal.Capture = w.Process
	p.Proposal.Capture.Cred.Pid += 7
	p.Proposal.Capture.Inode += 7
	p.Proposal.Capture.SHA256[0] += 7
	p.Authorities[0], p.Authorities[1] = a.Authorities[0], a.Authorities[1]
	for j := 2; j < 4; j++ {
		actor := w.Process
		actor.Cred.Pid += int32(j)
		actor.SHA256[0] += byte(j)
		actor.Inode += uint64(j)
		p.Authorities[j] = actor
	}
	if !p.valid(a.Keys) {
		t.Fatal("invalid launch fixture")
	}
	g := NativeGrant{Permit: p}
	for j := range g.Signatures {
		h := p.challenge(NativeAuthority(j), a.Keys)
		copy(g.Signatures[j][:], ed25519.Sign(fixtureKey(j), h[:]))
	}
	if !g.valid(a.Keys) {
		t.Fatal("launch signature mismatch")
	}
	return g, a.Keys
}

func TestNativeLaunchTrust(t *testing.T) {
	g, keys := nativeFixture(t)
	var b strings.Builder
	for _, k := range keys {
		b.WriteString(hex.EncodeToString(k[:]))
	}
	raw := b.String()
	if decodeNativePins(raw) != keys {
		t.Fatal("build pin decoding")
	}
	for _, bad := range []string{"", raw + " ", raw[:255], strings.ToUpper(raw), raw[:192] + raw[:64],
		strings.Repeat("0", 64) + raw[64:], "01" + strings.Repeat("0", 62) + raw[64:]} {
		if decodeNativePins(bad) != (labPins{}) {
			t.Fatal("accepted ambiguous pins")
		}
	}
	for j := range keys {
		clipped := g
		clipped.Signatures[j][1] ^= 1
		if clipped.valid(keys) {
			t.Fatal("missing independent approval", j)
		}
		other := keys
		other[j], other[(j+1)%4] = other[(j+1)%4], other[j]
		if g.valid(other) {
			t.Fatal("signer roles substituted")
		}
	}
	for i, change := range []func(*NativePermit){
		func(p *NativePermit) { p.Proposal.Supervisor.Born++ },
		func(p *NativePermit) { p.Proposal.Assignment.Transfer.Digest[0]++ },
		func(p *NativePermit) { p.Proposal.Boot[0]++ },
		func(p *NativePermit) { p.Proposal.Assignment.Until = p.Proposal.Assignment.Until.Add(-time.Second) },
		func(p *NativePermit) { p.Proposal.Assignment.Launch[0]++ },
		func(p *NativePermit) { p.GuardLedger.Ino++ },
		func(p *NativePermit) { p.GuardPlan[1]++ },
		func(p *NativePermit) { p.Authorities[3].SHA256[5]++ },
		func(p *NativePermit) { p.Authorities[2].Cred.Pid++ },
		func(p *NativePermit) { p.Authorities[1].Changed.Nsec++ },
		func(p *NativePermit) { p.Proposal.Rendezvous.Dev++ },
		func(p *NativePermit) { p.Proposal.Archive.Dev++ },
	} {
		got := g
		change(&got.Permit)
		if got.valid(keys) {
			t.Fatal("unsigned field", i)
		}
	}
	for i, change := range []func(*NativePermit){
		func(p *NativePermit) { p.Authorities[3].Cred.Pid = p.Proposal.Supervisor.Cred.Pid },
		func(p *NativePermit) { p.Authorities[2].SHA256 = p.Authorities[0].SHA256 },
		func(p *NativePermit) { p.Authorities[2].Inode = p.Authorities[3].Inode },
		func(p *NativePermit) { p.Proposal.Archive = p.GuardLedger },
		func(p *NativePermit) { p.Proposal.Capture = p.Authorities[0] },
		func(p *NativePermit) { p.Proposal.CaptureKey = keys[1] },
		func(p *NativePermit) { p.Proposal.CaptureKey = [32]byte{1} },
		func(p *NativePermit) { p.GuardLedger = p.Proposal.Assignment.Generation.Root },
		func(p *NativePermit) { p.Proposal.Rendezvous = vethNode{} },
		func(p *NativePermit) { p.Proposal.Assignment.Until = time.Now().Add(-time.Minute).UTC() },
		func(p *NativePermit) { p.Proposal.Assignment.Transfer = vethOVSRef{} },
	} {
		p := g.Permit
		change(&p)
		if p.valid(keys) {
			t.Fatal("unsafe overlap or expiry accepted", i)
		}
	}
	wire, err := json.Marshal(g)
	check(t, err)
	var got NativeGrant
	if !nativeCanonical(wire, &got) || got != g {
		t.Fatal("non-canonical permit")
	}
	for _, bad := range [][]byte{nil, wire[:len(wire)-1], append(bytes.Clone(wire), ' '),
		append([]byte(`{"X":null,`), wire[1:]...), append([]byte(`{"Permit":null,`), wire[1:]...),
		make([]byte, operatorFrameLimit+1)} {
		if nativeCanonical(bad, &got) {
			t.Fatal("noncanonical input accepted")
		}
	}
}

func TestNativeLaunchDecisionSequence(t *testing.T) {
	g, k := nativeFixture(t)
	p := g.Permit
	a := p.approval(k)
	sup := p.Proposal.Supervisor
	child := sup
	child.Cred.Pid += 10
	child.Born++
	o := a.Assignment.Generation.Owner
	seal, err := sealActivation(o.Target.Intent)
	check(t, err)
	watch := rollbackWatch{rollbackPlan{seal, o.Target.Link, o.Epoch, [32]byte{90}, time.Now().Add(14 * time.Second).UTC()}, [32]byte{44}}
	newState := func(actor NativeAuthority) *nativeDecisionState {
		role := supervisorWithdraw
		if actor == NativeOwner {
			role = controllerInsert
		}
		return &nativeDecisionState{permit: p, actor: actor, session: labSession{
			assignment: a.Assignment, id: a.Round, role: role, pins: k,
		}, used: make(custodyNonces)}
	}
	turn := func(s *nativeDecisionState, action labAction, nonce byte, w rollbackWatch) labQuestion {
		pid := sup.Cred.Pid
		if s.actor == NativeOwner {
			pid = child.Cred.Pid
		}
		q := labQuestion{Role: s.session.role, PID: int(pid), Round: a.Round, Action: action, Nonce: [32]byte{nonce}, Watch: w}
		if action == labReview || action == labApprove {
			q.Review.Review = cycleReview{o.Target, watch.Plan.Approval}
		}
		if action == labApprove {
			q.Review.Child = int(child.Cred.Pid)
			q.Review.Epoch = o.Epoch
			q.Review.Challenge = [32]byte{91}
		}
		return q
	}
	approved := func(s *nativeDecisionState, q labQuestion) {
		t.Helper()
		peer := sup
		if s.actor == NativeOwner {
			peer = child
		}
		result, err := s.request(q, peer, child)
		check(t, err)
		if result.Authority != s.actor || result.Question != q || result.Verdict.Question != digest(q) ||
			!result.Verdict.Confirmed || result.SignatureInput() != result.Verdict.signed() {
			t.Fatal("wrong decision binding")
		}
		raw, e := json.Marshal(q)
		check(t, e)
		var decoded labQuestion
		if !nativeCanonical(raw, &decoded) || decoded != q {
			t.Fatal("question did not round-trip", len(raw))
		}
	}
	zero := rollbackWatch{}
	for _, actor := range []NativeAuthority{NativeGuardian, NativeOwner} {
		s := newState(actor)
		approved(s, turn(s, labAdmit, 1, zero))
		if actor == NativeOwner {
			approved(s, turn(s, labAcquire, 2, zero))
		}
		approved(s, turn(s, labWitness, 3, zero))
		approved(s, turn(s, labBind, 4, watch))
		approved(s, turn(s, labWitness, 5, watch))
		if actor == NativeOwner {
			approved(s, turn(s, labRelease, 6, watch))
			if _, err := s.request(turn(s, labAcquire, 7, zero), child, child); err == nil {
				t.Fatal("lease reacquired")
			}
		} else {
			approved(s, turn(s, labContain, 6, watch))
			// Supervisor's original withdrawal capability survives child loss.
			approved(s, turn(s, labWitness, 7, watch))
			if _, err := s.request(turn(s, labWitness, 7, watch), sup, child); err == nil {
				t.Fatal("nonce reused")
			}
		}
	}
	for _, item := range []struct {
		actor  NativeAuthority
		action labAction
	}{{NativeReviewer, labReview}, {NativeApprover, labApprove}} {
		s := newState(item.actor)
		approved(s, turn(s, item.action, 1, zero))
		if _, err := s.request(turn(s, item.action, 2, zero), sup, child); err == nil {
			t.Fatal("duplicate decision")
		}
	}
	for i, change := range []func(*labQuestion){
		func(q *labQuestion) { q.Role = controllerInsert },
		func(q *labQuestion) { q.PID++ },
		func(q *labQuestion) { q.Round[0]++ },
		func(q *labQuestion) { q.Nonce = [32]byte{} },
		func(q *labQuestion) { q.Watch = watch },
		func(q *labQuestion) { q.Review.Child++ },
		func(q *labQuestion) { q.Evidence[1] = 1 },
		func(q *labQuestion) { q.Action = labReview },
	} {
		s := newState(NativeApprover)
		q := turn(s, labApprove, 1, zero)
		change(&q)
		if _, err := s.request(q, sup, child); err == nil {
			t.Fatal("accepted unbound review", i)
		}
	}
	s := newState(NativeOwner)
	if _, err := s.request(turn(s, labWitness, 1, zero), child, child); err == nil {
		t.Fatal("witness before ownership")
	}
	s = newState(NativeGuardian)
	approved(s, turn(s, labAdmit, 1, zero))
	approved(s, turn(s, labBind, 2, watch))
	stale := watch
	stale.ID[0]++
	if _, err := s.request(turn(s, labWitness, 3, stale), sup, child); err == nil {
		t.Fatal("substituted watch")
	}
}

func TestNativeLaunchPrivateRecords(t *testing.T) {
	base := t.TempDir()
	check(t, os.Chmod(base, 0700))
	path := filepath.Join(base, "archive")
	check(t, os.Mkdir(path, 0700))
	d, err := (storage{dir: path, owner: uint32(os.Geteuid())}).lockDirectory()
	check(t, err)
	defer d.close()
	const name = "private.json"
	raw := bytes.Repeat([]byte{17}, 60000)
	check(t, d.nativeWrite(t.Context(), name, raw, nativeEvidenceLimit))
	got, pin, err := d.nativeRead(name, nativeEvidenceLimit)
	if err != nil || pin.Inode == 0 || !bytes.Equal(got, raw) {
		t.Fatal("archive not durable")
	}
	if d.nativeWrite(t.Context(), name, raw, nativeEvidenceLimit) == nil {
		t.Fatal("overwrote an attempt")
	}
	if _, _, err := d.nativeRead(name, 100); err == nil {
		t.Fatal("ignored size")
	}
	check(t, os.Link(filepath.Join(path, name), filepath.Join(path, "another")))
	if _, _, err := d.nativeRead(name, nativeEvidenceLimit); err == nil {
		t.Fatal("shared file accepted")
	}
	check(t, os.Symlink(name, filepath.Join(path, "alias")))
	if _, _, err := d.nativeRead("alias", nativeEvidenceLimit); err == nil {
		t.Fatal("symlink followed")
	}
	if d.nativeWrite(t.Context(), "../out", raw, nativeEvidenceLimit) == nil {
		t.Fatal("non-leaf accepted")
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if d.nativeWrite(canceled, "not-written", raw, nativeEvidenceLimit) == nil {
		t.Fatal("cancellation lost")
	}
	if _, err := os.Lstat(filepath.Join(path, "not-written")); !os.IsNotExist(err) {
		t.Fatal("wrote after cancellation")
	}
}

func TestNativeLaunchRealControllerPipes(t *testing.T) {
	f := newCycleLab(t)
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	held := -1
	cmd, p, err := startController(ctx, f.s, &held)
	check(t, err)
	if held >= 0 {
		defer syscall.Close(held)
	}
	defer func() { p.close(); check(t, cmd.Wait()) }()
	parent, child := int32(os.Getpid()), int32(cmd.Process.Pid)
	pid, ok := nativeChildID(parent)
	if held < 3 || !ok || pid != child || !nativePipes(parent, child) || nativePipes(child, parent) {
		t.Fatal("missing independent pidfd and two-pipe binding", held, pid, child, nativePipes(parent, child))
	}
}

func TestNativeLaunchNoTrustNoSideEffects(t *testing.T) {
	if nativeTrust != "" {
		t.Skip("test intended for the stock build")
	}
	g, _ := nativeFixture(t)
	t.Setenv("FNOS_OVS_KEYS", strings.Repeat("ab", 128))
	for _, args := range [][]string{nil, {controllerArg}, {"start"}, {"--keys", "unused"}} {
		if RunNativeOVSWorker(t.Context(), args) != ErrNoLabProvider {
			t.Fatal("ambient launch")
		}
	}
	if _, _, _, err := g.Verify(); err != ErrNoLabProvider {
		t.Fatal("fixture became authority")
	}
	if _, err := g.Permit.SignatureInput(NativeGuardian); err == nil {
		t.Fatal("signed with no pins")
	}
	var w vethOwnerWork
	if w.bindNativeOVS(NativeOwnerHost{}) == nil || w.offerOVS != nil {
		t.Fatal("owner bound without authority")
	}
	ready := func() error { t.Fatal("unapproved listener ready"); return nil }
	if ServeNativeReview(t.Context(), g, NativeOwner, nil, ready) == nil ||
		ServeNativeGuardian(t.Context(), g, nil, nil, nil, ready) == nil {
		t.Fatal("invalid service")
	}
	paths := map[string]bool{}
	for _, lane := range nativeLanes {
		for _, side := range []bool{false, true} {
			name := lane.path(g.Permit, side)
			if len(name) > 107 || !filepath.IsAbs(name) || paths[name] {
				t.Fatal("invalid lane", name)
			}
			paths[name] = true
		}
	}
}
func TestNativeLaunchPIDFD(t *testing.T) {
	if nativePIDInfo("pos:\t0\nPid:\t4312\nNSpid:\t4312\n") != 4312 {
		t.Fatal("valid pidfdinfo refused")
	}
	for _, bad := range []string{"Pid: 43\n", "Pid: 43\nNSpid: 43 2\n", "Pid: -1\nNSpid: -1\n", "Pid: 43\nPid: 43\nNSpid: 43\n", "Pid: 4\nNSpid: 5\n", "Pid: 1\nNSpid: 1\n"} {
		if nativePIDInfo(bad) != 0 {
			t.Fatal("unbound or ambiguous pidfd info")
		}
	}
}
