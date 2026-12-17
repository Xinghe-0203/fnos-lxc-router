package ovscontain

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"net/netip"
	"os"
	"slices"
	"syscall"
	"testing"
	"time"
)

// All device identities, approvals, frames and witness callbacks here are
// synthetic. A real temporary directory exercises the one-use ledger.
// Tests never create a network socket or modify a network namespace.
type probeModel struct {
	t                      *testing.T
	g                      probeGrant
	a                      probeAuthority
	gen, seq               uint32
	attached, permitted    bool
	calls, writes, samples int
	fault                  func(probeRequest, [][]byte) [][]byte
}

func probeExample() probePlan {
	from := time.Unix(1797400000, 123456789).UTC()
	link := sample()
	link.Until = from.Add(time.Minute)
	return probePlan{
		Link: link, Master: node{1, 95}, PeerDevice: node{1, 96}, Ledger: node{1, 97}, MasterIndex: 8,
		Withdrawn: [32]byte{10}, OwnerBinding: [32]byte{13}, Profile: [32]byte{11}, Topology: [32]byte{12}, Challenge: sha256.Sum256([]byte("isolated probe test")),
		Previous: [16]byte{42},
		Client:   probePeer{netip.MustParseAddr("10.77.88.15"), "02:00:11:22:33:44"},
		Guest:    probePeer{netip.MustParseAddr("10.77.88.2"), "02:00:11:22:33:45"},
		Gateway:  probePeer{netip.MustParseAddr("10.77.88.1"), "02:00:11:22:33:46"},
		Target:   netip.MustParseAddr("10.80.90.8"), Management: netip.MustParseAddr("10.42.42.42"),
		AccessVLAN: 77, ClientDNSPort: 55111, GuestDNSPort: 55112, ClientPort: 55113, TargetPort: 55114, PrefixBits: 24,
		NotBefore: from, Expires: from.Add(30 * time.Second),
	}
}

func probeFixture(t *testing.T) *probeModel {
	t.Helper()
	path, err := os.MkdirTemp(t.TempDir(), "probe-")
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	info, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	st := info.Sys().(*syscall.Stat_t)
	m := &probeModel{t: t, gen: 0x1fffe}
	p := probeExample()
	p.NotBefore = time.Now().UTC().Add(-time.Second)
	p.Expires = p.NotBefore.Add(30 * time.Second)
	p.Link.Until = p.NotBefore.Add(time.Minute)
	p.Ledger = node{uint64(st.Dev), st.Ino}
	m.a.ledger = custodyLedger{f, p.Ledger}
	m.g.Plan = p
	var signing [2]ed25519.PrivateKey
	for i := range signing {
		pub, k, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		signing[i] = k
		m.a.keys[i] = [32]byte(pub)
	}
	for i, k := range signing {
		d := p.input(m.a.keys, byte(i+1))
		m.g.Signatures[i] = [64]byte(ed25519.Sign(k, d[:]))
		clear(k)
	}
	m.a.measure = func(ctx context.Context, detached bool) (probePlan, error) {
		if detached == m.attached || ctx.Err() != nil {
			t.Fatal("wrong phase or expired context")
		}
		return p, nil
	}
	m.a.retain = func(ctx context.Context) (probePlan, error) {
		if !m.attached || ctx.Err() != nil {
			t.Fatal("wrong withdrawal phase")
		}
		return p, nil
	}
	m.a.attach = func(_ context.Context, objects probeObjects, gen uint32) error {
		if !objects.valid() || gen != m.gen {
			t.Fatal("missing prearm")
		}
		if m.attached || m.writes != 1 || m.permitted {
			t.Fatal("unguarded attach")
		}
		m.attached = true
		return nil
	}
	m.a.sample = func(ctx context.Context, d [32]byte) error {
		if !m.permitted || d != p.Challenge || !m.attached || ctx.Err() != nil {
			t.Fatal("unapproved sample")
		}
		m.samples++
		return nil
	}
	return m
}

func (m *probeModel) exchange(ctx context.Context, p probePlan, detached bool, q probeRequest) [][]byte {
	m.t.Helper()
	if p != m.g.Plan || detached == m.attached || ctx.Err() != nil || q.seq <= m.seq || len(p.encode(q)) == 0 {
		m.t.Fatal("invalid exchange")
	}
	m.calls++
	m.seq = q.end()
	got := m.reply(p, q)
	if m.fault != nil {
		return m.fault(q, got)
	}
	return got
}
func (m *probeModel) reply(p probePlan, q probeRequest) [][]byte {
	h := q.h
	wire := func(kind, flags uint16, fam byte, parts ...[]byte) []byte {
		b := message(kind, flags, q.end(), fam, parts...)
		native.PutUint32(b[12:], p.Link.Port)
		be.PutUint16(b[18:], uint16(m.gen))
		return b
	}
	done := message(3, 2, q.seq, 0)
	native.PutUint32(done[12:], p.Link.Port)
	tab, chain, set := p.table(), direction(h), probeSetName(h)
	handle := func(id uint16, n uint64) []byte { return attribute(id, be.AppendUint64(nil, n)) }
	switch q.op {
	case probeGeneration:
		return [][]byte{wire(0xa0f, 0, 0, number(1, m.gen), number(2, 33), name(3, "guardian"))}
	case probeHook:
		if m.writes == 0 {
			return [][]byte{done}
		}
		desc := append(name(1, tab), attribute(2, []byte{5})...)
		desc = append(desc, name(3, chain)...)
		info := append(number(2, 1), attribute(0x8001, desc)...)
		return [][]byte{message(0xc00, 2, q.seq, 5, number(1, h), number(2, 1<<31), attribute(0x8006, info)), done}
	case probeStage, probeAdmit, probeRetract:
		if m.writes >= 3 || q.op != probeStage+probeOp(m.writes) || q.gen != m.gen || (q.op == probeStage) == m.attached {
			m.t.Fatal("wrong write, replay or generation", q.op)
		}
		m.gen++
		m.writes++
		m.permitted = q.op == probeAdmit
		b := p.encode(q)
		ack := message(2, 0x100, q.end(), 0, b[len(b)-20:len(b)-4])
		native.PutUint32(ack[12:], p.Link.Port)
		return [][]byte{ack}
	case probeTable:
		return [][]byte{wire(0xa00, 0, 5, name(1, tab), number(3, 4), handle(4, 111), number(2, 6), number(7, p.Link.Port))}
	case probeChain:
		hook := bytes.Join([][]byte{number(1, h), number(2, 1<<31), attribute(4, name(1, p.Link.device())), name(3, p.Link.device())}, nil)
		return [][]byte{wire(0xa03, 0, 5, name(1, tab), name(3, chain), handle(2, 10+uint64(h)), attribute(4, hook), number(5, 0),
			name(7, "filter"), number(10, 1), number(6, 1))}
	case probeSet:
		size := uint32(0)
		if m.permitted {
			size = 8
		}
		return [][]byte{wire(0xa09, 0, 5, name(1, tab), name(2, set), handle(16, 20+uint64(h)), number(3, 16),
			number(4, 0), number(5, 64), handle(11, 3000), attribute(9, number(1, 8)), name(19, "nft_rhash"), number(20, size))}
	case probeRule:
		return [][]byte{wire(0xa06, 0x802, 5, name(1, tab), name(2, chain), handle(3, 30+uint64(h)), attribute(4, p.expressions(h, false))), done}
	case probeMembers:
		empty := wire(0xa0c, 2, 5, name(1, tab), name(2, set), attribute(3, nil))
		if !m.permitted {
			return [][]byte{empty, done}
		}
		var data []byte
		keys := p.keys(h)
		slices.Reverse(keys[:])
		for _, k := range keys {
			fields := append(attribute(1, attribute(1, k[:])), handle(5, 2900)...)
			data = append(data, attribute(1, fields)...)
		}
		return [][]byte{wire(0xa0c, 2, 5, name(1, tab), name(2, set), attribute(3, data)), empty, done}
	}
	m.t.Fatal("unknown op")
	return nil
}

func TestProbeGrantAndClosedCycle(t *testing.T) {
	m := probeFixture(t)
	got, err := runProbe(t.Context(), m.g, m.a, m.exchange)
	if err != nil || !got.Objects.valid() || got.Prearmed != 0x1ffff || got.Reclosed != 0x20001 ||
		got.Scope != m.g.Plan.digest() || m.permitted || m.writes != 3 || m.samples != 1 {
		t.Fatal("incomplete cycle", err, m.calls, m.writes)
	}
	before := m.calls
	m.attached = false
	got, err = runProbe(t.Context(), m.g, m.a, m.exchange)
	if err != errProbePending || got != (probeResult{}) || before != m.calls {
		t.Fatal("nonce replay")
	}
}

func TestProbeScopeRejects(t *testing.T) {
	for reason, edit := range map[string]func(*probePlan){
		"same interface":        func(p *probePlan) { p.Previous = p.Link.Attempt; p.Previous[8]++ },
		"empty previous prefix": func(p *probePlan) { p.Previous = [16]byte{9: 42} },
		"empty DNS tag":         func(p *probePlan) { p.Challenge = [32]byte{12: 43} },
		"empty UDP tag":         func(p *probePlan) { p.Challenge = [32]byte{47} },
		"neighbor segment":      func(p *probePlan) { p.PrefixBits = 25; p.Target = netip.MustParseAddr("10.77.88.212") },
		"neighbor management":   func(p *probePlan) { p.PrefixBits = 25; p.Management = netip.MustParseAddr("10.77.88.214") },
		"no prior withdrawal":   func(p *probePlan) { p.Withdrawn = [32]byte{} },
		"no topology":           func(p *probePlan) { p.Topology = p.Profile },
		"same mac":              func(p *probePlan) { p.Client.MAC = p.Guest.MAC },
		"broadcast":             func(p *probePlan) { p.PrefixBits = 28 },
		"off subnet":            func(p *probePlan) { p.PrefixBits = 29 },
		"external":              func(p *probePlan) { p.Target = netip.MustParseAddr("203.0.113.3") },
		"v6":                    func(p *probePlan) { p.Guest.IP = netip.MustParseAddr("fd00::1") },
		"target on lan":         func(p *probePlan) { p.Target = netip.MustParseAddr("10.77.88.90") },
		"target management":     func(p *probePlan) { p.Target = p.Management },
		"zero target":           func(p *probePlan) { p.Target = netip.Addr{} },
		"shared ledger":         func(p *probePlan) { p.Ledger = p.Master },
		"privileged port":       func(p *probePlan) { p.TargetPort = 53 },
		"shared port":           func(p *probePlan) { p.ClientPort = p.GuestDNSPort },
		"trunk":                 func(p *probePlan) { p.AccessVLAN = 4095 },
		"no margin":             func(p *probePlan) { p.Expires = p.Link.Until },
		"long":                  func(p *probePlan) { p.NotBefore = p.NotBefore.Add(-time.Minute) },
		"master":                func(p *probePlan) { p.MasterIndex = p.Link.Uplink },
	} {
		p := probeExample()
		edit(&p)
		if p.valid() || p.encode(probeRequest{probeAdmit, 1, 2, 0}) != nil {
			t.Fatal("accepted", reason)
		}
	}
	m := probeFixture(t)
	for i := 0; i < 6; i++ {
		g, a := m.g, m.a
		switch i {
		case 0:
			g.Signatures[0][0] ^= 1
		case 1:
			g.Signatures[1] = g.Signatures[0]
		case 2:
			a.keys[1] = a.keys[0]
		case 3:
			g.Plan.TargetPort++
		case 4:
			a.retain = nil
		case 5:
			a.ledger.identity.Inode++
		}
		if got, err := runProbe(t.Context(), g, a, m.exchange); err != errProbePending || got != (probeResult{}) || m.calls != 0 {
			t.Fatal("bad grant", i)
		}
	}
}

func TestProbeClosedOnCancellationAndReadLoss(t *testing.T) {
	for _, failure := range []string{"cancel", "sample", "owner-lost", "approval-lost", "ack", "revoke-ack", "swapped", "extra-generation", "rule", "assignment"} {
		t.Run(failure, func(t *testing.T) {
			m := probeFixture(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			sample := m.a.sample
			m.a.sample = func(ctx context.Context, d [32]byte) error {
				if err := sample(ctx, d); err != nil {
					return err
				}
				switch failure {
				case "cancel":
					cancel()
				case "sample":
					return errProbePending
				case "extra-generation":
					m.gen++
				}
				return nil
			}
			if failure == "owner-lost" {
				m.a.retain = func(context.Context) (probePlan, error) { return probePlan{}, errProbePending }
			}
			prev := m.a.measure
			m.a.measure = func(ctx context.Context, detached bool) (probePlan, error) {
				if failure == "approval-lost" && m.permitted || failure == "assignment" && m.attached {
					return probePlan{}, errProbePending
				}
				return prev(ctx, detached)
			}
			m.fault = func(q probeRequest, out [][]byte) [][]byte {
				if failure == "ack" && q.op == probeAdmit || failure == "revoke-ack" && q.op == probeRetract {
					return nil
				}
				if failure == "swapped" && m.samples == 1 && q.op == probeSet {
					parse(out[0][20:])[16][7]++
				}
				if failure == "rule" && m.attached && q.op == probeRule {
					parse(out[0][20:])[4][11] ^= 1
				}
				return out
			}
			got, err := runProbe(ctx, m.g, m.a, m.exchange)
			if got != (probeResult{}) || err != errProbePending {
				t.Fatal("unexpected proof")
			}
			want := 3
			switch failure {
			case "owner-lost", "swapped", "extra-generation":
				want = 2 // leave unknown state to kernel timeout + external fence
			case "assignment", "rule":
				want = 1
			}
			if m.writes != want || m.permitted != (want == 2) || (failure == "ack" && m.samples != 0) {
				t.Fatal("wrong cleanup count", m.writes)
			}
		})
	}
}

func TestProbeEveryInterruptedReplyFailsClosed(t *testing.T) {
	ref := probeFixture(t)
	if _, err := runProbe(t.Context(), ref.g, ref.a, ref.exchange); err != nil {
		t.Fatal(err)
	}
	for cut := 1; cut <= ref.calls; cut++ {
		m := probeFixture(t)
		m.fault = func(q probeRequest, out [][]byte) [][]byte {
			if cut == m.calls {
				return nil
			}
			return out
		}
		got, err := runProbe(t.Context(), m.g, m.a, m.exchange)
		if got != (probeResult{}) || err != errProbePending || m.writes > 3 || m.samples > 1 {
			t.Fatal("advanced after missing reply", cut)
		}
	}
	t.Logf("interrupted each of %d exchanges in a previously successful model cycle", ref.calls)
}

func TestProbeUAPI(t *testing.T) {
	p := probeExample()
	if !p.valid() {
		t.Fatal("bad test plan")
	}
	if native.Uint16([]byte{1, 0}) == 1 {
		h := sha256.New()
		for _, write := range []bool{true, false} {
			for dir := range uint32(2) {
				h.Write(p.expressions(dir, write))
			}
		}
		if got := hex.EncodeToString(h.Sum(nil)); got != "b8f43d399ac8cf78b8921e5a4746515feafc9526ff95d93f9d3f8cb5fb4f2150" {
			t.Fatal("UAPI mismatch testdata/probe_uapi.c", got)
		}
	}
	for _, op := range []probeOp{probeStage, probeAdmit, probeRetract} {
		q := probeRequest{op, 50, 456, 0}
		b := p.encode(q)
		want := []uint16{16, 0xa00, 0xa03, 0xa09, 0xa06, 0xa03, 0xa09, 0xa06, 17}
		if op == probeAdmit {
			want = []uint16{16, 0xa0c, 0xa0c, 17}
		}
		if op == probeRetract {
			want = []uint16{16, 0xa0e, 0xa0e, 17}
		}
		if len(b) > 8192 || bytes.Contains(b, []byte(p.Link.table())) {
			t.Fatal("wrong scope")
		}
		for i, typ := range want {
			if len(b) < 20 || native.Uint16(b[4:]) != typ || native.Uint32(b[8:]) != 50+uint32(i) {
				t.Fatal("batch framing", i)
			}
			size := int(native.Uint32(b))
			a := parse(b[20:size])
			switch typ {
			case 16:
				if !a.exact(1, 456) {
					t.Fatal("missing CAS")
				}
			case 0xa00:
				if !a.exact(2, 6) {
					t.Fatal("unowned")
				}
			case 0xa03:
				if !a.exact(5, 0) {
					t.Fatal("not DROP")
				}
			case 0xa09:
				if !a.exact(3, 16) || be.Uint64(a[11]) != 3000 || !a.exact(5, 64) {
					t.Fatal("unbounded set")
				}
			case 0xa0c, 0xa0e:
				var packed []byte
				for _, k := range p.keys(uint32(i - 1)) {
					packed = append(packed, attribute(0x8001, attribute(0x8001, attribute(1, k[:])))...)
				}
				if len(a) != 3 || !bytes.Equal(packed, a[0x8003]) {
					t.Fatal("member mismatch")
				}
			}
			b = b[size:]
		}
		if len(b) != 0 {
			t.Fatal("extra instruction")
		}
		for _, bad := range []probeRequest{{op, 0, 1, 0}, {op, math.MaxUint32, 1, 0}, {op, 1, 0, 0}, {op, 1, 1, 1}, {255, 1, 1, 0}} {
			if p.encode(bad) != nil {
				t.Fatal("bad batch", bad)
			}
		}
	}
}

func TestProbeMemberDrift(t *testing.T) {
	m := probeFixture(t)
	m.permitted = true
	q := probeRequest{probeMembers, 1, 0, 1}
	for i := 0; i < 7; i++ {
		v := m.reply(m.g.Plan, q)[:2]
		data := parse(v[0][20:])[3]
		size := int(native.Uint16(data))
		elem := parse(data[4:size])
		switch i {
		case 0:
			be.PutUint64(elem[5], 0)
		case 1:
			be.PutUint64(elem[5], 3001)
		case 2:
			copy(data[:size], data[size:size*2])
		case 3:
			parse(elem[1])[1][45] ^= 1
		case 4:
			native.PutUint16(data, 0)
		case 5:
			native.PutUint16(data[2:], 0x8001)
		case 6:
			v[1] = v[0]
		}
		if m.g.Plan.checkMembers(v, q, m.gen, true) {
			t.Fatal("accepted altered member", i)
		}
	}
}

func TestProbeFrameBoundary(t *testing.T) {
	a, b := message(0xa06, 0x802, 3, 5), message(3, 2, 3, 0)
	if out, ok := probeFrames(nil, append(a, b...), 3); !ok || len(out) != 2 {
		t.Fatal("combined dump")
	}
	for i, data := range [][]byte{a[:19], append(a, 0), append(b, a...), append(a, message(3, 2, 4, 0)...), bytes.Repeat(a, 4)} {
		if _, ok := probeFrames(nil, data, 3); ok {
			t.Fatal(fmt.Sprint("bad frame ", i))
		}
	}
}
