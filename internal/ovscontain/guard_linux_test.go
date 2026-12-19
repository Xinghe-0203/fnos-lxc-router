package ovscontain

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"math"
	"testing"
	"time"
)

func sample() plan {
	return plan{
		Epoch: [32]byte{1}, Generation: [32]byte{2}, Baseline: [32]byte{3}, Fence: [32]byte{4},
		Attempt: [16]byte{0xab, 0xcd, 0xef, 0x56, 0x34, 0x12}, Namespace: node{1, 10}, Device: node{2, 11}, Socket: node{3, 12},
		Port: 31415, Index: 7, Peer: 2, MTU: 1500, LocalBridge: 4, Uplink: 3, MAC: "02:00:ab:cd:ef:01", Until: time.Now().Add(time.Minute).UTC(),
	}
}

// No network namespace, socket, actual table or kernel state is used.
type model struct {
	t             *testing.T
	p             plan
	gen           uint32
	writes, calls int
	mutate        func(int, [][]byte) [][]byte
}

func fixture(t *testing.T) (*guard, *model) {
	m := &model{t: t, p: sample(), gen: 0x1ffff}
	g := &guard{want: m.p, measure: func(context.Context) (plan, error) { return m.p, nil },
		hold: func(ctx context.Context, p plan, first bool, use func(exchange) bool) bool {
			if p != m.p || first != (m.writes == 0) {
				t.Fatal("wrong held session")
			}
			return use(m.query)
		}}
	return g, m
}

func (m *model) query(b []byte, count int) [][]byte {
	m.calls++
	if !m.p.canonical(b, count, m.writes == 0) {
		m.t.Fatalf("noncanonical request at %d", m.calls)
	}
	replies := m.answer(b)
	if count != len(replies) {
		m.t.Fatalf("wrong reply count %d", m.calls)
	}
	if m.mutate != nil {
		return m.mutate(m.calls, replies)
	}
	return replies
}

func (m *model) answer(b []byte) [][]byte {
	seq := native.Uint32(b[8:])
	p := m.p
	a := parse(b[20:])
	one := func(kind uint16, fam byte, parts ...[]byte) [][]byte {
		reply := message(kind, 0, seq, fam, parts...)
		native.PutUint32(reply[12:], p.Port)
		be.PutUint16(reply[18:], uint16(m.gen))
		return [][]byte{reply}
	}
	switch native.Uint16(b[4:]) {
	case 0xa10:
		return one(0xa0f, 0, number(1, m.gen), number(2, 11), name(3, "guard"))
	case 0x10:
		if !bytes.Equal(p.create(seq, m.gen), b) || m.writes != 0 {
			m.t.Fatal("overwritten/unknown/retried batch")
		}
		m.writes++
		m.gen++
		ack := message(2, 0x100, seq+4, 0, b[len(b)-20:len(b)-4])
		native.PutUint32(ack[12:], p.Port)
		return [][]byte{ack}
	case 0xa01:
		return one(0xa00, 5, name(1, p.table()), number(3, 2), attribute(4, be.AppendUint64(nil, 900)), number(2, 6), number(7, p.Port))
	case 0xa04:
		var h uint32
		if string(a[3]) == "to_guest\x00" {
			h = 1
		}
		hook := bytes.Join([][]byte{number(1, h), number(2, 1<<31), attribute(4, name(1, p.device())), name(3, p.device())}, nil)
		return one(0xa03, 5, name(1, p.table()), name(3, direction(h)), attribute(2, be.AppendUint64(nil, 10+uint64(h))),
			attribute(4, hook), number(5, 0), name(7, "filter"), number(10, 1), number(6, 0))
	case 0xc00:
		done := message(3, 2, seq, 0)
		native.PutUint32(done[12:], p.Port)
		if m.writes == 0 {
			return [][]byte{done}
		}
		h := be.Uint32(a[1])
		desc := bytes.Join([][]byte{name(1, p.table()), name(3, direction(h)), attribute(2, []byte{5})}, nil)
		info := append(number(2, 1), attribute(0x8001, desc)...)
		r := message(0xc00, 2, seq, 5, name(5, "nf_tables"), name(4, "nft_do_chain_netdev"), number(1, h), number(2, 1<<31), attribute(0x8006, info))
		return [][]byte{r, done}
	default:
		m.t.Fatal("unexpected request")
	}
	return nil
}

func TestOneCommitThenReadOnly(t *testing.T) {
	g, m := fixture(t)
	for i := byte(1); i <= 4; i++ {
		q := [32]byte{i}
		read := g.observe
		if i == 1 {
			read = g.arm
		}
		got, err := read(t.Context(), q)
		want := observation{m.p, q, readback{0x20000, 900, [2]uint64{10, 11}}}
		if err != nil || got != want || m.writes != 1 || m.calls != 4+7*int(i) {
			t.Fatalf("observation %d: %v (%d calls, %d writes)", i, err, m.calls, m.writes)
		}
	}
}

func TestInterruptedOrAmbiguousNeverRetries(t *testing.T) {
	for cut := 1; cut <= 11; cut++ {
		for _, what := range []string{"absent", "duplicate", "truncated", "sequence", "flags", "port"} {
			t.Run(fmt.Sprint(cut, "/", what), func(t *testing.T) {
				g, m := fixture(t)
				m.mutate = func(call int, v [][]byte) [][]byte {
					if call != cut {
						return v
					}
					switch what {
					case "absent":
						return nil
					case "duplicate":
						return append(v, v[0])
					case "truncated":
						v[0] = v[0][:len(v[0])-1]
					case "sequence":
						v[0][8] ^= 1
					case "flags":
						v[0][6] ^= 0x10
					case "port":
						v[0][12] ^= 1
					}
					return v
				}
				rejectArm(t, g)
				reject(t, g, 2)
				if m.calls != cut || m.writes > 1 || (cut < 4) != (m.writes == 0) {
					t.Fatalf("advanced past failure: calls=%d writes=%d", m.calls, m.writes)
				}
			})
		}
	}
}

func rejectArm(t *testing.T, g *guard) {
	t.Helper()
	out, err := g.arm(t.Context(), [32]byte{1})
	if err != errUnwitnessed || out != (observation{}) {
		t.Fatal("unexpected arm evidence")
	}
}

func reject(t *testing.T, g *guard, nonce byte) {
	t.Helper()
	out, err := g.observe(t.Context(), [32]byte{nonce})
	if err != errUnwitnessed || out != (observation{}) {
		t.Fatal("unexpected evidence")
	}
}

func TestWrongPolicyOrWrongLiveHook(t *testing.T) {
	for _, tc := range []struct {
		name   string
		at     int
		change func([][]byte)
	}{
		{"no-genid", 1, func(v [][]byte) { clear(v[0][18:20]); clear(parse(v[0][20:])[1]) }},
		{"old-hook", 2, func(v [][]byte) { native.PutUint16(v[0][4:], getHook) }},
		{"failed-commit", 4, func(v [][]byte) { v[0][16] = 1 }},
		{"other-commit", 4, func(v [][]byte) { v[0][24] ^= 1 }},
		{"new-generation", 5, func(v [][]byte) { v[0][18] ^= 1 }},
		{"owner-closed", 6, func(v [][]byte) { be.PutUint32(parse(v[0][20:])[2], 4) }},
		{"not-persistent", 6, func(v [][]byte) { be.PutUint32(parse(v[0][20:])[2], 2) }},
		{"dormant", 6, func(v [][]byte) { be.PutUint32(parse(v[0][20:])[2], 7) }},
		{"other-owner", 6, func(v [][]byte) { parse(v[0][20:])[7][0] ^= 1 }},
		{"extra-object", 6, func(v [][]byte) { be.PutUint32(parse(v[0][20:])[3], 3) }},
		{"ingress-accept", 7, func(v [][]byte) { be.PutUint32(parse(v[0][20:])[5], 1) }},
		{"egress-accept", 8, func(v [][]byte) { be.PutUint32(parse(v[0][20:])[5], 1) }},
		{"rule-present", 7, func(v [][]byte) { be.PutUint32(parse(v[0][20:])[6], 1) }},
		{"offload", 8, func(v [][]byte) { be.PutUint32(parse(v[0][20:])[10], 3) }},
		{"priority", 7, func(v [][]byte) { clear(parse(parse(v[0][20:])[4])[2]) }},
		{"wrong-device", 8, func(v [][]byte) { parse(parse(v[0][20:])[4])[3][1] ^= 1 }},
		{"device-prefix", 8, func(v [][]byte) { native.PutUint16(parse(parse(v[0][20:])[4])[4][2:], 2) }},
		{"same-handle", 8, func(v [][]byte) { be.PutUint64(parse(v[0][20:])[2], 10) }},
		{"other-hook-family", 9, func(v [][]byte) { parse(parse(parse(v[0][20:])[0x8006])[0x8001])[2][0] = 1 }},
		{"other-table", 10, func(v [][]byte) { parse(parse(parse(v[0][20:])[0x8006])[0x8001])[1][0] ^= 1 }},
		{"wrong-direction", 10, func(v [][]byte) { clear(parse(v[0][20:])[1]) }},
		{"bpf-not-nft", 9, func(v [][]byte) { be.PutUint32(parse(parse(v[0][20:])[0x8006])[2], 2) }},
		{"incomplete-dump", 10, func(v [][]byte) { v[1][6] |= 0x10 }},
		{"final-gen-drift", 11, func(v [][]byte) { parse(v[0][20:])[1][0] ^= 1 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g, m := fixture(t)
			m.mutate = func(call int, v [][]byte) [][]byte {
				if call == tc.at {
					tc.change(v)
				}
				return v
			}
			rejectArm(t, g)
			reject(t, g, 2)
			if m.calls != tc.at {
				t.Fatal("continued after inconsistent readback")
			}
		})
	}
}

func TestFenceLossAndBoundIdentities(t *testing.T) {
	for _, when := range []int{0, 3, 4, 11, 12, 18} {
		t.Run(fmt.Sprint(when), func(t *testing.T) {
			g, m := fixture(t)
			g.measure = func(context.Context) (plan, error) {
				got := m.p
				if m.calls >= when {
					got.Baseline[0]++
				}
				return got, nil
			}
			if when > 11 {
				if _, err := g.arm(t.Context(), [32]byte{1}); err != nil {
					t.Fatal(err)
				}
			} else {
				rejectArm(t, g)
			}
			reject(t, g, 2)
			reject(t, g, 3)
			if m.writes > 1 || (when < 4) != (m.writes == 0) {
				t.Fatal("mutation after loss")
			}
		})
	}
	for _, cause := range []string{"generation", "reuse", "stale-handle", "epoch", "device", "peer", "socket", "expiry", "fence"} {
		t.Run(cause, func(t *testing.T) {
			g, m := fixture(t)
			if _, err := g.arm(t.Context(), [32]byte{1}); err != nil {
				t.Fatal(err)
			}
			q := byte(2)
			switch cause {
			case "reuse":
				q = 1
			case "generation":
				m.gen += 1 << 16
			case "stale-handle":
				m.mutate = func(n int, b [][]byte) [][]byte {
					if n == 13 {
						parse(b[0][20:])[4][0] ^= 1
					}
					return b
				}
			case "epoch":
				m.p.Epoch[1]++
			case "device":
				m.p.Device.Inode++
			case "peer":
				m.p.Peer++
			case "socket":
				m.p.Socket.Device++
			case "expiry":
				g.deadline = time.Now().Add(-time.Second)
			case "fence":
				m.p.Fence[0]++
			}
			reject(t, g, q)
			reject(t, g, 3)
			if m.writes != 1 {
				t.Fatal("reinstall")
			}
		})
	}
}

func TestCanonicalBatch(t *testing.T) {
	p := sample()
	p.Until = time.Date(2026, 12, 16, 7, 0, 0, 0, time.UTC)
	b := p.create(7, 0x10203040)
	if len(b) == 0 || p.device() != "frabcdef563412" || !p.canonical(b, 1, true) || p.canonical(b, 1, false) {
		t.Fatal("bad scope")
	}
	if native.Uint16([]byte{1, 0}) == 1 {
		// Independently encoded from Linux headers by testdata/batch_uapi.c.
		if len(b) != 508 || fmt.Sprintf("%x", sha256.Sum256(b)) != "746f618153421485733d28b6165143665d8f0c0a5b701cf3f4d22b7784595b42" {
			t.Fatal("UAPI batch drift")
		}
	}
	for i := range b {
		// Generation is a runtime CAS parameter. The rest of the
		// transaction must match a complete local reconstruction.
		if i >= 24 && i < 28 {
			continue
		}
		b[i] ^= 1
		if p.canonical(b, 1, true) {
			t.Fatalf("unexpected mutation at %d", i)
		}
		b[i] ^= 1
	}
	if p.create(1, 0) != nil || p.create(0, 2) != nil || p.create(math.MaxUint32-2, 3) != nil || p.create(1, math.MaxUint32) != nil {
		t.Fatal("invalid counters")
	}
}

func TestNoProductionAuthority(t *testing.T) {
	for _, cause := range []string{"nil", "alias", "stale", "uplink", "local", "socket", "no-fence", "no-measure", "expired", "long", "mac", "unbound"} {
		t.Run(cause, func(t *testing.T) {
			g, m := fixture(t)
			switch cause {
			case "nil":
				g = nil
			case "alias":
				g.want.Device = g.want.Namespace
			case "stale":
				g.want.Epoch = g.want.Fence
			case "uplink":
				g.want.Index = g.want.Uplink
			case "local":
				g.want.Index = g.want.LocalBridge
			case "socket":
				g.want.Port = 0
			case "no-fence":
				g.want.Fence = [32]byte{}
			case "no-measure":
				g.measure = nil
			case "expired":
				g.want.Until = time.Now().UTC()
			case "long":
				g.want.Until = time.Now().Add(time.Hour).UTC()
			case "mac":
				g.want.MAC = "ff:ff:ff:ff:ff:ff"
			case "unbound":
				g.hold = (pins{}).session
			}
			rejectArm(t, g)
			if m.calls != 0 {
				t.Fatal("touched wire")
			}
		})
	}
}

func TestConcurrentGuardAndCancellation(t *testing.T) {
	g, m := fixture(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	started, release, finished := make(chan struct{}), make(chan struct{}), make(chan bool, 1)
	m.mutate = func(call int, v [][]byte) [][]byte {
		if call == 4 {
			close(started)
			<-release
		}
		return v
	}
	go func() {
		got, err := g.arm(ctx, [32]byte{1})
		finished <- err == errUnwitnessed && got == (observation{})
	}()
	<-started
	reject(t, g, 2)
	cancel()
	close(release)
	if !<-finished {
		t.Fatal("lost controller yielded evidence")
	}
	reject(t, g, 3)
	if m.writes != 1 || m.calls != 4 {
		t.Fatalf("unexpected dispatch: %d/%d", m.writes, m.calls)
	}
}

func TestObservationCannotInstallAndArmIsSingleUse(t *testing.T) {
	g, m := fixture(t)
	reject(t, g, 2)
	rejectArm(t, g)
	if m.calls != 0 {
		t.Fatal("witness initialized guard")
	}
	g, m = fixture(t)
	if _, err := g.arm(t.Context(), [32]byte{1}); err != nil {
		t.Fatal(err)
	}
	if o, err := g.arm(t.Context(), [32]byte{2}); err != errUnwitnessed || o != (observation{}) {
		t.Fatal("duplicate arm")
	}
	reject(t, g, 3)
	if m.calls != 11 || m.writes != 1 {
		t.Fatal("second dispatch")
	}
}

func TestMalformedAttributesAndTruncatedFrames(t *testing.T) {
	p := sample()
	b := p.create(7, 9)
	for i := 0; i < len(b); i++ {
		v := b[:i]
		if p.canonical(v, 1, true) || p.checkChain(v, 7, 9, 0) != 0 || p.checkTable(v, 7, 9) != 0 || p.checkHook(v, 7, 0) || committed(v, 7, p.Port) || generation(v, 7, p.Port) != 0 {
			t.Fatalf("prefix %d", i)
		}
	}
	a := name(1, "test")
	dup := append(bytes.Clone(a), a...)
	a[len(a)-1] = 1
	for _, v := range [][]byte{a, dup, {4}, {0, 0, 1, 0}, {4, 0, 0, 0}, {255, 255, 1, 1}} {
		if parse(v) != nil {
			t.Fatal("invalid attribute")
		}
	}
}
