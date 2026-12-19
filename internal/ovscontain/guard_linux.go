// Package ovscontain implements a bidirectional DROP guard and its
// narrowly scoped custody response. It does not grant permission for
// attachment or forwarding. There is no deployment or listener here.
package ovscontain

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"net"
	"runtime"
	"slices"
	"sync"
	"syscall"
	"time"
)

var errUnwitnessed = errors.New("未核实同代次双向阻断；保留外部隔离及待核查状态，禁止重发或接桥")

type node struct{ Device, Inode uint64 }

// Populated ONLY from independently held local custody and approval, not a
// query, panel, journal import or helper reply. Fence binds the long-lived
// external guard (see README). Baseline covers the separate management
// path, original routes, DNS, unmodified bridge devices and their identities.
type plan struct {
	Epoch, Generation, Baseline, Fence    [32]byte
	Attempt                               [16]byte
	Namespace, Device, Socket             node
	Port                                  uint32
	Index, Peer, MTU, LocalBridge, Uplink int
	MAC                                   string
	Until                                 time.Time
}

func (p plan) valid() bool {
	ids := [][32]byte{p.Epoch, p.Generation, p.Baseline, p.Fence}
	for i, id := range ids {
		if id == [32]byte{} || slices.Contains(ids[:i], id) {
			return false
		}
	}
	nodes := []node{p.Namespace, p.Device, p.Socket}
	for i, n := range nodes {
		if n.Device == 0 || n.Inode == 0 || slices.Contains(nodes[:i], n) {
			return false
		}
	}
	hw, err := net.ParseMAC(p.MAC)
	return err == nil && len(hw) == 6 && hw.String() == p.MAC && hw[0]&3 == 2 &&
		p.Attempt != [16]byte{} && p.Port != 0 && p.Index > 1 && p.Index <= math.MaxInt32 &&
		p.Peer > 1 && p.Peer <= math.MaxInt32 && p.LocalBridge > 1 && p.LocalBridge <= math.MaxInt32 &&
		p.Uplink > 1 && p.Uplink <= math.MaxInt32 && p.LocalBridge != p.Index && p.Uplink != p.Index &&
		p.Uplink != p.LocalBridge && p.MTU >= 1280 && p.MTU <= 65535 &&
		!p.Until.IsZero() && p.Until == p.Until.UTC() && p.Until.Year() >= 1970 && p.Until.Year() <= 9999
}

func (p plan) device() string { return "fr" + hex.EncodeToString(p.Attempt[:6]) }

func (p plan) table() string {
	b, _ := json.Marshal(p) // valid plans contain only fixed-size scalars, canonical MAC and a UTC time
	h := sha256.Sum256(append([]byte("fnos-netdev-guard/v1\x00"), b...))
	return "fnr_fence_" + hex.EncodeToString(h[:])
}

type readback struct {
	Generation uint32 // kernel ruleset generation, not the custody generation
	Table      uint64
	Chains     [2]uint64
}

// This is a point observation for the guardian, NOT an authorization,
// signature, no-packet assertion, or labVerdict.
type observation struct {
	Plan      plan
	Challenge [32]byte
	Readback  readback
}

// The dedicated socket is not created or delegated by this package.
// All wire calls are synchronous and must finish within the context.
type exchange func(request []byte, count int) [][]byte
type session func(context.Context, plan, bool, func(exchange) bool) bool

type guard struct {
	want plan
	// Independent guardian remeasures the management baseline, external
	// fence, both endpoints and custody generation under the exclusive
	// lock. Absence or loss of that authority poisons this guard.
	measure func(context.Context) (plan, error)
	hold    session

	mu         sync.Mutex
	used, live bool
	deadline   time.Time // monotonic upper bound; expiry NEVER removes DROP
	seq        uint32
	seen       map[[32]byte]struct{}
	bound      readback
	issuer     *custodyAuthority // at most one independently provisioned round; never rebound
}

func (g *guard) next(n uint32) uint32 {
	if g.seq == 0 || g.seq > math.MaxUint32-n {
		return 0
	}
	s := g.seq
	g.seq += n
	return s
}

func (g *guard) stable(ctx context.Context) bool {
	if ctx.Err() != nil || g.measure == nil {
		return false
	}
	got, err := g.measure(ctx)
	return err == nil && got == g.want && ctx.Err() == nil && time.Now().Before(g.deadline) && time.Now().Before(g.want.Until)
}

func (g *guard) generation(x exchange) uint32 {
	seq := g.next(1)
	if seq == 0 {
		return 0
	}
	b := x(message(getGen, request, seq, 0), 1)
	if len(b) != 1 {
		return 0
	}
	return generation(b[0], seq, g.want.Port)
}

func (g *guard) hooks(x exchange, present bool) bool {
	for h := range uint32(2) {
		seq := g.next(1)
		if seq == 0 {
			return false
		}
		count := 1
		if present {
			count++
		}
		b := x(message(getHook, dump, seq, nfNetdev, number(hookNumber, h), name(hookDevice, g.want.device())), count)
		if len(b) != count || (present && !g.want.checkHook(b[0], seq, h)) {
			return false
		}
		end := b[count-1]
		if !envelope(end, syscall.NLMSG_DONE, multi, seq, g.want.Port) || len(end) != 20 || native.Uint32(end[16:]) != 0 {
			return false
		}
	}
	return true
}

func (g *guard) inspect(x exchange, gen uint32) (readback, bool) {
	var none readback
	p := g.want
	if gen == 0 || g.generation(x) != gen {
		return none, false
	}
	seq := g.next(3)
	if seq == 0 {
		return none, false
	}
	table := p.table()
	a := x(message(getTable, request, seq, nfNetdev, name(tabName, table)), 1)
	if len(a) != 1 {
		return none, false
	}
	r := readback{Generation: gen, Table: p.checkTable(a[0], seq, gen)}
	if r.Table == 0 {
		return none, false
	}
	for h := range uint32(2) {
		s := seq + h + 1
		b := x(message(getChain, request, s, nfNetdev, name(chainTable, table), name(chainName, direction(h))), 1)
		if len(b) != 1 {
			return none, false
		}
		r.Chains[h] = p.checkChain(b[0], s, gen, h)
		if r.Chains[h] == 0 {
			return none, false
		}
	}
	if r.Chains[0] == r.Chains[1] || !g.hooks(x, true) || g.generation(x) != gen {
		return none, false
	}
	return r, true
}

// Only arm may create the fixed policy. It requires a dedicated guardian
// challenge independent of any operator query. Missing ACK means UNKNOWN,
// not safe-to-retry. No witness request can implicitly initialize the guard.
func (g *guard) arm(ctx context.Context, challenge [32]byte) (observation, error) {
	return g.run(ctx, challenge, true)
}

// A GET-only check for a fresh, independently authenticated request.
func (g *guard) observe(ctx context.Context, challenge [32]byte) (observation, error) {
	return g.run(ctx, challenge, false)
}

func (g *guard) run(parent context.Context, challenge [32]byte, install bool) (observation, error) {
	var none observation
	if g == nil || !g.mu.TryLock() {
		return none, errUnwitnessed
	}
	defer g.mu.Unlock()
	return g.runLocked(parent, challenge, install)
}

// Also used by the independent guardian so no other observation can
// interleave between its GET-only check and its custody decision.
func (g *guard) runLocked(parent context.Context, challenge [32]byte, install bool) (observation, error) {
	var none observation
	first := !g.used
	wasLive := g.live
	g.used, g.live = true, false
	if parent == nil || parent.Err() != nil || challenge == [32]byte{} || !g.want.valid() ||
		g.hold == nil || g.measure == nil || install != first || (!first && !wasLive) {
		return none, errUnwitnessed
	}
	if _, repeated := g.seen[challenge]; repeated || len(g.seen) >= 4096 {
		return none, errUnwitnessed
	}
	if first {
		g.seen = make(map[[32]byte]struct{})
		now := time.Now()
		left := g.want.Until.Sub(now)
		var b [4]byte
		if left <= 0 || left > 2*time.Minute {
			return none, errUnwitnessed
		}
		if _, err := rand.Read(b[:]); err != nil {
			return none, errUnwitnessed
		}
		g.seq = 1 + (native.Uint32(b[:]) & 0x7fffffff)
		g.deadline = now.Add(left)
	}
	g.seen[challenge] = struct{}{}
	ctx, cancel := context.WithDeadline(parent, minTime(g.deadline, time.Now().Add(2*time.Second)))
	defer cancel()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if !g.stable(ctx) {
		return none, errUnwitnessed
	}
	var current readback
	invoked, matched := false, false
	ok := g.hold(ctx, g.want, first, func(x exchange) bool {
		if invoked || x == nil || !g.stable(ctx) {
			return false
		}
		invoked = true
		gen := g.bound.Generation
		if first {
			gen = g.generation(x)
			if gen == 0 || gen == math.MaxUint32 || !g.hooks(x, false) || !g.stable(ctx) {
				return false
			}
			s := g.next(5)
			batch := g.want.create(s, gen)
			if len(batch) == 0 || ctx.Err() != nil {
				return false
			}
			answer := x(batch, 1)
			if len(answer) != 1 || !committed(answer[0], s+4, g.want.Port) || !g.stable(ctx) {
				return false
			}
			gen++
		}
		var valid bool
		current, valid = g.inspect(x, gen)
		matched = valid && (first || current == g.bound) && g.stable(ctx)
		return matched
	})
	if !ok || !invoked || !matched || current.Table == 0 || !g.stable(ctx) {
		return none, errUnwitnessed
	}
	g.live, g.bound = true, current
	return observation{g.want, challenge, current}, nil
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}
