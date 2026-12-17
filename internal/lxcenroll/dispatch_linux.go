// Package lxcenroll is an opt-in root-side guard for one existing, networkless
// native guest. It is not a daemon, transport, installer or source of grants.
package lxcenroll

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"math/big"
	"os"
	"path/filepath"
	"time"

	"fnos-router/internal/lxclocal"
)

type Action string

const (
	Status Action = "status"
	Start  Action = "start"
	Stop   Action = "stop"
)

type State string

const (
	Running State = "running"
	Stopped State = "stopped"
)

var (
	ErrClosed = errors.New("本机未登记或独立授权、运行条件未核实")
	ErrHeld   = errors.New("本机操作结果未核实；保留现场，请管理员独立检查，禁止重试")
	ErrBusy   = errors.New("本机另有核对进行中")
)

// Gate belongs to the trusted root caller. Peer must reauthenticate the
// original connection AND admin session each time and return their fixed
// nonzero binding, or zero on failure. Confirm must obtain an explicit,
// independent operator signature over the exact UTF-8 prompt. It must not
// hold the signing key or sign automatically. Both honor cancellation.
type Gate interface {
	Peer(context.Context) [32]byte
	Confirm(ctx context.Context, prompt string) ([64]byte, error)
}

const home = "/var/lib/fnos-router-lxc/enrollment"

// Run is synchronous and has no selectable target, input file, command or
// force option. Only state and coarse errors may escape this boundary.
func Run(ctx context.Context, action Action, gate Gate) (State, error) {
	local := store{path: home, trusted: func() bool {
		return os.Getuid() == 0 && os.Geteuid() == 0 && os.Getgid() == 0 && os.Getegid() == 0 &&
			trustedParents(filepath.Dir(home))
	}}
	return controller{local, lxclocal.New(), time.Now}.run(ctx, action, gate)
}

type native interface {
	Snapshot(context.Context, lxclocal.Request) (lxclocal.Snapshot, error)
	CompareAndRunBefore(context.Context, lxclocal.Request, lxclocal.Snapshot, time.Time) (lxclocal.Status, error)
	Inspect(context.Context, string) (lxclocal.Evidence, error)
}

type controller struct {
	store  store
	client native
	now    func() time.Time
}

// This one root-owned canonical file pins both the guest and the dedicated
// operator key. The initial revision must be from the local native receipt.
type enrollment struct {
	Schema    string `json:"schema"`
	ID        string `json:"id"`
	Identity  string `json:"identity"`
	Revision  uint64 `json:"revision"`
	PublicKey string `json:"publicKey"`
}

type target struct {
	id       string
	identity [32]byte
	revision uint64
	tag      string
	key      ecdsa.PublicKey
}

func decode(s string, out []byte) bool {
	if len(s) != 2*len(out) {
		return false
	}
	_, err := hex.Decode(out, []byte(s))
	return err == nil && hex.EncodeToString(out) == s
}

func digest(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

func canonical(raw string, value any) bool {
	if json.Unmarshal([]byte(raw), value) != nil {
		return false
	}
	b, err := json.Marshal(value)
	return err == nil && string(b) == raw
}

func parse(pin, last string) (target, bool) {
	var p enrollment
	var id [16]byte
	var identity [32]byte
	var key [65]byte
	if !canonical(pin, &p) || p.Schema != "fnos-router/lxc-pin/v1" ||
		!decode(p.ID, id[:]) || id == [16]byte{} || !decode(p.Identity, identity[:]) ||
		identity == [32]byte{} || p.Revision < 2 || !decode(p.PublicKey, key[:]) {
		return target{}, false
	}
	// SEC1 uncompressed P-256, rejecting infinity, off-curve and compressed
	// keys. Go 1.24 does not yet have ecdsa.ParseUncompressedPublicKey.
	curve := elliptic.P256()
	x, y := elliptic.Unmarshal(curve, key[:])
	if x == nil {
		return target{}, false
	}
	t := target{p.ID, identity, p.Revision, digest(pin), ecdsa.PublicKey{Curve: curve, X: x, Y: y}}
	if last != "" {
		var r receipt
		var proof [32]byte
		if !canonical(last, &r) || r.Enrollment != t.tag || r.Revision <= t.revision ||
			!decode(r.Approval, proof[:]) || proof == [32]byte{} ||
			!((r.Action == Start && r.Revision%2 == 1) || (r.Action == Stop && r.Revision%2 == 0)) {
			return target{}, false
		}
		t.revision = r.Revision
	}
	return t, true
}

func state(rev uint64) State {
	if rev%2 == 0 {
		return Stopped
	}
	return Running
}

func (t target) matches(action Action, s lxclocal.Snapshot) bool {
	if s.Identity != t.identity || s.Revision != t.revision || s.PreparedIdentity != [32]byte{} {
		return false
	}
	if action == Status {
		return s.State == "bound"
	}
	return s.Revision < math.MaxUint64 && s.State == string(state(s.Revision)) &&
		(action == Start && s.State == "stopped" || action == Stop && s.State == "running")
}

// The random one-call challenge binds the retained opaque snapshot, deadline
// and authenticated session in memory. No IDs, revisions, paths or native
// evidence cross to the signer. Neither prompt nor signature is a job.
func (t target) prompt(a Action, until time.Time, nonce [32]byte) string {
	b, err := json.Marshal(struct {
		Schema     string `json:"schema"`
		Enrollment string `json:"enrollment"`
		Action     Action `json:"action"`
		Before     State  `json:"before"`
		After      State  `json:"after"`
		Nonce      string `json:"nonce"`
		Expires    int64  `json:"expiresUnixMs"`
	}{"fnos-router/lxc-confirm/v1", t.tag, a, state(t.revision), state(t.revision + 1),
		hex.EncodeToString(nonce[:]), until.UnixMilli()})
	if err != nil || nonce == [32]byte{} {
		return ""
	}
	return string(b)
}

func (t target) validSignature(prompt string, sig [64]byte) bool {
	sum := sha256.Sum256([]byte(prompt))
	return prompt != "" && ecdsa.Verify(&t.key, sum[:],
		new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:]))
}

func (t target) approve(ctx context.Context, gate Gate, a Action, until time.Time) (string, bool) {
	var nonce [32]byte
	rand.Read(nonce[:])
	prompt := t.prompt(a, until, nonce)
	if prompt == "" {
		return "", false
	}
	sig, err := gate.Confirm(ctx, prompt)
	if err != nil || ctx.Err() != nil || !t.validSignature(prompt, sig) {
		return "", false
	}
	return digest(prompt + string(sig[:])), true
}

type receipt struct {
	Enrollment string `json:"enrollment"`
	Action     Action `json:"action"`
	Revision   uint64 `json:"revision"`
	Approval   string `json:"approval"`
}

func (c controller) run(ctx context.Context, action Action, gate Gate) (State, error) {
	if ctx == nil || ctx.Err() != nil || gate == nil || action != Status && action != Start && action != Stop ||
		c.store.trusted == nil || !c.store.trusted() {
		return "", ErrClosed
	}
	// A signed request admits at most one command in the first minute.
	// Do not cancel a normal shutdown just because admission has expired.
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	started := c.now()
	until := started.Add(time.Minute - time.Duration(started.Nanosecond()%1e6))
	review, stopReview := context.WithDeadline(ctx, until)
	defer stopReview()
	peer := gate.Peer(review)
	if peer == [32]byte{} || review.Err() != nil {
		return "", ErrClosed
	}
	l, err := c.store.acquire()
	if err != nil {
		return "", err
	}
	defer l.dir.Close()
	t, ok := parse(l.pin.text, l.last.text)
	if !ok {
		return "", ErrClosed
	}

	// Keep the same locked enrollment and reauthenticate at each boundary.
	current := func(ctx context.Context) bool {
		return ctx.Err() == nil && gate.Peer(ctx) == peer && l.intact() && ctx.Err() == nil
	}
	prev := started
	fresh := func() bool {
		if !current(review) {
			return false
		}
		now := c.now()
		if now.Before(prev) || now.Round(0).Before(prev.Round(0)) ||
			!now.Before(until) || !now.Round(0).Before(until.Round(0)) {
			return false
		}
		prev = now
		return true
	}
	if !fresh() {
		return "", ErrClosed
	}
	op := lxclocal.Request{Action: string(action), ID: t.id}
	snap, err := c.client.Snapshot(review, op)
	if errors.Is(err, lxclocal.ErrPending) {
		return "", ErrHeld
	}
	if err != nil || !t.matches(action, snap) || !fresh() {
		return "", ErrClosed
	}

	next, failure := t.revision, ErrClosed
	if action != Status {
		proof, approved := t.approve(review, gate, action, until)
		if !approved || !fresh() {
			return "", ErrClosed
		}
		// Do not consume a slot for a visibly superseded review. The native
		// adapter still compares the original opaque value under its own locks.
		again, err := c.client.Snapshot(review, op)
		if errors.Is(err, lxclocal.ErrPending) {
			return "", ErrHeld
		}
		if err != nil || again != snap || !fresh() {
			return "", ErrClosed
		}
		next, failure = next+1, ErrHeld
		if !l.arm(receipt{t.tag, action, next, proof}) || !fresh() {
			return "", ErrHeld
		}
	}
	out, err := c.client.CompareAndRunBefore(ctx, op, snap, until)
	if errors.Is(err, lxclocal.ErrPending) {
		return "", ErrHeld
	}
	if err != nil || out.ID != t.id || out.Identity != t.identity || out.Revision != next ||
		out.State != string(state(next)) || !current(ctx) {
		return "", failure
	}
	if action != Status {
		seen, err := c.client.Inspect(ctx, t.id)
		if err != nil || seen.Status != out || !seen.NoNIC ||
			(action == Start && (seen.PID <= 1 || seen.InitGeneration == [32]byte{})) ||
			(action == Stop && (seen.PID != 0 || seen.InitGeneration != [32]byte{})) ||
			!current(ctx) || !l.finish() {
			return "", ErrHeld
		}
	}
	return state(next), nil
}
