// Package offlinerequest checks one proposal against a local operator's
// independently selected action and target. A match is not permission to run
// anything. There is no executor, transport or automatic consumer here.
package offlinerequest

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sync"
	"time"
)

const (
	MaxBytes = 128
	MaxAge   = time.Minute
)

var (
	ErrUnavailable = errors.New("本次离线核对不可用，请由本机管理员重新核查")
	ErrInvalid     = errors.New("不是本次核对的离线请求")
	ErrDeclined    = errors.New("未获得本机管理员对本次请求的明确确认")
)

type Action string

const (
	Prepared Action = "prepared" // native disk readback only, never a lifecycle dispatch
	Status   Action = "status"   // journal for Incus; independent local readback for native LXC
	Create   Action = "create"   // from an existing reservation, powered off
	Start    Action = "start"    // bound, offline only
	Stop     Action = "stop"     // normal shutdown only
)

func (a Action) valid() bool {
	return a == Prepared || a == Status || a == Create || a == Start || a == Stop
}

// Proposal is the entire v1 wire format. No IDs, paths, flags, observations,
// credentials or approvals travel with the request. A ticket is not a secret
// or a substitute for authenticating the sender.
func Proposal(ticket string, action Action) ([]byte, error) {
	var nonce [16]byte
	if !action.valid() || len(ticket) != 32 {
		return nil, ErrInvalid
	}
	if _, err := hex.Decode(nonce[:], []byte(ticket)); err != nil || nonce == [16]byte{} || hex.EncodeToString(nonce[:]) != ticket {
		return nil, ErrInvalid
	}
	return json.Marshal(struct {
		Schema string `json:"schema"`
		Ticket string `json:"ticket"`
		Action Action `json:"action"`
	}{"router-offline-request/v1", ticket, action})
}

// Snapshot is private to the local reviewer. The reader must verify ownership,
// policy, maintenance and pending state under the journal lock. Identity binds
// the reservation and UUID (if present). Revision must change on each relevant
// transition, including a return to the same state. Unknown means no snapshot.
type Snapshot struct {
	Identity  [32]byte `json:"-"`
	Revision  uint64   `json:"-"`
	State     string   `json:"-"`
	NoPending bool     `json:"-"`
	Unheld    bool     `json:"-"`
}

func (Snapshot) String() string     { return "offlinerequest.Snapshot{redacted}" }
func (s Snapshot) GoString() string { return s.String() }

func (s Snapshot) allows(a Action) bool {
	// A sealed disk has no instance, journal revision or maintenance flags.
	// Its exact local seal is the entire subject. Never substitute this
	// observation for an instance snapshot or manufacture a revision.
	if a == Prepared {
		return s.Identity != [32]byte{} && s == (Snapshot{Identity: s.Identity, State: "disk-verified"})
	}
	if !s.Unheld || !s.NoPending || s.Identity == [32]byte{} || s.Revision == 0 {
		return false
	}
	switch a {
	case Status:
		return s.State == "reserved" || s.State == "bound"
	case Create:
		return s.State == "create-checked" // reservation + successful CheckCreate
	case Start:
		return s.State == "stopped" // bound + settled
	case Stop:
		return s.State == "running" // bound + settled
	}
	return false
}

// Review and Decision never come from the panel. The authorized local
// operator must confirm the exact displayed item, not a standing yes/no.
type Review struct {
	Ticket string   `json:"-"`
	Action Action   `json:"-"`
	Target Snapshot `json:"-"`
}

func (Review) String() string     { return "offlinerequest.Review{redacted}" }
func (r Review) GoString() string { return r.String() }

type Decision struct {
	Item      Review `json:"-"`
	Confirmed bool   `json:"-"`
}

// Local provides a read-only, fresh check and a separate interactive
// confirmation. Neither may execute an action. Both must honor cancellation.
type Local struct {
	Read func(context.Context, Action) (Snapshot, error)
	Ask  func(context.Context, Review) (Decision, error)
}

// Slot is empty by default. Copies share one single-use slot. A process
// restart loses the ticket; there is intentionally no reload or replay API.
type Slot struct{ p *pending }

type pending struct {
	mu           sync.Mutex
	queued, used bool
	body         []byte
	item         Review
	local        Local
	now          func() time.Time
	operatorDone <-chan struct{}
	issued, last time.Time
}

// Check both clocks: monotonic elapsed time limits clock corrections, while
// wall time also catches observed rollback and expiry across a suspend.
func (p *pending) age(now time.Time) time.Duration {
	return max(now.Sub(p.issued), now.Round(0).Sub(p.issued.Round(0)))
}

func (p *pending) fresh() bool {
	select {
	case <-p.operatorDone:
		return false
	default:
	}
	now := p.now()
	if now.Before(p.last) || now.Round(0).Before(p.last.Round(0)) || p.age(now) >= MaxAge {
		return false
	}
	p.last = now
	return true
}

// Open is a local, operator-initiated step. It has no default reader, approver
// or implicit fallback. Cancel ctx to invalidate every copy of the slot.
// Only the random ticket may be given to the panel.
func Open(ctx context.Context, action Action, local Local) (Slot, string, error) {
	return open(ctx, action, local, time.Now)
}

func open(ctx context.Context, action Action, local Local, now func() time.Time) (Slot, string, error) {
	if !action.valid() || local.Read == nil || local.Ask == nil || ctx.Err() != nil {
		return Slot{}, "", ErrUnavailable
	}
	start := now()
	p := &pending{local: local, issued: start, last: start, now: now, operatorDone: ctx.Done()}
	ctx, cancel := context.WithTimeout(ctx, MaxAge)
	defer cancel()
	target, err := local.Read(ctx, action)
	if err != nil || ctx.Err() != nil || !target.allows(action) || !p.fresh() {
		return Slot{}, "", ErrUnavailable
	}
	var id [16]byte
	rand.Read(id[:])
	ticket := hex.EncodeToString(id[:])
	p.body, err = Proposal(ticket, action)
	if err != nil {
		return Slot{}, "", ErrUnavailable
	}
	p.item = Review{Ticket: ticket, Action: action, Target: target}
	return Slot{p}, ticket, nil
}

// Submit accepts the exact canonical proposal only. Comparing to the sole
// allowed bytes avoids JSON key aliasing, duplicates and trailing input.
// It never calls even the read-only local adapter.
func (s Slot) Submit(body []byte) error {
	p := s.p
	if p == nil {
		return ErrUnavailable
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.used || p.queued {
		return ErrUnavailable
	}
	if !p.fresh() {
		p.used = true
		return ErrUnavailable
	}
	if len(body) > MaxBytes || !bytes.Equal(p.body, body) {
		return ErrInvalid
	}
	p.queued = true
	return nil
}

// Validate is explicitly invoked at the local console. It consumes the slot
// before calling either adapter, even on cancellation or a failed review.
// A nil error means the comparison passed, NOT that an action ran or that a
// caller may reuse this result as a grant. Nothing is sent back to the panel.
func (s Slot) Validate(ctx context.Context) error {
	p := s.p
	if p == nil {
		return ErrUnavailable
	}
	p.mu.Lock()
	if p.used || !p.queued {
		p.mu.Unlock()
		return ErrUnavailable
	}
	p.used = true
	p.mu.Unlock()

	// Only this caller can now inspect the consumed slot. No lock is held
	// across callbacks, and re-entry cannot enqueue or prompt a second time.
	if ctx.Err() != nil || !p.fresh() {
		return ErrUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, MaxAge-p.age(p.last))
	defer cancel()
	same := func() bool {
		seen, err := p.local.Read(ctx, p.item.Action)
		return err == nil && ctx.Err() == nil && seen == p.item.Target && p.fresh()
	}
	if !same() {
		return ErrUnavailable
	}
	reply, err := p.local.Ask(ctx, p.item)
	if ctx.Err() != nil || !p.fresh() {
		return ErrUnavailable
	}
	if err != nil || !reply.Confirmed || reply.Item != p.item {
		return ErrDeclined
	}
	if !same() {
		return ErrUnavailable
	}
	return nil
}
