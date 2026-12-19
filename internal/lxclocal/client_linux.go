// Package lxclocal is a local administrator's native LXC adapter. It neither
// grants authorization nor consumes panel requests. An administrator must
// select the exact operation locally and consent before CompareAndRun.
package lxclocal

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const base = "/var/lib/fnos-router-lxc"

var (
	ErrUnavailable = errors.New("LXC 本机运行条件未核实")
	ErrInvalid     = errors.New("无效的 LXC 本机操作")
	ErrOwnership   = errors.New("受管实例或映射身份未核实")
	ErrBusy        = errors.New("本机操作正在进行")
	ErrChanged     = errors.New("本机核对结果已变化")
	ErrPending     = errors.New("上次操作结果未核实，请保留现场并由本机管理员检查，禁止重试")
	ErrState       = errors.New("实例不在指定的稳定状态")
)

type Mapping struct{ UIDBase, GIDBase uint32 }

func (m Mapping) valid() bool {
	return m.UIDBase >= 65536 && m.UIDBase <= math.MaxUint32-65536 &&
		m.GIDBase >= 65536 && m.GIDBase <= math.MaxUint32-65536
}

type Request struct {
	Action, ID, RootfsSHA256 string
	Mapping                  Mapping
}

func (r Request) valid() bool {
	if !validHex(r.ID, 32) {
		return false
	}
	switch r.Action {
	case "create":
		return validHex(r.RootfsSHA256, 64) && r.Mapping.valid()
	case "start", "stop", "status":
		return r.Mapping == (Mapping{}) && r.RootfsSHA256 == ""
	}
	return false
}

type Snapshot struct {
	Identity [32]byte
	Revision uint64
	State    string
	// Local-only disk receipt, never an instance ID or a ticket. Create
	// requires an independent operator comparison; all other actions omit it.
	PreparedIdentity [32]byte `json:"-"`
	binding          [32]byte // also binds the exact verb, local inputs and observed state
}
type Status struct {
	ID, State string
	Identity  [32]byte
	Revision  uint64
}

// Evidence is local-only. No process IDs or source identities belong on the panel.
type Evidence struct {
	Status
	RootfsSHA256 string
	PID          int
	NoNIC        bool
	Mapping      Mapping
	// InitGeneration is the boot- and start-bound token verified against
	// both live observations and the stored record under the control lock.
	// It is zero when stopped and must not be serialized or shown directly.
	InitGeneration [32]byte `json:"-"`
}

// Client has no caller-selectable paths, executables or configuration fragments.
// A zero-value Client is disabled.
type Client struct {
	root  string
	owner uint32
	host  host
}

func New() *Client { return &Client{root: base, host: systemHost{}} }

func NewID() string {
	var b [16]byte
	for b == [16]byte{} {
		rand.Read(b[:])
	}
	return hex.EncodeToString(b[:])
}

func validHex(s string, n int) bool {
	if len(s) != n || s == strings.Repeat("0", n) {
		return false
	}
	b, err := hex.DecodeString(s)
	return err == nil && hex.EncodeToString(b) == s
}

func hash(v any) [32]byte {
	// All callers use bounded structs of string, integer and fixed-size fields.
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return sha256.Sum256(b)
}

type inode struct{ Dev, Ino uint64 }
type seal struct {
	Version           uint32
	Nonce, Source     string
	Mapping           Mapping
	Root, GuestParent inode
	Tree              [32]byte
}
type record struct {
	ID                string
	Source            seal
	Revision          uint64
	Directory, Config inode
	Running           [32]byte
}

func (r record) identity() [32]byte {
	return hash(struct {
		Domain, ID string
		Seal       seal
	}{"fnos-lxc-local/v1", r.ID, r.Source})
}
func (r record) state() string {
	if r.Running != [32]byte{} {
		return "running"
	}
	return "stopped"
}

type checked struct {
	snap       Snapshot
	rec        record
	pid        int
	recordNode inode
}

// The reviewed record must still be the same file, not merely a look-alike.
// A create has no record until the local transaction commits.
func (c *Client) sameRecord(r record, expected inode) bool {
	path := c.meta(r.ID, ".json")
	if expected == (inode{}) {
		return r.Revision == 1 && absent(path)
	}
	var saved record
	key, err := c.pinnedJSON(path, &saved)
	return err == nil && key == expected && saved == r
}

func (s checked) status() Status {
	return Status{s.rec.ID, s.rec.state(), s.rec.identity(), s.rec.Revision}
}

func (c *Client) dir(id string) string       { return filepath.Join(c.root, "instances", id) }
func (c *Client) prep(digest string) string  { return filepath.Join(c.root, "prepared", digest) }
func (c *Client) meta(id, ext string) string { return filepath.Join(c.root, "records", id+ext) }

// Snapshot never mutates the store. Keep this exact value (not a reconstructed
// copy of the exported fields) throughout the separate local review.
func (c *Client) Snapshot(ctx context.Context, op Request) (Snapshot, error) {
	var out Snapshot
	err := c.withCheckedAction(ctx, op, func(_ context.Context, s checked, _ func() bool) error {
		out = s.snap
		return nil
	})
	if err != nil {
		return Snapshot{}, err
	}
	return out, nil
}

// Inspect takes two independent state observations under the same lock and
// matches the stored, immutable identity; it cannot adopt a foreign guest.
func (c *Client) Inspect(ctx context.Context, id string) (Evidence, error) {
	var out Evidence
	err := c.withCheckedAction(ctx, Request{Action: "status", ID: id}, func(_ context.Context, s checked, _ func() bool) error {
		out = Evidence{
			Status: s.status(), RootfsSHA256: s.rec.Source.Source, PID: s.pid,
			NoNIC: true, Mapping: s.rec.Source.Mapping, InitGeneration: s.rec.Running,
		}
		return nil
	})
	if err != nil {
		return Evidence{}, err
	}
	return out, nil
}

// CompareAndRun is a compare-and-execute boundary, NOT an authentication
// service. Every unsuccessful or ambiguous mutation leaves a durable barrier.
// It never retries, force-stops, adopts, starts after create or configures a NIC.
func (c *Client) CompareAndRun(ctx context.Context, op Request, expected Snapshot) (Status, error) {
	return c.CompareAndRunBefore(ctx, op, expected, time.Now().Add(time.Minute))
}

// CompareAndRunBefore bounds admission, not the duration of an already issued
// command. Carry a monotonic deadline from the original local review. A jump in
// wall time cannot extend it. The independent parent context still governs
// execution, commit and readback, including the guest's normal shutdown.
func (c *Client) CompareAndRunBefore(ctx context.Context, op Request, expected Snapshot, validUntil time.Time) (Status, error) {
	if !admissionOpen(validUntil) {
		return Status{}, ErrChanged
	}
	var out Status
	err := c.withCheckedAction(ctx, op, func(ctx context.Context, s checked, clear func() bool) error {
		if expected != s.snap || !admissionOpen(validUntil) {
			return ErrChanged
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if op.Action == "status" {
			out = s.status()
			return nil
		}
		if s.rec.Revision >= math.MaxUint64 {
			return ErrState
		}
		p := c.meta(op.ID, ".pending")
		marker := pendingIntent{op, s.rec}
		if ctx.Err() != nil || !admissionOpen(validUntil) {
			return ErrChanged
		}
		if err := writeJSON(p, marker, false); err != nil {
			return ErrPending
		}
		var written pendingIntent
		intentNode, err := c.pinnedJSON(p, &written)
		if err != nil || written != marker {
			return ErrPending
		}
		sameIntent := func() bool {
			var now pendingIntent
			key, err := c.pinnedJSON(p, &now)
			return err == nil && key == intentNode && now == marker
		}
		// Recheck on both sides of native calls. A provider may block while
		// another operator changes the store. Never replace their journal.
		priorIntact := func() bool {
			return clear() && c.sameRecord(s.rec, s.recordNode) && sameIntent() && ctx.Err() == nil
		}
		admit := func() bool {
			return admissionOpen(validUntil) && c.host.ready(ctx, op.Action, s.rec.Source.Mapping) == nil &&
				(op.Action == "create" || c.verify(ctx, s.rec) == nil) && priorIntact() && admissionOpen(validUntil)
		}
		if !priorIntact() || !admissionOpen(validUntil) {
			return ErrPending
		}
		r := s.rec
		if op.Action == "create" {
			if err := c.create(ctx, &r, admit, priorIntact); err != nil {
				return ErrPending
			}
		} else {
			// A long tree check can outlast an earlier observation. Re-read the
			// exact local record and live instance immediately before dispatch.
			last, err := c.observe(ctx, r)
			if err != nil || last.state != r.state() || last.pid != s.pid || last.token != r.Running ||
				!admit() {
				return ErrPending
			}
			if err := c.call(ctx, op.Action, op.ID, ""); err != nil || !priorIntact() {
				return ErrPending
			}
		}
		r.Revision++
		target := "stopped"
		if op.Action == "start" {
			target = "running"
		}
		live, err := c.observe(ctx, r)
		if err != nil || live.state != target || ctx.Err() != nil || (op.Action == "stop" && !c.host.gone(s.pid)) {
			return ErrPending
		}
		r.Running = live.token
		if err = c.verify(ctx, r); err != nil {
			return ErrPending
		}
		if op.Action == "create" {
			if _, err := c.tree(ctx, c.guestRoot(r), r.Source.Mapping, &r.Source); err != nil {
				return ErrPending
			}
		}
		if !priorIntact() {
			return ErrPending
		}
		if err = writeJSON(c.meta(r.ID, ".json"), r, op.Action != "create"); err != nil {
			return ErrPending
		}
		var saved record
		savedNode, err := c.pinnedJSON(c.meta(r.ID, ".json"), &saved)
		if err != nil || saved != r {
			return ErrPending
		}
		confirm, err := c.observe(ctx, r)
		if err != nil || confirm != live || c.verify(ctx, r) != nil || ctx.Err() != nil || (op.Action == "stop" && !c.host.gone(s.pid)) {
			return ErrPending
		}
		if op.Action == "create" && !c.createdFrom(ctx, r, expected.PreparedIdentity) {
			return ErrPending
		}
		if !clear() || !c.sameRecord(r, savedNode) || !sameIntent() || ctx.Err() != nil {
			return ErrPending
		}
		if os.Remove(p) != nil || syncDirectory(filepath.Dir(p)) != nil {
			return ErrPending
		}
		out = Status{r.ID, live.state, r.identity(), r.Revision}
		return nil
	})
	if err != nil {
		return Status{}, err
	}
	return out, nil
}

func (c *Client) check(ctx context.Context, op Request) (checked, error) {
	if !op.valid() {
		return checked{}, ErrInvalid
	}
	if !absent(c.meta(op.ID, ".pending")) {
		return checked{}, ErrPending
	}
	var r record
	var recordNode inode
	var pid int
	var tree, disk [32]byte
	state := "bound"
	if op.Action == "create" {
		if !absent(c.meta(op.ID, ".json")) || !absent(c.dir(op.ID)) {
			return checked{}, ErrOwnership
		}
		if err := c.host.ready(ctx, op.Action, op.Mapping); err != nil {
			return checked{}, err
		}
		p, source, err := c.preparedLocked(ctx, op.RootfsSHA256, op.Mapping)
		if err != nil {
			return checked{}, err
		}
		r.Source, tree, disk = source, source.Tree, p.Identity
		r.ID = op.ID
		r.Revision = 1
		state = "create-checked"
	} else {
		var err error
		recordNode, err = c.pinnedJSON(c.meta(op.ID, ".json"), &r)
		if err != nil || r.ID != op.ID || r.Revision < 2 ||
			!r.Source.valid() || (r.Revision%2 == 0) != (r.state() == "stopped") {
			return checked{}, ErrOwnership
		}
		if err := c.host.ready(ctx, op.Action, r.Source.Mapping); err != nil {
			return checked{}, err
		}
		if err := c.verify(ctx, r); err != nil {
			return checked{}, err
		}
		l, err := c.observe(ctx, r)
		if err != nil {
			return checked{}, err
		}
		if l.state != r.state() || l.token != r.Running {
			return checked{}, ErrChanged
		}
		pid = l.pid
		if op.Action == "start" {
			if l.state != "stopped" {
				return checked{}, ErrState
			}
			var original *seal
			if r.Revision == 2 {
				original = &r.Source
			}
			tree, err = c.tree(ctx, c.guestRoot(r), r.Source.Mapping, original)
			if err != nil {
				return checked{}, err
			}
			state = l.state
		} else if op.Action == "stop" {
			if l.state != "running" {
				return checked{}, ErrState
			}
			state = l.state
		}
		if err = c.verify(ctx, r); err != nil {
			return checked{}, err
		}
	}
	if ctx.Err() != nil {
		return checked{}, ctx.Err()
	}
	if !absent(c.meta(op.ID, ".pending")) {
		return checked{}, ErrPending
	}
	if !c.sameRecord(r, recordNode) {
		return checked{}, ErrChanged
	}
	proof := hash(struct {
		Op         Request
		Record     record
		RecordNode inode
		Tree, Disk [32]byte
	}{op, r, recordNode, tree, disk})
	return checked{Snapshot{Identity: r.identity(), Revision: r.Revision, State: state,
		PreparedIdentity: disk, binding: proof}, r, pid, recordNode}, nil
}

func (s seal) valid() bool {
	return s.Version == 1 && validHex(s.Nonce, 32) && validHex(s.Source, 64) && s.Mapping.valid() &&
		s.Root.Ino != 0 && s.GuestParent.Ino != 0 && s.Tree != [32]byte{}
}

// WithStoppedRoot provides only a read lease to a trusted local exporter.
func (c *Client) WithStoppedRoot(ctx context.Context, id string, fn func(string) error) error {
	if fn == nil {
		return ErrInvalid
	}
	return c.WithStoppedIdentity(ctx, id, func(path string, _ [32]byte, _ uint64) error { return fn(path) })
}

// WithStoppedIdentity also exposes the exact stopped identity for local review.
// Callbacks must not modify files or retain the path after returning.
func (c *Client) WithStoppedIdentity(ctx context.Context, id string, fn func(string, [32]byte, uint64) error) error {
	if fn == nil {
		return ErrInvalid
	}
	return c.locked(ctx, func(ctx context.Context) error {
		op := Request{Action: "status", ID: id}
		s, err := c.check(ctx, op)
		if err != nil {
			return err
		}
		if s.rec.state() != "stopped" {
			return ErrState
		}
		path := c.guestRoot(s.rec)
		before, err := c.tree(ctx, path, s.rec.Source.Mapping, nil)
		if err != nil {
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		cbErr := fn(path, s.snap.Identity, s.snap.Revision)
		after, err := c.tree(ctx, path, s.rec.Source.Mapping, nil)
		if err != nil || before != after {
			return ErrChanged
		}
		fresh, err := c.check(ctx, op)
		if err != nil || fresh != s {
			return ErrChanged
		}
		return cbErr
	})
}

const maxDuration = 3 * time.Minute

func admissionOpen(deadline time.Time) bool {
	now := time.Now()
	steady := deadline.Sub(now)
	wall := deadline.Round(0).Sub(now.Round(0))
	return steady > 0 && wall > 0 && steady <= time.Minute && wall <= time.Minute
}
