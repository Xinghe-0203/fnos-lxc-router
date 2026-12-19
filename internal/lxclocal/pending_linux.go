package lxclocal

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
)

// PendingReport is deliberately not convertible to a Snapshot or Status.
// Only the operator diagnostic can print its limited projection. Even a stable
// observation is not an acknowledgement, an authorization or a recovery.
type PendingReport struct{ data pendingView }
type pendingView struct {
	Schema        string `json:"schema"`
	Blocked       bool   `json:"blocked"`
	Settled       bool   `json:"settled"`
	RetryAllowed  bool   `json:"retryAllowed"`
	Action        string `json:"action"`
	PriorRevision uint64 `json:"priorRevision"`
	IdentityHint  string `json:"identityHint"`
	Journal       string `json:"journal"`
	Observation   string `json:"observation"`
	Reason        string `json:"reason"`
}

const pendingSchema = "fnos-lxc-pending/v1"

// MarshalJSON cannot serialize a zero value as a successful result.
func (r PendingReport) MarshalJSON() ([]byte, error) {
	v := r.data
	if v.Schema != pendingSchema || !v.Blocked || v.Settled || v.RetryAllowed || v.PriorRevision == 0 ||
		!validHex(v.IdentityHint, 16) {
		return nil, ErrUnavailable
	}
	switch v.Action {
	case "create", "start", "stop":
	default:
		return nil, ErrUnavailable
	}
	switch v.Journal {
	case "prior", "advanced", "uncommitted":
	default:
		return nil, ErrUnavailable
	}
	switch v.Reason {
	case "observed-only":
		if v.Observation != "running" && v.Observation != "stopped" {
			return nil, ErrUnavailable
		}
	case "uncommitted-create", "unverified-probe", "unverified-process", "unverified-exit", "state-mismatch":
		if v.Observation != "unknown" {
			return nil, ErrUnavailable
		}
	default:
		return nil, ErrUnavailable
	}
	return json.Marshal(v)
}

// pendingIntent matches the on-disk order written by CompareAndRunBefore.
// Decoding is strict: duplicate keys, changes in shape and trailing data fail.
type pendingIntent struct {
	Request Request
	Prior   record
}
type pendingFacts struct {
	Intent                           pendingIntent
	Current                          record
	Phase                            string
	MarkerNode, RecordNode, SealNode inode
}

func (p pendingIntent) validFor(id string) bool {
	r, op := p.Prior, p.Request
	if !op.valid() || op.ID != id || r.ID != id || !r.Source.valid() || r.Revision == math.MaxUint64 {
		return false
	}
	switch op.Action {
	case "create":
		return r.Revision == 1 && r.Directory == (inode{}) && r.Config == (inode{}) && r.Running == [32]byte{} &&
			op.Mapping == r.Source.Mapping && op.RootfsSHA256 == r.Source.Source
	case "start", "stop":
		if r.Revision < 2 || r.Directory.Ino == 0 || r.Config.Ino == 0 {
			return false
		}
		if op.Action == "start" {
			return r.Revision%2 == 0 && r.state() == "stopped"
		}
		return r.Revision%2 == 1 && r.state() == "running"
	}
	return false
}

func (p pendingIntent) advanced(cur record) bool {
	prior := p.Prior
	if prior.Revision == math.MaxUint64 || cur.Revision != prior.Revision+1 {
		return false
	}
	prior.Revision++
	switch p.Request.Action {
	case "create":
		if cur.Config.Ino == 0 || cur.Directory.Ino == 0 {
			return false
		}
		prior.Config, prior.Directory = cur.Config, cur.Directory
	case "start":
		if cur.Running == [32]byte{} {
			return false
		}
		prior.Running = cur.Running
	case "stop":
		prior.Running = [32]byte{}
	default:
		return false
	}
	return prior == cur
}

func (c *Client) pinnedJSON(path string, out any) (inode, error) {
	before, err := os.Lstat(path)
	if err != nil || c.readJSON(path, out) != nil {
		return inode{}, ErrOwnership
	}
	after, err := os.Lstat(path)
	if err != nil || !unchanged(before, after) {
		return inode{}, ErrChanged
	}
	return node(before), nil
}

func (c *Client) pendingFacts(ctx context.Context, id string) (pendingFacts, error) {
	var f pendingFacts
	var err error
	f.MarkerNode, err = c.pinnedJSON(c.meta(id, ".pending"), &f.Intent)
	if err != nil || !f.Intent.validFor(id) {
		return pendingFacts{}, ErrOwnership
	}
	prior := f.Intent.Prior
	// Independently corroborate the immutable original source; a marker alone
	// never permits even a provider lookup against an arbitrary host name.
	src := c.prep(prior.Source.Source)
	if c.privateDir(src) != nil {
		return pendingFacts{}, ErrOwnership
	}
	var original seal
	f.SealNode, err = c.pinnedJSON(filepath.Join(src, "seal.json"), &original)
	if err != nil || original != prior.Source {
		return pendingFacts{}, ErrOwnership
	}
	path := c.meta(id, ".json")
	if absent(path) {
		if f.Intent.Request.Action != "create" {
			return pendingFacts{}, ErrOwnership
		}
		// The original tree may or may not have moved. Without a finalized
		// ownership record, never inspect/adopt any LXC instance with this name.
		expected := ""
		staged, final := filepath.Join(src, "rootfs"), c.guestRoot(prior)
		disk := staged
		if !absent(final) {
			if !absent(staged) {
				return pendingFacts{}, ErrChanged
			}
			disk, expected = final, id
		}
		st, e := os.Lstat(disk)
		if e != nil || !c.validRoot(st, original.Mapping) || node(st) != original.Root || c.host.unmounted(disk) != nil {
			return pendingFacts{}, ErrOwnership
		}
		parent, err := c.guestParent(original.Mapping, expected)
		if err != nil || parent != original.GuestParent {
			return pendingFacts{}, ErrOwnership
		}
		f.Phase = "uncommitted"
		return f, nil
	}
	f.RecordNode, err = c.pinnedJSON(path, &f.Current)
	if err != nil {
		return pendingFacts{}, err
	}
	switch {
	case f.Intent.advanced(f.Current):
		f.Phase = "advanced"
	case f.Intent.Request.Action != "create" && f.Current == prior:
		f.Phase = "prior"
	default:
		return pendingFacts{}, ErrChanged
	}
	if err = c.verify(ctx, f.Current); err != nil {
		return pendingFacts{}, err
	}
	return f, nil
}

func (c *Client) pendingObservation(ctx context.Context, f pendingFacts) (string, string) {
	if f.Phase == "uncommitted" {
		return "unknown", "uncommitted-create"
	}
	r := f.Current
	if c.host.ready(ctx, "status", r.Source.Mapping) != nil {
		return "unknown", "unverified-probe"
	}
	observed, err := c.observe(ctx, r)
	if err != nil {
		return "unknown", "unverified-probe"
	}
	if observed.state == "running" && observed.token != r.Running {
		// Never bless an unrecorded start or a replacement process.
		return "unknown", "unverified-process"
	}
	if observed.state == "stopped" && f.Phase == "prior" && f.Intent.Request.Action == "stop" {
		// The pre-commit intent stores a process commitment but not the old PID.
		// A vanished monitor alone cannot prove the original init exited.
		return "unknown", "unverified-exit"
	}
	if observed.state != r.state() || observed.token != r.Running {
		return "unknown", "state-mismatch"
	}
	return observed.state, "observed-only"
}

// DiagnosePending is a read-only inspection under the existing exclusive
// store lock. It can query lxc-info, never create/start/stop or recover. An
// unsuccessful diagnosis returns no usable identity or state.
func (c *Client) DiagnosePending(ctx context.Context, id string) (PendingReport, error) {
	if !validHex(id, 32) {
		return PendingReport{}, ErrInvalid
	}
	var out PendingReport
	err := c.locked(ctx, func(ctx context.Context) error {
		f, err := c.pendingFacts(ctx, id)
		if err != nil {
			return err
		}
		state, reason := c.pendingObservation(ctx, f)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		after, err := c.pendingFacts(ctx, id)
		if err != nil || after != f {
			return ErrChanged
		}
		hint := hash(struct {
			Domain   string
			Identity [32]byte
		}{"fnos-lxc-pending-hint/v1", f.Intent.Prior.identity()})
		out = PendingReport{data: pendingView{
			Schema: pendingSchema, Blocked: true, Action: f.Intent.Request.Action, PriorRevision: f.Intent.Prior.Revision,
			IdentityHint: hex.EncodeToString(hint[:8]), Journal: f.Phase, Observation: state, Reason: reason,
		}}
		if _, err := out.MarshalJSON(); err != nil {
			return err
		}
		return ctx.Err()
	})
	if err != nil {
		return PendingReport{}, err
	}
	return out, nil
}
