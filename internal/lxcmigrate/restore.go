package lxcmigrate

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"slices"
)

var (
	ErrApproval  = errors.New("缺少本次离线恢复的有效授权，请重新预检")
	ErrReconcile = errors.New("导入已尝试但未通过复核；保持离线，核对实例和卷，不要自动重试或删除")
	errReceiver  = errors.New("目标项目、身份、架构、存储、内核或独立网络条件不符合要求")
)

// Bridge is an existing local OVS bridge observed by the trusted controller.
// The UUID prevents accepting a replacement bridge with the same name.
type Bridge struct{ Name, UUID string }

// Receiver must come from a trusted, freshly queried backend, not HTTP fields.
// RuntimeVerified includes an authenticated, patched local daemon and CLI.
// PolicyVerified covers the restricted project, kernel, idmaps, filesystem
// features and allowed storage / device types. Instances and Volumes must
// include all conflicts in the effective projects, including orphan root disks.
// Volumes use "pool/name". FreeBytes is available AFTER the staging allocation.
type Receiver struct {
	Candidate                          Identity
	Project, Arch, Bridge              string
	Caps                               Capabilities
	Pools, Instances, Volumes          []string
	OVS                                []Bridge
	FreeBytes                          int64
	RuntimeVerified, PolicyVerified    bool
	TUNAllowed, DisconnectedNICAllowed bool
}

// Review exposes no executable, private marker, native config or file path.
// Reference identifies the single current proposal for this verified object.
type Review struct {
	Reference   string   `json:"reference"`
	Manifest    Manifest `json:"manifest"`
	Destination string   `json:"destination"`
	Pool        string   `json:"pool"`
	Bridge      string   `json:"bridge,omitempty"`
	OfflineOnly bool     `json:"offlineOnly"`
}

// Approval must follow a separate authenticated decision for the exact review.
// It is not a bearer credential and must never be populated from the archive.
type Approval struct {
	Reference      string
	ApproveOffline bool
}

func (r Receiver) plan(m Manifest) ([]string, string, error) {
	id := r.Candidate
	if !id.valid() || id.UUID != "" || id.Fingerprint != m.Fingerprint ||
		digest([]byte(id.Marker)) == m.OwnerDigest || r.Project != project ||
		!r.RuntimeVerified || !r.PolicyVerified || !r.Caps.Export || (m.TUN != "" && !r.TUNAllowed) ||
		!slices.Contains(r.Pools, id.Pool) || r.FreeBytes < m.NativeBytes+m.ExpandedBytes ||
		r.Instances == nil || r.Volumes == nil || slices.Contains(r.Instances, id.name()) ||
		slices.Contains(r.Volumes, id.Pool+"/"+id.name()) {
		return nil, "", errReceiver
	}
	for _, name := range m.Instance.Volumes {
		if slices.Contains(r.Volumes, name) {
			return nil, "", errReceiver
		}
	}
	var bridgeID string
	if m.Instance.NIC != "" {
		if !r.DisconnectedNICAllowed {
			return nil, "", errReceiver
		}
		for _, b := range r.OVS {
			if b.Name == r.Bridge {
				if bridgeID != "" || !uuidPattern.MatchString(b.UUID) {
					return nil, "", errReceiver
				}
				bridgeID = b.UUID
			}
		}
		if bridgeID == "" {
			return nil, "", errReceiver
		}
	}
	t := Target{Name: id.name(), Project: r.Project, Arch: r.Arch, Pool: id.Pool, Bridge: r.Bridge,
		Verified: true, NamesFree: true, HostCompatible: true}
	plan, err := PlanImport(m.Instance, t, r.Caps)
	if err != nil {
		return nil, "", err
	}
	argv := append(plan.Argv, "--config", ownerKey+"="+id.Marker)
	// Bind the proposal to the entire immutable operation (including the
	// new marker) and the selected local bridge identity, not to chat text.
	b, _ := json.Marshal([]any{m.SHA256, argv, bridgeID})
	return argv, digest(b), nil
}

// Preflight never invokes Incus or changes a network. A newer preview
// invalidates even an otherwise identical previous confirmation.
func (v *Verified) Preflight(r Receiver) (Review, error) {
	if v == nil || v.state == nil {
		return Review{}, ErrApproval
	}
	s := v.state
	s.mu.Lock()
	defer s.mu.Unlock()
	s.proposal, s.binding = "", ""
	if s.f == nil {
		return Review{}, ErrApproval
	}
	_, binding, err := r.plan(s.m)
	if err != nil {
		return Review{}, err
	}
	s.proposal, s.binding = rand.Text(), binding
	return Review{Reference: s.proposal, Manifest: s.m.clone(), Destination: r.Candidate.name(),
		Pool: r.Candidate.Pool, Bridge: r.Bridge, OfflineOnly: true}, nil
}

// Probe refreshes the complete receiving inventory while the caller holds
// the app-wide migration lock. It must be read-only.
type Probe func(context.Context) (Receiver, error)

// NativeImporter is the only mutation boundary. The controller must reserve
// the exact local identity durably, run the local argv with the provided
// reader as stdin, then independently re-read the new instance and volumes.
// Never start, attach, claim an existing instance, or infer success from argv.
type NativeImporter func(context.Context, []string, io.Reader) (Instance, error)

func (s *stage) take(a Approval) (*os.File, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.f == nil || !a.ApproveOffline || a.Reference == "" || a.Reference != s.proposal {
		return nil, "", ErrApproval
	}
	f := s.f
	s.f = nil
	return f, s.binding, nil
}

// Restore consumes a valid authorization exactly once, even on a timeout.
// Persist the returned bound identity only after success. If ErrReconcile is
// returned, the upstream system may already hold data; never blindly retry.
func (v *Verified) Restore(ctx context.Context, a Approval, probe Probe, run NativeImporter) (Identity, error) {
	if v == nil || v.state == nil || probe == nil || run == nil {
		return Identity{}, ErrApproval
	}
	s := v.state
	f, binding, err := s.take(a)
	if err != nil {
		return Identity{}, err
	}
	defer f.Close()
	m := s.m
	h := sha256.New()
	stream := func() io.Reader { return contextReader{ctx, io.NewSectionReader(f, 0, m.NativeBytes)} }
	if n, err := io.Copy(h, stream()); err != nil {
		return Identity{}, err
	} else if n != m.NativeBytes || hex.EncodeToString(h.Sum(nil)) != m.SHA256 {
		return Identity{}, errBundle
	}
	if err := ctx.Err(); err != nil {
		return Identity{}, err
	}
	r, err := probe(ctx)
	if err != nil {
		return Identity{}, err
	}
	argv, now, err := r.plan(m)
	if err != nil {
		return Identity{}, err
	}
	if now != binding {
		return Identity{}, ErrApproval
	}
	if err := ctx.Err(); err != nil {
		return Identity{}, err
	}
	// The earlier hash protects entry into the importer, not a later disk
	// read. Check the bytes the adapter actually consumes without another
	// read pass. On mismatch it may already have written to the target.
	h.Reset()
	stdin := &io.LimitedReader{R: stream(), N: m.NativeBytes}
	got, err := run(ctx, argv, io.TeeReader(stdin, h))
	if err != nil || stdin.N != 0 || ctx.Err() != nil || hex.EncodeToString(h.Sum(nil)) != m.SHA256 {
		return Identity{}, ErrReconcile
	}
	return r.check(got, m)
}

func (r Receiver) check(got Instance, m Manifest) (Identity, error) {
	id := r.Candidate
	id.UUID = got.ExpandedConfig["volatile.uuid"]
	_, actual, err := observe(got, id, r.Caps)
	if err != nil || id.UUID == m.UUID || actual.Instance.Arch != m.Instance.Arch ||
		actual.Instance.NIC != m.Instance.NIC || actual.Instance.OriginalBridge != r.Bridge ||
		actual.TUN != m.TUN || !slices.Equal(actual.Mounts, m.Mounts) || !slices.Equal(actual.Snapshots, m.Snapshots) {
		return Identity{}, ErrReconcile
	}
	if m.Instance.NIC != "" {
		d := got.ExpandedDevices[m.Instance.NIC]
		if d["attached"] != "false" || d["connected"] != "false" || d["hwaddr"] != "" || d["ipv4.address"] != "" || d["ipv6.address"] != "" {
			return Identity{}, ErrReconcile
		}
	}
	return id, nil
}
