package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"fnos-router/internal/lxclocal"
)

var order = []string{"off", "open-create", "created", "open-start", "started", "stable", "open-stop", "stopped", "closed"}
var actions = map[string]struct {
	action, state string
	revision      uint64
}{
	"created": {"create", "stopped", 2},
	"started": {"start", "running", 3},
	"stable":  {"", "running", 3},
	"stopped": {"stop", "stopped", 4},
}

func isProbe(p string) bool {
	switch p {
	case "off", "open-create", "open-start", "open-stop", "closed":
		return true
	}
	return false
}

// Private one-line output of the independent, foreground reviewer. Never
// accept an HTTP status, a queued ticket, or an Incus observation instead.
type receipt struct {
	Source   string `json:"source"`
	Action   string `json:"action"`
	State    string `json:"state"`
	Identity string `json:"identity"`
	Revision uint64 `json:"revision"`
	At       int64  `json:"observedAtMs"`
	Operator string `json:"operatorRole"`
}
type record struct {
	Schema  string        `json:"schema"`
	Launch  string        `json:"launchSha256"`
	Phase   string        `json:"phase"`
	At      int64         `json:"observedAtMs"`
	Manager *managerProof `json:"manager,omitempty"`
	Native  *nativeProof  `json:"native,omitempty"`
}
type managerProof struct {
	Digest    string `json:"managerSha256"`
	Lease     string `json:"leaseTag"`
	Key       string `json:"keyGenerationTag"`
	Account   string `json:"account"`
	Auth      bool   `json:"authChecks"`
	Visible   bool   `json:"reviewVisible"`
	HostReady bool   `json:"hostPreflight"`
}
type nativeProof struct {
	Operator  string `json:"operatorRole"`
	Rootfs    string `json:"rootfsSha256"`
	Subject   string `json:"subjectTag"`
	State     string `json:"state"`
	Revision  uint64 `json:"revision"`
	NoNIC     bool   `json:"noNic"`
	Process   string `json:"processTag,omitempty"`
	Receipt   string `json:"receiptSha256,omitempty"`
	ReceiptAt int64  `json:"receiptAtMs,omitempty"`
}
type inspectFn func(context.Context, string) (lxclocal.Evidence, error)

func observe(ctx context.Context, p pins, phase string, r *bufio.Reader, inspect inspectFn, clock func() time.Time) (record, error) {
	want, ok := actions[phase]
	b, err := r.ReadSlice('\n')
	line := string(b)
	if !ok || err != nil || len(line) != 33 || !valid(line[:32], 32) {
		return record{}, errors.New("invalid_local_subject")
	}
	id := line[:32]
	var a receipt
	n := &nativeProof{Operator: "root", Rootfs: p.rootfs, State: want.state, Revision: want.revision}
	if want.action != "" {
		raw, err := readRow(r, &a)
		now := clock().UnixMilli()
		if err != nil || a.Source != "native-lxc" || a.Operator != "root" || a.Action != want.action || a.State != want.state || a.Revision != want.revision ||
			!valid(a.Identity, 64) || a.At <= now-60000 || a.At > now {
			return record{}, errors.New("missing_or_stale_operator_receipt")
		}
		n.Receipt, n.ReceiptAt = digest(raw), a.At
	}
	if !eof(r) {
		return record{}, errors.New("extra_operator_input")
	}
	if ctx.Err() != nil {
		return record{}, errors.New("native_readback_unavailable")
	}
	evidence, err := inspect(ctx, id)
	at := clock().UnixMilli()
	if err != nil || ctx.Err() != nil {
		return record{}, errors.New("native_readback_unavailable")
	}
	identity := hex.EncodeToString(evidence.Identity[:])
	if !valid(identity, 64) || evidence.ID != id || evidence.RootfsSHA256 != p.rootfs || evidence.Revision != want.revision ||
		evidence.State != want.state || (want.action != "" && (a.Identity != identity || a.At > at || a.At <= at-60000)) {
		return record{}, errors.New("native_subject_or_state_changed")
	}
	uid, gid := evidence.Mapping.UIDBase, evidence.Mapping.GIDBase
	hasGeneration := evidence.InitGeneration != [32]byte{}
	if !evidence.NoNIC || uid < 65536 || gid < 65536 || uid > 4294901759 || gid > 4294901759 ||
		(want.state == "running" && (evidence.PID <= 1 || !hasGeneration)) ||
		(want.state == "stopped" && (evidence.PID != 0 || hasGeneration)) {
		return record{}, errors.New("native_isolation_or_pid_unconfirmed")
	}
	n.Subject = tag(p.launch, "subject", fmt.Sprintf("%s:%s:%d:%d", id, identity, uid, gid))
	if want.state == "running" {
		// The checked token already binds boot, PID, start time and namespaces.
		// Only emit its launch-scoped, domain-separated derivative.
		n.Process = tag(p.launch, "init-generation", fmt.Sprintf("%s:%x", identity, evidence.InitGeneration))
	}
	n.NoNIC = true
	return record{traceSchema, p.launch, phase, at, nil, n}, nil
}

// The network audit may only follow an intact, strictly earlier no-NIC
// sequence. Keep the original verify command's EOF requirement separate.
type traceSummary struct {
	wireSHA256  string
	first, last int64
	subject     string
	full        bool
}

func nativeSequence(r *bufio.Reader, p pins) (*traceSummary, error) {
	var first, previous int64
	var process, subject, lease, key string
	receipts := make(map[string]bool)
	full := true
	traceHash := sha256.New()
	for _, phase := range order {
		var row record
		b, err := readRow(r, &row)
		if err != nil {
			return nil, err
		}
		traceHash.Write(b)
		if first == 0 {
			first = row.At
		}
		if row.Schema != traceSchema || row.Launch != p.launch || row.Phase != phase || row.At <= previous || row.At-first > 3600000 {
			return nil, errors.New("wrong_run_phase_or_clock")
		}
		if isProbe(phase) {
			m := row.Manager
			if m == nil || row.Native != nil || m.Account != "package-user" || m.Digest != p.manager || !m.Auth || !valid(m.Lease, 64) || !valid(m.Key, 64) ||
				m.Visible != (phase != "off" && phase != "closed") || lease != "" && (lease != m.Lease || key != m.Key) {
				return nil, errors.New("manager_or_review_changed")
			}
			lease, key = m.Lease, m.Key
			full = full && m.HostReady
		} else {
			n, want := row.Native, actions[phase]
			if n == nil || row.Manager != nil || n.Operator != "root" || n.Rootfs != p.rootfs || !valid(n.Subject, 64) || subject != "" && subject != n.Subject ||
				n.State != want.state || n.Revision != want.revision || !n.NoNIC ||
				(want.state == "running" && !valid(n.Process, 64)) || (want.state == "stopped" && n.Process != "") {
				return nil, errors.New("native_evidence_inconsistent")
			}
			if phase == "stable" {
				if n.Process != process || n.Receipt != "" || n.ReceiptAt != 0 || row.At-previous < 30000 {
					return nil, errors.New("not_a_second_stable_readback")
				}
			} else {
				if !valid(n.Receipt, 64) || receipts[n.Receipt] || n.ReceiptAt <= previous || n.ReceiptAt > row.At || row.At-n.ReceiptAt >= 60000 {
					return nil, errors.New("operator_receipt_mismatch")
				}
				receipts[n.Receipt] = true
			}
			subject, process = n.Subject, n.Process
		}
		previous = row.At
	}
	return &traceSummary{hex.EncodeToString(traceHash.Sum(nil)), first, previous, subject, full}, nil
}

func checkTrace(r *bufio.Reader, p pins) (any, error) {
	checked, err := nativeSequence(r, p)
	if err != nil {
		return nil, err
	}
	if !eof(r) {
		return nil, errors.New("unexpected_trailing_data")
	}
	return map[string]any{"status": "offline_records_consistent_only", "hostPreflightAllSamples": checked.full,
		"webRole": "package-user", "operatorRole": "root", "gatewayVerified": false, "forwardingVerified": false, "releaseAuthorized": false}, nil
}
