package lxcnic

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func pendingFixture(t *testing.T) (*Manager, *lease, *lockedDir, portIntent) {
	t.Helper()
	m, l, r, _ := stagedAccess(t)
	d, err := m.store.lock()
	check(t, err)
	t.Cleanup(d.close)
	i := labIntent(t)
	i.Saved, i.Approved = d.records[r.ID], r
	return m, l, d, i
}

func checkActivationReport(t *testing.T, s storage, expected [32]byte) {
	t.Helper()
	d, evidence, err := s.lockOrReport()
	if d != nil || evidence != expected || err != ErrPending {
		t.Fatal("unexpected recovery handle, fingerprint or error", d != nil, evidence == expected, err)
	}
	if d, err = s.lock(); d != nil || err != ErrPending {
		t.Fatal("ordinary access not blocked", err)
	}
}

func TestActivationPendingRoundTrip(t *testing.T) {
	m, l, d, i := pendingFixture(t)
	profile := filepath.Join(d.dir, testID+".json")
	prior, err := os.Lstat(profile)
	check(t, err)
	check(t, d.holdActivation(t.Context(), i))
	marker := filepath.Join(d.dir, activationPendingName)
	info, err := os.Lstat(marker)
	check(t, err)
	raw, err := os.ReadFile(marker)
	check(t, err)
	var saved activationEnvelope
	check(t, json.Unmarshal(raw, &saved))
	tx, err := i.attach()
	check(t, err)
	if info.Mode() != 0600 || len(raw) > maxRecord || bytes.Contains(raw, tx.request) ||
		saved.Pending.Schema != activationSchema || saved.Pending.Intent != i ||
		saved.Pending.RequestSHA256 != sha256.Sum256(tx.request) || saved.Digest != digest(saved.Pending) {
		t.Fatal("intent or exact request binding lost")
	}
	if other, evidence, err := m.store.lockOrReport(); other != nil || evidence != [32]byte{} || err != ErrBusy {
		t.Fatal("inspected another writer", err)
	}
	again := i
	again.Attempt[15]++
	if d.outcome(ErrLease) != ErrPending || d.holdActivation(t.Context(), again) != ErrPending || d.pending(i.Saved) != ErrPending {
		t.Fatal("hold not sticky on same handle")
	}
	if got, err := d.commit(t.Context(), i.Saved); err != ErrPending || got != (Receipt{}) {
		t.Fatal("ordinary publication consumed the activation hold")
	}
	d.close()

	// A fresh handle must report only the same fingerprint, never a retry.
	checkActivationReport(t, m.store, saved.Digest)
	calls := l.calls
	ctx := t.Context()
	if got, err := m.Stage(ctx, request(), approve); got != (Receipt{}) || err != ErrPending {
		t.Fatal("stage bypassed hold", err)
	}
	if got, err := m.Withdraw(ctx, i.Approved); got != (Receipt{}) || err != ErrPending {
		t.Fatal("withdraw bypassed hold", err)
	}
	if got, err := m.Current(ctx, testID); got != (Receipt{}) || err != ErrPending || m.Recheck(ctx, i.Approved) != ErrPending {
		t.Fatal("profile still available", err)
	}
	reader := &simulatedAccess{t: t, m: m, lease: l}
	if got, err := m.preflight(ctx, i.Approved, i.Pin, reader); got != (BlockedActivation{}) || err != ErrPending ||
		l.calls != calls || reader.reads != 0 {
		t.Fatal("preflight or lease invoked despite hold", err)
	}
	after, err := os.Lstat(profile)
	check(t, err)
	now, err := os.ReadFile(marker)
	check(t, err)
	if !os.SameFile(prior, after) || !prior.ModTime().Equal(after.ModTime()) || !bytes.Equal(raw, now) {
		t.Fatal("changed marker or published over original profile")
	}
}

func TestActivationPendingRefusesStaleInput(t *testing.T) {
	for _, name := range []string{"nil", "canceled", "attempt", "receipt", "stale", "missing", "replaced", "profile-hold"} {
		t.Run(name, func(t *testing.T) {
			_, _, d, i := pendingFixture(t)
			ctx := t.Context()
			want := ErrChanged
			p := filepath.Join(d.dir, testID+".json")
			switch name {
			case "nil":
				ctx, want = nil, ErrInvalid
			case "canceled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
				want = context.Canceled
			case "attempt":
				i.Attempt = i.Saved.Profile.Nonce
				want = ErrActivationTopology
			case "receipt":
				i.Approved.Digest[0] ^= 1
				want = ErrActivationTopology
			case "stale":
				i.Saved.Profile.Identity[0]++
				i.Approved = i.Saved.receipt()
			case "missing":
				check(t, os.Rename(p, p+".old"))
			case "replaced":
				check(t, os.Rename(d.dir, d.dir+".old"))
				check(t, os.Mkdir(d.dir, 0700))
			case "profile-hold":
				check(t, d.pending(i.Saved))
				want = ErrPending
			}
			if err := d.holdActivation(ctx, i); err != want {
				t.Fatal("unexpected result", err)
			}
			if _, err := os.Lstat(filepath.Join(d.dir, activationPendingName)); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("wrote despite invalid input")
			}
		})
	}
}

// Trigger a deterministic fault on the first cancellation check after
// exclusive creation, with no runtime hooks or timing-dependent goroutine.
type afterMarkerContext struct {
	context.Context
	path  string
	fault func()
}

func (c *afterMarkerContext) Err() error {
	if _, err := os.Lstat(c.path); err == nil && c.fault != nil {
		c.fault()
		c.fault = nil
	}
	return c.Context.Err()
}

func TestActivationPendingUncertainWrite(t *testing.T) {
	for _, name := range []string{"collision", "cancel", "truncated", "stale-profile", "renamed", "second-hold", "same-content-replacement"} {
		t.Run(name, func(t *testing.T) {
			m, _, d, i := pendingFixture(t)
			marker := filepath.Join(d.dir, activationPendingName)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			guard := &afterMarkerContext{Context: ctx, path: marker}
			var expected [32]byte
			h, err := sealActivation(i)
			check(t, err)
			if name == "collision" {
				check(t, os.WriteFile(marker, []byte("foreign"), 0600))
			} else {
				guard.fault = func() {
					switch name {
					case "cancel":
						expected = h.Digest
						cancel()
					case "truncated":
						check(t, os.Truncate(marker, 1))
					case "stale-profile":
						check(t, os.Truncate(filepath.Join(d.dir, testID+".json"), 1))
					case "renamed":
						check(t, os.Rename(d.dir, d.dir+".old"))
						check(t, os.Mkdir(d.dir, 0700))
						m.store.dir += ".old"
						expected = h.Digest
					case "same-content-replacement":
						data, err := os.ReadFile(marker)
						check(t, err)
						check(t, os.Rename(marker, d.dir+".original"))
						check(t, os.WriteFile(marker, data, 0600))
						// A later diagnostic may see consistent *contents*, but
						// this writer cannot attest that the new file was synced.
						expected = h.Digest
					case "second-hold":
						check(t, os.WriteFile(filepath.Join(d.dir, ".pending"), []byte("incomplete"), 0600))
					}
				}
			}
			if err := d.holdActivation(guard, i); err != ErrPending || d.outcome(ErrChanged) != ErrPending {
				t.Fatal("claimed settled despite uncertainty", err)
			}
			if d.pending(i.Saved) != ErrPending || d.holdActivation(t.Context(), i) != ErrPending {
				t.Fatal("retried despite uncertain outcome")
			}
			d.close()
			checkActivationReport(t, m.store, expected)
			if name == "collision" {
				got, err := os.ReadFile(marker)
				check(t, err)
				if string(got) != "foreign" {
					t.Fatal("overwrote pre-existing evidence")
				}
			}
		})
	}
}

func TestActivationPendingRejectsUntrustedEvidence(t *testing.T) {
	for _, name := range []string{"empty", "oversize", "extra", "duplicate", "checksum", "schema", "request", "attempt", "receipt", "permission", "hardlink", "symlink", "pipe", "missing-profile", "unknown-file", "publication"} {
		t.Run(name, func(t *testing.T) {
			m, _, d, i := pendingFixture(t)
			check(t, d.holdActivation(t.Context(), i))
			d.close()
			p := filepath.Join(m.store.dir, activationPendingName)
			b, err := os.ReadFile(p)
			check(t, err)
			switch name {
			case "empty":
				check(t, os.Truncate(p, 0))
			case "oversize":
				check(t, os.Truncate(p, maxRecord+1))
			case "extra":
				check(t, os.WriteFile(p, append(b, '\n'), 0600))
			case "duplicate":
				check(t, os.WriteFile(p, append([]byte(`{"Digest":[],`), b[1:]...), 0600))
			case "checksum", "schema", "request", "attempt", "receipt":
				var h activationEnvelope
				check(t, json.Unmarshal(b, &h))
				switch name {
				case "checksum":
					h.Digest[0] ^= 1
				case "schema":
					h.Pending.Schema += "x"
				case "request":
					h.Pending.RequestSHA256[0] ^= 1
				case "attempt":
					h.Pending.Intent.Attempt = [16]byte{}
				case "receipt":
					h.Pending.Intent.Approved.Digest[0] ^= 1
				}
				if name != "checksum" {
					h.Digest = digest(h.Pending)
				}
				changed, err := json.Marshal(h)
				check(t, err)
				check(t, os.WriteFile(p, changed, 0600))
			case "permission":
				check(t, os.Chmod(p, 0640))
			case "hardlink":
				check(t, os.Link(p, m.store.dir+".linked"))
			case "symlink", "pipe":
				check(t, os.Rename(p, m.store.dir+".prior"))
				if name == "symlink" {
					check(t, os.Symlink(m.store.dir+".prior", p))
				} else {
					check(t, syscall.Mkfifo(p, 0600))
				}
			case "missing-profile":
				check(t, os.Rename(filepath.Join(m.store.dir, testID+".json"), m.store.dir+".profile"))
			case "unknown-file", "publication":
				file := "unrecognized"
				if name == "publication" {
					file = ".publish"
				}
				check(t, os.WriteFile(filepath.Join(m.store.dir, file), []byte("partial"), 0600))
			}
			checkActivationReport(t, m.store, [32]byte{})
		})
	}
}
