package offlinejournal

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"fnos-router/internal/incuslocal"
)

func TestMaintenancePreservesPendingAndReadback(t *testing.T) {
	s, id, seen := pendingReview(t, "create")
	initial, err := ReadMaintenance(s.root)
	if err != nil || initial.Held || initial.HoldID != "" {
		t.Fatal("legacy journal misread")
	}
	held, err := Hold(s.root)
	if err != nil || !held.Held || !idPattern.MatchString(held.HoldID) {
		t.Fatal("hold not recorded")
	}
	if _, err := Hold(s.root); !errors.Is(err, ErrHeld) {
		t.Fatal("another operator replaced hold")
	}
	other, err := Open(s.root)
	if err != nil {
		t.Fatal(err)
	}
	inspect := backendTest{func(action string, r incuslocal.Record) (incuslocal.Status, error) {
		if action != "inspect" {
			t.Fatal("unexpected backend operation")
		}
		// A release must not overlap the held snapshot.
		if _, err := Release(s.root, held.HoldID); !errors.Is(err, incuslocal.ErrBusy) {
			t.Fatal("release raced with readback")
		}
		return healthy(action, r)
	}}
	if got, err := other.Run(t.Context(), id, "inspect", inspect); err != nil || got != seen {
		t.Fatal("readback was not preserved")
	}
	status, err := ReadStatus(s.root, id)
	if err != nil || status.Binding != "reserved" || status.Pending != "create" {
		t.Fatal("local status adopted or cleared an uncertain creation")
	}
	wrongID := strings.Repeat("f", 32)
	if wrongID == held.HoldID {
		wrongID = strings.Repeat("0", 32)
	}
	for _, wrong := range []string{"", "../", held.HoldID[1:], wrongID} {
		if _, err := Release(s.root, wrong); !errors.Is(err, ErrHoldID) {
			t.Fatal("wrong release ID accepted")
		}
	}
	if got, err := ReadMaintenance(s.root); err != nil || got != held {
		t.Fatal("wrong release changed state")
	}
	if got, err := Release(s.root, held.HoldID); err != nil || got != initial {
		t.Fatal("explicit release failed")
	}
	if _, err := Release(s.root, held.HoldID); !errors.Is(err, ErrHoldID) {
		t.Fatal("accepted repeated release")
	}
	if _, err := other.Run(t.Context(), id, "create", inspect); !errors.Is(err, ErrPending) {
		t.Fatal("release cleared pending action")
	}
	next, err := Hold(s.root)
	if err != nil || next.HoldID == held.HoldID {
		t.Fatal("reused hold")
	}
	if _, err := Release(s.root, held.HoldID); !errors.Is(err, ErrHoldID) {
		t.Fatal("old release unlocked newer hold")
	}
	if got, err := ReadMaintenance(s.root); err != nil || got != next {
		t.Fatal("stale release changed state")
	}
}

func TestMaintenanceBlocksMixedWriters(t *testing.T) {
	s, pending, seen := pendingReview(t, "create")
	reserve := func() (string, error) { return s.Reserve(strings.Repeat("b", 64), "pool") }
	fresh, err := reserve()
	if err != nil {
		t.Fatal(err)
	}
	bound, err := reserve()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Run(t.Context(), bound, "create", backendTest{healthy}); err != nil {
		t.Fatal(err)
	}
	held, err := Hold(s.root)
	if err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadDir(s.root)
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	backend := backendTest{func(a string, r incuslocal.Record) (incuslocal.Status, error) {
		calls.Add(1)
		return healthy(a, r)
	}}
	ctx := t.Context()
	attempts := []func() error{
		func() error { _, err := reserve(); return err },
		func() error { _, err := s.Run(ctx, fresh, "create", backend); return err },
		func() error { _, err := s.Run(ctx, bound, "start", backend); return err },
		func() error { _, err := s.Run(ctx, bound, "stop", backend); return err },
		func() error {
			_, err := Reconcile(ctx, s.root, pending, "create", testUUID, seen.Review, backend.Inspect)
			return err
		},
	}
	for _, attempt := range attempts {
		if err := attempt(); !errors.Is(err, ErrHeld) {
			t.Fatalf("did not reject mutation: %v", err)
		}
	}
	const n = 40
	start, results := make(chan struct{}), make(chan error, n)
	for i := range n {
		go func() {
			<-start
			results <- attempts[i%len(attempts)]()
		}()
	}
	close(start)
	for range n {
		if err := <-results; !errors.Is(err, ErrHeld) && !errors.Is(err, incuslocal.ErrBusy) {
			t.Errorf("competing writer got %v", err)
		}
	}
	after, err := os.ReadDir(s.root)
	if err != nil || len(after) != len(before) || calls.Load() != 0 {
		t.Fatal("hold allowed a preflight, backend call or journal write")
	}
	if _, err := Release(s.root, held.HoldID); err != nil {
		t.Fatal(err)
	}
	if _, err := Reconcile(ctx, s.root, pending, "create", testUUID, seen.Review, backend.Inspect); err != nil || calls.Load() != 1 {
		t.Fatal("original pending action not reviewable after release")
	}
}

func TestMaintenanceRejectsUnsafeState(t *testing.T) {
	for _, fault := range []string{"null", "truncated", "unknown", "trailing", "oversize", "permissions", "directory", "symlink", "hardlink"} {
		t.Run(fault, func(t *testing.T) {
			s, id, seen := pendingReview(t, "create")
			p := filepath.Join(s.root, holdFile)
			var err error
			switch fault {
			case "directory":
				err = os.Mkdir(p, 0700)
			case "symlink":
				err = os.Symlink("missing", p)
			case "hardlink":
				err = os.Link(filepath.Join(s.root, id+".json"), p)
			case "permissions":
				err = os.WriteFile(p, []byte(`"released-v1"`), 0644)
				if err == nil {
					err = os.Chmod(p, 0644)
				}
			default:
				err = os.WriteFile(p, []byte(map[string]string{
					"null": "null", "truncated": `"held-v1:1"`, "unknown": `"released-v2"`,
					"trailing": `"released-v1" "held-v1:1"`, "oversize": strings.Repeat(" ", limit) + `"released-v1"`,
				}[fault]), 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			check := func(err error) {
				t.Helper()
				if !errors.Is(err, ErrStore) {
					t.Fatalf("unsafe maintenance marker accepted: %v", err)
				}
			}
			_, err = ReadMaintenance(s.root)
			check(err)
			_, err = Hold(s.root)
			check(err)
			_, err = Release(s.root, id)
			check(err)
			_, err = s.Reserve(strings.Repeat("a", 64), "pool")
			check(err)
			b := backendTest{func(string, incuslocal.Record) (incuslocal.Status, error) {
				t.Fatal("unsafe state reached backend")
				return incuslocal.Status{}, nil
			}}
			_, err = s.Run(t.Context(), id, "create", b)
			check(err)
			_, err = Reconcile(t.Context(), s.root, id, "create", testUUID, seen.Review, b.Inspect)
			check(err)
		})
	}
}

func TestMaintenanceReadAndReleaseNeverInitialize(t *testing.T) {
	root := filepath.Join(t.TempDir(), "journal")
	for _, missing := range []string{root, filepath.Join(root, ".lock")} {
		if _, err := ReadMaintenance(root); !errors.Is(err, ErrStore) {
			t.Fatal("missing journal reported as not held")
		}
		if _, err := Release(root, strings.Repeat("a", 32)); !errors.Is(err, ErrStore) {
			t.Fatal("missing journal released")
		}
		if _, err := os.Lstat(missing); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("read or release initialized local files")
		}
		if missing == root {
			if _, err := Open(root); err != nil {
				t.Fatal(err)
			}
		}
	}
}
