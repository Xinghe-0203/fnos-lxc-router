package offlinejournal

import (
	"context"
	"errors"
	"os"
	"testing"

	"fnos-router/internal/incuslocal"
)

func pendingReview(t *testing.T, action string) (*Store, string, Result) {
	t.Helper()
	s, id := reserveTest(t)
	if action != "create" {
		if _, err := s.Run(t.Context(), id, "create", backendTest{healthy}); err != nil {
			t.Fatal(err)
		}
	}
	b := backendTest{func(a string, r incuslocal.Record) (incuslocal.Status, error) {
		if a == action {
			return incuslocal.Status{}, incuslocal.ErrUncertain
		}
		return healthy(a, r)
	}}
	if _, err := s.Run(t.Context(), id, action, b); !errors.Is(err, ErrPending) {
		t.Fatal(err)
	}
	st, err := s.Run(t.Context(), id, "inspect", backendTest{func(a string, r incuslocal.Record) (incuslocal.Status, error) {
		if a != "inspect" {
			t.Fatal("inspection triggered a write")
		}
		return healthy(action, r)
	}})
	if err != nil || st.Pending != action || st.Review == "" {
		t.Fatalf("no review: %v", err)
	}
	return s, id, st
}

func TestReconcileDurableExplicitAndNoReplay(t *testing.T) {
	for _, a := range []string{"create", "start", "stop"} {
		t.Run(a, func(t *testing.T) {
			s, id, seen := pendingReview(t, a)
			calls := 0
			probe := func(ctx context.Context, r incuslocal.Record) (incuslocal.Status, error) {
				calls++
				if r.UUID != testUUID || r.ID != id {
					t.Fatal("did not pin reviewed identity")
				}
				if _, err := ReadStatus(s.root, id); !errors.Is(err, incuslocal.ErrBusy) {
					t.Fatal("readback not serialized")
				}
				return healthy(a, r)
			}
			run := func() (Result, error) { return Reconcile(t.Context(), s.root, id, a, testUUID, seen.Review, probe) }
			got, err := run()
			if err != nil || got.Reconciled != a || got.Status != seen.Status || got.Binding != "bound" || got.Pending != "" {
				t.Fatalf("unexpected resolution: %+v %v", got, err)
			}
			reopened, err := Open(s.root)
			if err != nil {
				t.Fatal(err)
			}
			v, err := reopened.read(id)
			if err != nil || v.Record.UUID != testUUID {
				t.Fatal("binding not durable")
			}
			status, err := ReadStatus(s.root, id)
			if err != nil || status.Binding != "bound" || status.Pending != "" {
				t.Fatal("still pending")
			}
			path, _ := s.recordPath(id)
			if receipt, err := readIntent(path + ".reconciled"); err != nil || receipt != a {
				t.Fatal("missing receipt")
			}
			if _, err = run(); !errors.Is(err, ErrReview) || calls != 1 {
				t.Fatal("review replayed")
			}
			// A later operation on the same UUID cannot inherit this consent.
			if err := s.write(path+".pending", newIntent(a), true); err != nil {
				t.Fatal(err)
			}
			if _, err = run(); !errors.Is(err, ErrReview) || calls != 1 {
				t.Fatal("stale approval was reusable")
			}
		})
	}
}

func TestReconcileFailsClosed(t *testing.T) {
	for _, fault := range []string{"action", "uuid", "review", "missing", "isolation", "owner", "replaced", "different state", "cancel", "pending changed", "rename failed"} {
		t.Run(fault, func(t *testing.T) {
			s, id, seen := pendingReview(t, "create")
			path, _ := s.recordPath(id)
			action, uuid, review := "create", testUUID, seen.Review
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			switch fault {
			case "action":
				action = "stop"
			case "uuid":
				uuid = "0aa15ca0-1604-441a-890e-92a0b24af906"
			case "review":
				review = "not-a-review"
			case "rename failed":
				if err := os.Mkdir(path+".reconciled", 0700); err != nil {
					t.Fatal(err)
				}
			}
			probe := func(context.Context, incuslocal.Record) (incuslocal.Status, error) {
				st := seen.Status
				switch fault {
				case "action", "uuid", "review":
					t.Fatal("invalid approval reached backend")
				case "missing":
					return st, incuslocal.ErrNotFound
				case "isolation":
					return st, incuslocal.ErrIsolation
				case "owner":
					st.Name = "other"
				case "replaced":
					st.UUID = "0aa15ca0-1604-441a-890e-92a0b24af906"
				case "different state":
					st.State = "running"
				case "cancel":
					cancel()
				case "pending changed":
					if err := s.write(path+".pending", newIntent("create"), false); err != nil {
						t.Fatal(err)
					}
				}
				return st, nil
			}
			if got, err := Reconcile(ctx, s.root, id, action, uuid, review, probe); err == nil || got != (Result{}) {
				t.Fatal("fault accepted")
			}
			status, err := ReadStatus(s.root, id)
			if err != nil || status.Pending != "create" {
				t.Fatal("failure dropped quarantine")
			}
			if fault != "rename failed" && status.Binding != "reserved" {
				t.Fatal("adopted unverified instance")
			}
			if _, err := s.Run(t.Context(), id, "start", backendTest{healthy}); !errors.Is(err, ErrPending) {
				t.Fatal("failure unlocked start")
			}
		})
	}
}

func TestInspectOffersNoReviewForIncompleteStart(t *testing.T) {
	s, id, _ := pendingReview(t, "start")
	got, err := s.Run(t.Context(), id, "inspect", backendTest{healthy})
	if err != nil || got.Status.State != "stopped" || got.Pending != "start" || got.Review != "" {
		t.Fatal("wrong postcondition offered a review")
	}
}
