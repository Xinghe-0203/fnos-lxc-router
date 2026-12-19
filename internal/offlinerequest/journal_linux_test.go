package offlinerequest_test

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"fnos-router/internal/incuslocal"
	"fnos-router/internal/offlinejournal"
	req "fnos-router/internal/offlinerequest"
)

// Only this test imports the admin packages. The real journal lives under
// t.TempDir; all guest observations and writes are in memory.
type guest struct {
	state         string
	writes, reads int
}

func (g *guest) CheckCreate(_ context.Context, r incuslocal.Record) error {
	g.reads++
	if r.Validate() != nil || r.UUID != "" || g.state != "" {
		return incuslocal.ErrConflict
	}
	return nil
}

func (g *guest) Inspect(_ context.Context, r incuslocal.Record) (incuslocal.Status, error) {
	g.reads++
	return incuslocal.Status{
		ID: r.ID, Name: r.Name(), UUID: "0aa15ca0-1604-441a-890e-92a0b24af905", State: g.state, Arch: "x86_64",
	}, nil
}

func (g *guest) CreateOffline(ctx context.Context, r incuslocal.Record) (incuslocal.Status, error) {
	g.writes++
	g.state = "stopped"
	return g.Inspect(ctx, r)
}

func (g *guest) StartOffline(ctx context.Context, r incuslocal.Record) (incuslocal.Status, error) {
	g.writes++
	g.state = "running"
	return g.Inspect(ctx, r)
}

func (g *guest) Stop(context.Context, incuslocal.Record) (incuslocal.Status, error) {
	g.writes++
	return incuslocal.Status{}, incuslocal.ErrUncertain
}

func TestValidationAndManualJournalOperationsStaySeparate(t *testing.T) {
	ctx := t.Context()
	root := filepath.Join(t.TempDir(), "ledger")
	store, err := offlinejournal.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	id, err := store.Reserve(strings.Repeat("a", 64), "test-pool")
	if err != nil {
		t.Fatal(err)
	}
	g := &guest{}
	// This serialized fixture supplies a synthetic generation. These separate
	// reads are NOT an atomic production source or a proposed second parser.
	local := req.Local{
		Read: func(ctx context.Context, a req.Action) (req.Snapshot, error) {
			st, e := offlinejournal.ReadStatus(root, id)
			if e != nil {
				return req.Snapshot{}, e
			}
			maint, e := offlinejournal.ReadMaintenance(root)
			if e != nil || st.Pending != "" || maint.Held {
				return req.Snapshot{}, req.ErrUnavailable
			}
			raw, e := os.ReadFile(filepath.Join(root, id+".json"))
			var data struct{ Record incuslocal.Record }
			if e != nil || json.Unmarshal(raw, &data) != nil || data.Record.Validate() != nil || data.Record.ID != id {
				return req.Snapshot{}, req.ErrUnavailable
			}
			r := data.Record
			view := req.Snapshot{
				Identity: sha256.Sum256([]byte("test-review-v1\x00" + r.Marker() + "\x00" + r.UUID)),
				Revision: uint64(g.writes) + 1, State: st.Binding, NoPending: true, Unheld: true,
			}
			switch a {
			case req.Status:
				// No guest probe for a local status check.
			case req.Create:
				if err := g.CheckCreate(ctx, r); err != nil {
					return req.Snapshot{}, err
				}
				view.State = "create-checked"
			case req.Start, req.Stop:
				view.State = offlinejournal.Diagnostic(ctx, root, id, g.Inspect).Incus.State
			default:
				return req.Snapshot{}, req.ErrUnavailable
			}
			return view, nil
		},
		Ask: func(_ context.Context, item req.Review) (req.Decision, error) {
			return req.Decision{Confirmed: true, Item: item}, nil
		},
	}
	check := func(a req.Action, l req.Local, want error) {
		t.Helper()
		reads, writes := g.reads, g.writes
		s, ticket, err := req.Open(ctx, a, l)
		if err != nil {
			t.Fatal(err)
		}
		body, err := req.Proposal(ticket, a)
		if err != nil || s.Submit(body) != nil || strings.Contains(string(body), id) {
			t.Fatal("bad proposal")
		}
		if err := s.Validate(ctx); err != want || g.writes != writes || (a == req.Status && g.reads != reads) {
			t.Fatalf("unexpected %s result or backend access: %v", a, err)
		}
	}
	check(req.Status, local, nil)
	check(req.Create, local, nil)
	if st, err := offlinejournal.ReadStatus(root, id); err != nil || st.Binding != "reserved" || st.Pending != "" {
		t.Fatal("validation changed the journal")
	}
	// Deliberately independent operator commands, not dispatched from the slot.
	if _, err := store.Run(ctx, id, "create", g); err != nil {
		t.Fatal(err)
	}
	check(req.Status, local, nil)
	check(req.Start, local, nil)
	if _, err := store.Run(ctx, id, "start", g); err != nil {
		t.Fatal(err)
	}
	check(req.Stop, local, nil)
	hold := local
	var holdID string
	hold.Ask = func(ctx context.Context, review req.Review) (req.Decision, error) {
		actual, err := offlinejournal.Hold(root)
		if err != nil {
			t.Fatal(err)
		}
		holdID = actual.HoldID
		return local.Ask(ctx, review)
	}
	check(req.Stop, hold, req.ErrUnavailable)
	if _, err := offlinejournal.Release(root, holdID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Run(ctx, id, "stop", g); !errors.Is(err, offlinejournal.ErrPending) {
		t.Fatal("uncertain stop not quarantined")
	}
	reads := g.reads
	for _, a := range []req.Action{req.Status, req.Create, req.Start, req.Stop} {
		if _, ticket, err := req.Open(ctx, a, local); err != req.ErrUnavailable || ticket != "" {
			t.Fatal("pending record reused")
		}
	}
	st, err := offlinejournal.ReadStatus(root, id)
	if err != nil || st.Pending != "stop" || g.writes != 3 || g.reads != reads {
		t.Fatal("pending action was probed, replayed or cleared")
	}
}
