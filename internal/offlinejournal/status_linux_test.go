package offlinejournal

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"fnos-router/internal/incuslocal"
)

func TestReadStatusDoesNotInitializeOrRepair(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "ledger")
	id := strings.Repeat("a", 32)
	for _, missing := range []string{root, filepath.Join(root, ".lock")} {
		if got, err := ReadStatus(root, id); !errors.Is(err, ErrStore) || got != (LocalStatus{}) {
			t.Fatalf("accepted incomplete journal: %+v %v", got, err)
		}
		if _, err := os.Lstat(missing); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("status created a missing directory or lock")
		}
		if missing == root {
			if _, err := Open(root); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestReadStatusRejectsBusyOrInvalidJournal(t *testing.T) {
	s, id := reserveTest(t)
	assertClosed := func(id string, want error) {
		t.Helper()
		if got, err := ReadStatus(s.root, id); !errors.Is(err, want) || got != (LocalStatus{}) {
			t.Fatalf("returned unverified journal data: %+v %v", got, err)
		}
	}
	w, err := s.lock()
	if err != nil {
		t.Fatal(err)
	}
	assertClosed(id, incuslocal.ErrBusy)
	w.Close()
	assertClosed("../"+id, incuslocal.ErrRecord)
	path, _ := s.recordPath(id)
	if err := os.Symlink(path, path+".pending"); err != nil {
		t.Fatal(err)
	}
	assertClosed(id, ErrStore)
}

func TestReadStatusNeverAdoptsOrResolvesPending(t *testing.T) {
	for _, action := range []string{"create", "start", "stop"} {
		t.Run(action, func(t *testing.T) {
			s, id := reserveTest(t)
			want := LocalStatus{Source: "local-journal", Runtime: "not-checked", ID: id, Binding: "reserved"}
			check := func() {
				t.Helper()
				if got, err := ReadStatus(s.root, id); err != nil || got != want {
					t.Fatalf("journal mismatch: %+v %v", got, err)
				}
			}
			check()
			if action != "create" {
				if _, err := s.Run(t.Context(), id, "create", backendTest{healthy}); err != nil {
					t.Fatal(err)
				}
				want.Binding = "bound"
				check()
			}
			writes := 0
			b := backendTest{func(a string, r incuslocal.Record) (incuslocal.Status, error) {
				if a == "inspect" || a == "check-create" {
					return healthy(a, r)
				}
				writes++
				return incuslocal.Status{}, incuslocal.ErrUncertain
			}}
			if _, err := s.Run(t.Context(), id, action, b); !errors.Is(err, ErrPending) {
				t.Fatal(err)
			}
			want.Pending = action
			check()
			got, err := s.Run(t.Context(), id, "inspect", b)
			if err != nil || got.Pending != action || got.Binding != want.Binding || got.Status.UUID != testUUID {
				t.Fatalf("inspect confused observation and binding: %+v %v", got, err)
			}
			check()
			if _, err := s.Run(t.Context(), id, action, b); !errors.Is(err, ErrPending) || writes != 1 {
				t.Fatalf("read allowed replay: %d writes, err=%v", writes, err)
			}
		})
	}
}

func TestInspectRejectsUnverifiedReadback(t *testing.T) {
	s, id := createdTest(t)
	for _, tc := range []struct {
		name      string
		change    func(*incuslocal.Status)
		err, want error
	}{
		{"different ID", func(st *incuslocal.Status) { st.ID = "other" }, nil, incuslocal.ErrOwnership},
		{"different name", func(st *incuslocal.Status) { st.Name = "other" }, nil, incuslocal.ErrOwnership},
		{"replacement", func(st *incuslocal.Status) { st.UUID = "0aa15ca0-1604-441a-890e-92a0b24af906" }, nil, incuslocal.ErrOwnership},
		{"missing UUID", func(st *incuslocal.Status) { st.UUID = "" }, nil, incuslocal.ErrOwnership},
		{"unstable", func(st *incuslocal.Status) { st.State = "starting" }, nil, incuslocal.ErrState},
		{"stale observation", nil, context.Canceled, context.Canceled},
		{"backend refused", nil, incuslocal.ErrOwnership, incuslocal.ErrOwnership},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := backendTest{func(a string, r incuslocal.Record) (incuslocal.Status, error) {
				if a != "inspect" {
					t.Fatalf("unexpected mutation: %s", a)
				}
				st, _ := healthy(a, r)
				if tc.change != nil {
					tc.change(&st)
				}
				return st, tc.err
			}}
			if got, err := s.Run(t.Context(), id, "inspect", b); !errors.Is(err, tc.want) || got != (Result{}) {
				t.Fatalf("returned stale state: %+v %v", got, err)
			}
		})
	}
	s, id = reserveTest(t)
	b := backendTest{func(a string, r incuslocal.Record) (incuslocal.Status, error) {
		st, _ := healthy(a, r)
		st.UUID = "malformed"
		return st, nil
	}}
	if got, err := s.Run(t.Context(), id, "inspect", b); !errors.Is(err, incuslocal.ErrOwnership) || got != (Result{}) {
		t.Fatalf("invalid UUID on reservation: %+v %v", got, err)
	}
}
