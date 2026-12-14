package offlinejournal

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"fnos-router/internal/incuslocal"
)

const testUUID = "0aa15ca0-1604-441a-890e-92a0b24af905"

type backendTest struct {
	on func(string, incuslocal.Record) (incuslocal.Status, error)
}

func (b backendTest) CheckCreate(_ context.Context, r incuslocal.Record) error {
	_, err := b.on("check-create", r)
	return err
}
func (b backendTest) CreateOffline(_ context.Context, r incuslocal.Record) (incuslocal.Status, error) {
	return b.on("create", r)
}
func (b backendTest) Inspect(_ context.Context, r incuslocal.Record) (incuslocal.Status, error) {
	return b.on("inspect", r)
}
func (b backendTest) StartOffline(_ context.Context, r incuslocal.Record) (incuslocal.Status, error) {
	return b.on("start", r)
}
func (b backendTest) Stop(_ context.Context, r incuslocal.Record) (incuslocal.Status, error) {
	return b.on("stop", r)
}

func reserveTest(t *testing.T) (*Store, string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	s, e := Open(filepath.Join(dir, "ledger"))
	if e != nil {
		t.Fatal(e)
	}
	id, e := s.Reserve(strings.Repeat("a", 64), "pool")
	if e != nil {
		t.Fatal(e)
	}
	return s, id
}

func healthy(action string, r incuslocal.Record) (incuslocal.Status, error) {
	st := "stopped"
	if action == "start" {
		st = "running"
	}
	return incuslocal.Status{ID: r.ID, Name: r.Name(), UUID: testUUID, State: st}, nil
}

func TestLifecycleBindsIdentityAndWritesIntentFirst(t *testing.T) {
	s, id := reserveTest(t)
	record, _ := s.recordPath(id)
	var calls []string
	b := backendTest{func(a string, r incuslocal.Record) (incuslocal.Status, error) {
		calls = append(calls, a)
		want := a
		if a == "inspect" || a == "check-create" {
			want = ""
		}
		if pending, e := readIntent(record + ".pending"); e != nil || pending != want {
			t.Fatalf("not durable before action: %s %v", pending, e)
		}
		creating := a == "create" || a == "check-create"
		if (creating && r.UUID != "") || (!creating && r.UUID != testUUID) {
			t.Fatal("wrong record UUID")
		}
		return healthy(a, r)
	}}
	ctx := context.Background()
	for _, action := range []string{"create", "start", "stop"} {
		got, e := s.Run(ctx, id, action, b)
		if e != nil || got.Status.UUID != testUUID || got.Pending != "" {
			t.Fatalf("unexpected result: %v", e)
		}
		if _, e = os.Lstat(record + ".pending"); !errors.Is(e, os.ErrNotExist) {
			t.Fatal("successful operation leaves an intent")
		}
	}
	if _, e := s.Run(ctx, id, "create", b); !errors.Is(e, incuslocal.ErrRecord) {
		t.Fatalf("identity could be created again: %v", e)
	}
	// Stop must retain its dedicated safety checks: ordinary Inspect can
	// reject a running guest whose isolation could not be verified.
	if !slices.Equal(calls, []string{"check-create", "create", "inspect", "start", "stop"}) {
		t.Fatalf("unexpected backend order: %v", calls)
	}
}

func createdTest(t *testing.T) (*Store, string) {
	t.Helper()
	s, id := reserveTest(t)
	if _, err := s.Run(t.Context(), id, "create", backendTest{healthy}); err != nil {
		t.Fatal(err)
	}
	return s, id
}

func TestStartPreflightRejectsWithoutIntent(t *testing.T) {
	for _, tc := range []struct {
		name          string
		alter         func(*incuslocal.Status)
		readErr, want error
	}{
		{"already running", func(st *incuslocal.Status) { st.State = "running" }, nil, incuslocal.ErrState},
		{"unknown state", func(st *incuslocal.Status) { st.State = "" }, nil, incuslocal.ErrState},
		{"wrong id", func(st *incuslocal.Status) { st.ID = "other" }, nil, incuslocal.ErrOwnership},
		{"wrong name", func(st *incuslocal.Status) { st.Name = "other" }, nil, incuslocal.ErrOwnership},
		{"wrong uuid", func(st *incuslocal.Status) { st.UUID = "0aa15ca0-1604-441a-890e-92a0b24af906" }, nil, incuslocal.ErrOwnership},
		{"missing uuid", func(st *incuslocal.Status) { st.UUID = "" }, nil, incuslocal.ErrOwnership},
		{"read failed", nil, incuslocal.ErrUnavailable, incuslocal.ErrUnavailable},
		{"isolation failed", nil, incuslocal.ErrIsolation, incuslocal.ErrIsolation},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, id := createdTest(t)
			path, _ := s.recordPath(id)
			calls := 0
			b := backendTest{func(a string, r incuslocal.Record) (incuslocal.Status, error) {
				calls++
				if a != "inspect" {
					t.Fatalf("unexpected mutation: %s", a)
				}
				st, _ := healthy(a, r)
				if tc.alter != nil {
					tc.alter(&st)
				}
				return st, tc.readErr
			}}
			_, err := s.Run(t.Context(), id, "start", b)
			if calls != 1 || !errors.Is(err, tc.want) || errors.Is(err, ErrPending) {
				t.Fatalf("inspect calls=%d, error=%v", calls, err)
			}
			if _, err := os.Lstat(path + ".pending"); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("failed preflight left an intent")
			}
		})
	}
}

func TestStartPreflightHoldsLockAndHonorsCancellation(t *testing.T) {
	s, id := createdTest(t)
	other, err := Open(s.root)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	b := backendTest{func(a string, r incuslocal.Record) (incuslocal.Status, error) {
		if a != "inspect" {
			t.Fatalf("unexpected mutation: %s", a)
		}
		competing := make(chan error, 1)
		go func() {
			_, err := other.Run(t.Context(), id, "stop", backendTest{healthy})
			cancel()
			competing <- err
		}()
		if err := <-competing; !errors.Is(err, incuslocal.ErrBusy) {
			t.Fatalf("concurrent stop was not locked out: %v", err)
		}
		return healthy(a, r)
	}}
	if _, err := s.Run(ctx, id, "start", b); !errors.Is(err, context.Canceled) || errors.Is(err, ErrPending) {
		t.Fatal(err)
	}
	if _, err := other.Run(t.Context(), id, "start", backendTest{healthy}); err != nil {
		t.Fatalf("canceled read quarantined the record: %v", err)
	}
}

func TestStartFailureAfterPreflightPreservesIntent(t *testing.T) {
	for name, cause := range map[string]error{
		"changed state": incuslocal.ErrState,
		"canceled":      context.Canceled,
		"uncertain":     incuslocal.ErrUncertain,
	} {
		t.Run(name, func(t *testing.T) {
			s, id := createdTest(t)
			var calls []string
			b := backendTest{func(a string, r incuslocal.Record) (incuslocal.Status, error) {
				calls = append(calls, a)
				if a == "start" {
					return incuslocal.Status{}, cause
				}
				return healthy(a, r)
			}}
			if _, err := s.Run(t.Context(), id, "start", b); !errors.Is(err, ErrPending) || !errors.Is(err, cause) {
				t.Fatal(err)
			}
			reopened, err := Open(s.root)
			if err != nil {
				t.Fatal(err)
			}
			for _, a := range []string{"start", "stop", "inspect", "start"} {
				got, err := reopened.Run(t.Context(), id, a, b)
				if a == "inspect" {
					if err != nil || got.Pending != "start" {
						t.Fatalf("lost pending start: %v", err)
					}
				} else if !errors.Is(err, ErrPending) {
					t.Fatalf("pending start did not block %s: %v", a, err)
				}
			}
			if !slices.Equal(calls, []string{"inspect", "start", "inspect"}) {
				t.Fatalf("unexpected backend order: %v", calls)
			}
		})
	}
}

func TestUncertainResultStaysReadOnlyAcrossReopen(t *testing.T) {
	s, id := reserveTest(t)
	n := 0
	b := backendTest{func(a string, r incuslocal.Record) (incuslocal.Status, error) {
		if a == "inspect" || a == "check-create" {
			return healthy(a, r)
		}
		n++
		return incuslocal.Status{}, incuslocal.ErrUncertain
	}}
	ctx := context.Background()
	if _, e := s.Run(ctx, id, "create", b); !errors.Is(e, incuslocal.ErrUncertain) {
		t.Fatal(e)
	}
	reopened, e := Open(s.root)
	if e != nil {
		t.Fatal(e)
	}
	got, e := reopened.Run(ctx, id, "inspect", b)
	if e != nil || got.Pending != "create" {
		t.Fatalf("lost pending record: %v", e)
	}
	for _, action := range []string{"create", "start", "stop"} {
		if _, e := reopened.Run(ctx, id, action, b); !errors.Is(e, ErrPending) {
			t.Fatalf("allowed second mutation: %v", e)
		}
	}
	if n != 1 {
		t.Fatalf("called backend %d times", n)
	}
}

func TestWrongIdentityLeavesIntentAndPreservesRecord(t *testing.T) {
	s, id := reserveTest(t)
	b := backendTest{func(a string, r incuslocal.Record) (incuslocal.Status, error) {
		st, e := healthy(a, r)
		st.Name = "other-instance"
		return st, e
	}}
	if _, e := s.Run(context.Background(), id, "create", b); !errors.Is(e, ErrPending) {
		t.Fatal(e)
	}
	v, e := s.read(id)
	if e != nil || v.Record.UUID != "" {
		t.Fatal("wrong identity was adopted")
	}
}

func TestUnsafeAndLockedFilesAreRejected(t *testing.T) {
	s, id := reserveTest(t)
	ctx := context.Background()
	b := backendTest{func(_ string, _ incuslocal.Record) (incuslocal.Status, error) {
		t.Fatal("storage error must prevent backend access")
		return incuslocal.Status{}, nil
	}}
	f, e := s.lock()
	if e != nil {
		t.Fatal(e)
	}
	if _, e := s.Run(ctx, id, "create", b); !errors.Is(e, incuslocal.ErrBusy) {
		t.Fatal(e)
	}
	f.Close()
	p, _ := s.recordPath(id)
	if e = os.Symlink(p, p+".pending"); e != nil {
		t.Fatal(e)
	}
	if _, e := s.Run(ctx, id, "create", b); !errors.Is(e, ErrStore) {
		t.Fatal(e)
	}
	if _, e := s.Run(ctx, "../outside", "create", b); !errors.Is(e, incuslocal.ErrRecord) {
		t.Fatal(e)
	}
}

func TestCreatePreflightCannotQuarantineOrBypassLock(t *testing.T) {
	for _, cause := range []error{incuslocal.ErrUnavailable, incuslocal.ErrNotFound, incuslocal.ErrConflict, incuslocal.ErrPolicy, context.Canceled} {
		t.Run(cause.Error(), func(t *testing.T) {
			s, id := reserveTest(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			calls := 0
			b := backendTest{func(a string, r incuslocal.Record) (incuslocal.Status, error) {
				calls++
				if a != "check-create" || r.ID != id || r.UUID != "" {
					t.Fatalf("unexpected operation: %s", a)
				}
				if _, err := ReadStatus(s.root, id); !errors.Is(err, incuslocal.ErrBusy) {
					t.Fatalf("preflight is not holding the journal lock: %v", err)
				}
				if cause == context.Canceled {
					cancel()
					return incuslocal.Status{}, nil
				}
				return incuslocal.Status{}, cause
			}}
			if _, err := s.Run(ctx, id, "create", b); !errors.Is(err, cause) || errors.Is(err, ErrPending) || calls != 1 {
				t.Fatalf("calls=%d err=%v", calls, err)
			}
			st, err := ReadStatus(s.root, id)
			if err != nil || st.Binding != "reserved" || st.Pending != "" {
				t.Fatalf("read-only refusal left intent: %+v %v", st, err)
			}
			// A new, explicit request still performs the entire creation
			// sequence. The journal must not have consumed the reservation.
			if _, err := s.Run(t.Context(), id, "create", backendTest{healthy}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestCreateChangedAfterPreflightRemainsQuarantined(t *testing.T) {
	s, id := reserveTest(t)
	var calls []string
	b := backendTest{func(a string, r incuslocal.Record) (incuslocal.Status, error) {
		calls = append(calls, a)
		if a == "check-create" {
			return incuslocal.Status{}, nil
		}
		return incuslocal.Status{}, incuslocal.ErrConflict
	}}
	if _, err := s.Run(t.Context(), id, "create", b); !errors.Is(err, ErrPending) || !errors.Is(err, incuslocal.ErrConflict) {
		t.Fatalf("missing quarantine: %v", err)
	}
	s, err := Open(s.root)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Run(t.Context(), id, "create", b); !errors.Is(err, ErrPending) || !slices.Equal(calls, []string{"check-create", "create"}) {
		t.Fatalf("duplicate creation: %v %v", err, calls)
	}
}
