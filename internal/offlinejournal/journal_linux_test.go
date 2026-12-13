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

const testUUID = "0aa15ca0-1604-441a-890e-92a0b24af905"

type backendTest struct {
	on func(string, incuslocal.Record) (incuslocal.Status, error)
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
	b := backendTest{func(a string, r incuslocal.Record) (incuslocal.Status, error) {
		if pending, e := readIntent(record + ".pending"); e != nil || pending != a {
			t.Fatalf("not durable before action: %s %v", pending, e)
		}
		if (a == "create" && r.UUID != "") || (a != "create" && r.UUID != testUUID) {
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
}

func TestUncertainResultStaysReadOnlyAcrossReopen(t *testing.T) {
	s, id := reserveTest(t)
	n := 0
	b := backendTest{func(a string, r incuslocal.Record) (incuslocal.Status, error) {
		if a == "inspect" {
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
