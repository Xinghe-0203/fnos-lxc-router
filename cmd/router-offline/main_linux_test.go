package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"fnos-router/internal/incuslocal"
	"fnos-router/internal/offlinejournal"
)

func TestStatusCLIIsLocalAdminOnly(t *testing.T) {
	id := strings.Repeat("a", 32)
	for _, args := range [][]string{{"status"}, {"status", id, "--clear"}, {"status", id, "--root", t.TempDir()}} {
		if err := execute(args); err == nil || err.Error() != help {
			t.Fatal("unexpected flag accepted")
		}
	}
	if os.Getuid() != 0 || os.Geteuid() != 0 {
		if err := execute([]string{"status", id}); err == nil || !strings.Contains(err.Error(), "本地管理员") {
			t.Fatal("ordinary user reached the journal")
		}
	}
}

func TestStatusCLIReportsOnlyLocalBinding(t *testing.T) {
	root := filepath.Join(t.TempDir(), "ledger")
	s, err := offlinejournal.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	id, err := s.Reserve(strings.Repeat("a", 64), "private-pool")
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := writeStatus(&out, root, id); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"source": "local-journal", "runtime": "not-checked", "id": id, "binding": "reserved"}
	var got map[string]string
	if json.Unmarshal(out.Bytes(), &got) != nil || !maps.Equal(got, want) {
		t.Fatal("unsafe or ambiguous status output")
	}
	out.Reset()
	if err := writeStatus(&out, root, "../"+id); err == nil || out.Len() != 0 {
		t.Fatal("printed unverified data")
	}
}

type observedGuest struct{ offlinejournal.Backend }

func (observedGuest) Inspect(_ context.Context, r incuslocal.Record) (incuslocal.Status, error) {
	return incuslocal.Status{ID: r.ID, Name: r.Name(), Arch: "x86_64", UUID: "0aa15ca0-1604-441a-890e-92a0b24af905", State: "stopped"}, nil
}

func TestCLIExplicitReconciliationOfLegacyIntent(t *testing.T) {
	root := filepath.Join(t.TempDir(), "ledger")
	s, err := offlinejournal.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	id, err := s.Reserve(strings.Repeat("a", 64), "private-pool")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, id+".json.pending"), []byte(`{"action":"create"}`), 0600); err != nil {
		t.Fatal(err)
	}
	guest := observedGuest{}
	seen, err := s.Run(t.Context(), id, "inspect", guest)
	if err != nil || seen.Review == "" {
		t.Fatal("no review")
	}
	args := []string{"reconcile", id, "create", seen.Status.UUID, seen.Review}
	if err := execute(args[:4]); err == nil || err.Error() != help {
		t.Fatal("review not required")
	}
	if os.Geteuid() != 0 || os.Getuid() != 0 {
		if err := execute(args); err == nil || !strings.Contains(err.Error(), "本地管理员") {
			t.Fatal("wrong privilege gate")
		}
	}
	var out bytes.Buffer
	if err := reconcile(t.Context(), &out, root, args, guest.Inspect); err != nil {
		t.Fatal(err)
	}
	var got offlinejournal.Result
	if json.Unmarshal(out.Bytes(), &got) != nil || got.Reconciled != "create" || got.Binding != "bound" || got.Status.UUID != seen.Status.UUID || got.Review != "" || strings.Contains(out.String(), "private-pool") {
		t.Fatal("unsafe or incomplete result")
	}
	out.Reset()
	if err := reconcile(t.Context(), &out, root, args, guest.Inspect); !errors.Is(err, offlinejournal.ErrReview) || out.Len() != 0 {
		t.Fatal("repeated confirmation")
	}
}
