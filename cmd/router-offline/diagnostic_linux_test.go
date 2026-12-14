package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"fnos-router/internal/incuslocal"
	"fnos-router/internal/offlinediag"
	"fnos-router/internal/offlinejournal"
)

type diagnosticGuest struct{ observedGuest }

func (diagnosticGuest) CheckCreate(context.Context, incuslocal.Record) error { return nil }
func (g diagnosticGuest) CreateOffline(ctx context.Context, r incuslocal.Record) (incuslocal.Status, error) {
	return g.Inspect(ctx, r)
}
func (diagnosticGuest) Stop(context.Context, incuslocal.Record) (incuslocal.Status, error) {
	return incuslocal.Status{}, incuslocal.ErrUncertain
}

func TestDiagnosticCLIRedaction(t *testing.T) {
	root := filepath.Join(t.TempDir(), "ledger")
	s, err := offlinejournal.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	id, err := s.Reserve(strings.Repeat("a", 64), "private-pool")
	if err != nil {
		t.Fatal(err)
	}
	guest := diagnosticGuest{}
	created, err := s.Run(t.Context(), id, "create", guest)
	if err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"diagnostic"}, {"diagnostic", id, "--output", root}, {"diagnostic", id, "--raw"}} {
		if err := execute(args); err == nil || err.Error() != help {
			t.Fatal("extra arguments accepted")
		}
	}
	if os.Geteuid() != 0 || os.Getuid() != 0 {
		if err := execute([]string{"diagnostic", id}); err == nil || !strings.Contains(err.Error(), "本地管理员") {
			t.Fatal("ordinary user passed access gate")
		}
	}
	blocked := []string{id, created.Status.UUID, root, "private-pool", "private error", strings.Repeat("a", 64), "review", "holdId", "receipt", "permission", "upgrade", "x86_64"}
	check := func(probe offlinejournal.Probe, state, pending string) {
		t.Helper()
		var out bytes.Buffer
		if err := writeDiagnostic(t.Context(), &out, root, id, probe); err != nil {
			t.Fatal(err)
		}
		for _, secret := range blocked {
			if secret != "" && strings.Contains(out.String(), secret) {
				t.Fatal("diagnostic not redacted")
			}
		}
		got, err := offlinediag.Parse(out.Bytes(), time.Now())
		if err != nil || got.Incus.State != state || got.Journal.Pending != pending || got.Journal.Binding != "bound" {
			t.Fatal("invalid observation")
		}
	}
	if err := writeDiagnostic(t.Context(), lostOutput{}, root, id, guest.Inspect); err == nil || err.Error() != "未能完整写出脱敏诊断" {
		t.Fatal("unredacted or unreported output failure")
	}
	check(func(ctx context.Context, r incuslocal.Record) (incuslocal.Status, error) {
		blocked = append(blocked, r.Secret, r.Marker())
		return guest.Inspect(ctx, r)
	}, "stopped", "not-seen")
	check(func(context.Context, incuslocal.Record) (incuslocal.Status, error) {
		return created.Status, errors.New("private error")
	}, "unknown", "not-seen")
	if _, err := s.Run(t.Context(), id, "stop", guest); !errors.Is(err, offlinejournal.ErrPending) {
		t.Fatal(err)
	}
	seen, err := s.Run(t.Context(), id, "inspect", guest)
	if err != nil || seen.Review == "" {
		t.Fatal("missing test fixture review")
	}
	held, err := offlinejournal.Hold(root)
	if err != nil {
		t.Fatal(err)
	}
	blocked = append(blocked, held.HoldID, seen.Review)
	check(func(context.Context, incuslocal.Record) (incuslocal.Status, error) {
		t.Fatal("live read during maintenance")
		return incuslocal.Status{}, nil
	}, "unknown", "stop")
}
