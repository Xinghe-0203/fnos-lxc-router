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

func TestPanelCLIOnlyForLocalAdminAndSettledGuest(t *testing.T) {
	root := filepath.Join(t.TempDir(), "ledger")
	store, err := offlinejournal.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	g := diagnosticGuest{}
	reserve := func() string {
		id, err := store.Reserve(strings.Repeat("f", 64), "fixture-pool")
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	id := reserve()
	for _, cmd := range []string{"panel-pin", "panel-sample"} {
		for _, args := range [][]string{{cmd}, {cmd, id, root}} {
			if err := execute(args); err == nil || err.Error() != help {
				t.Fatal("accepted extra argument or missing ID")
			}
		}
		if os.Getuid() != 0 || os.Geteuid() != 0 {
			if err := execute([]string{cmd, id}); err == nil || !strings.Contains(err.Error(), "本地管理员") {
				t.Fatal("ordinary user reached helper")
			}
		}
	}
	refuse := func(probe offlinejournal.Probe) {
		t.Helper()
		for _, pin := range []bool{true, false} {
			var out bytes.Buffer
			if err := writePanelObservation(t.Context(), &out, root, id, pin, probe); err == nil || out.Len() != 0 ||
				strings.Contains(err.Error(), "provider-detail") {
				t.Fatal("unverified or sensitive output")
			}
		}
	}
	never := func(context.Context, incuslocal.Record) (incuslocal.Status, error) {
		t.Fatal("unexpected live read")
		return incuslocal.Status{}, nil
	}
	refuse(never)
	if _, err := store.Run(t.Context(), id, "create", g); err != nil {
		t.Fatal(err)
	}
	var pin, line bytes.Buffer
	if err := writePanelObservation(t.Context(), &pin, root, id, true, g.Inspect); err != nil || pin.Len() != 65 {
		t.Fatal("no pin")
	}
	var private []string
	probe := func(ctx context.Context, r incuslocal.Record) (incuslocal.Status, error) {
		private = []string{r.Secret, r.Marker(), r.ID, r.Name(), r.UUID, r.Pool, r.Fingerprint, root}
		return g.Inspect(ctx, r)
	}
	if err := writePanelObservation(t.Context(), &line, root, id, false, probe); err != nil {
		t.Fatal(err)
	}
	if got, err := offlinediag.ParsePanel(pin.Bytes(), line.Bytes(), time.Now()); err != nil || got.Incus.State != "stopped" {
		t.Fatal("not the same instance")
	}
	for _, item := range private {
		if item == "" || strings.Contains(line.String(), item) || strings.Contains(pin.String(), item) {
			t.Fatal("identity escaped handoff")
		}
	}
	other := reserve()
	if _, err := store.Run(t.Context(), other, "create", g); err != nil {
		t.Fatal(err)
	}
	var otherPin bytes.Buffer
	if err := writePanelObservation(t.Context(), &otherPin, root, other, true, g.Inspect); err != nil || bytes.Equal(pin.Bytes(), otherPin.Bytes()) {
		t.Fatal("distinct reservations share a pin")
	}
	if _, err := offlinediag.ParsePanel(otherPin.Bytes(), line.Bytes(), time.Now()); err == nil {
		t.Fatal("cross-guest sample accepted")
	}
	if err := writePanelObservation(t.Context(), lostOutput{}, root, id, false, g.Inspect); err == nil {
		t.Fatal("lost output accepted")
	}
	refuse(func(ctx context.Context, r incuslocal.Record) (incuslocal.Status, error) {
		st, err := g.Inspect(ctx, r)
		st.UUID = "0aa15ca0-1604-441a-890e-92a0b24af906"
		return st, err
	})
	refuse(func(ctx context.Context, r incuslocal.Record) (incuslocal.Status, error) {
		st, _ := g.Inspect(ctx, r)
		return st, errors.New("provider-detail")
	})
	held, err := offlinejournal.Hold(root)
	if err != nil {
		t.Fatal(err)
	}
	refuse(never)
	if _, err := offlinejournal.Release(root, held.HoldID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Run(t.Context(), id, "stop", g); !errors.Is(err, offlinejournal.ErrPending) {
		t.Fatal("missing pending fixture")
	}
	refuse(never)
}
