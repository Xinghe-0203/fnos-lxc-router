package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"fnos-router/internal/incuslocal"
	"fnos-router/internal/offlinejournal"
)

func TestMaintenanceCLIRequiresLocalAdmin(t *testing.T) {
	for _, a := range [][]string{{}, {"--force"}, {"hold", "ttl"}, {"release"}, {"status", "--root", t.TempDir()}, {"release", "id", "extra"}} {
		if err := execute(append([]string{"maintenance"}, a...)); err == nil || err.Error() != help {
			t.Fatal("accepted unsupported maintenance CLI")
		}
	}
	if os.Getuid() != 0 || os.Geteuid() != 0 {
		for _, a := range [][]string{{"hold"}, {"status"}, {"release", strings.Repeat("1", 32)}} {
			if err := execute(append([]string{"maintenance"}, a...)); err == nil || !strings.Contains(err.Error(), "本地管理员") {
				t.Fatal("ordinary user reached maintenance")
			}
		}
	}
}

type lostOutput struct{}

func (lostOutput) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestMaintenanceLostOutputAndRedaction(t *testing.T) {
	root := filepath.Join(t.TempDir(), "ledger")
	write := func(w io.Writer, args ...string) error { return parseMaintenance(args).write(w, root) }
	if err := write(lostOutput{}, "hold"); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatal("failed to report lost response")
	}
	var out bytes.Buffer
	if err := write(&out, "status"); err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if json.Unmarshal(out.Bytes(), &got) != nil || len(got) != 4 || got["scope"] != "router-offline" || got["runtime"] != "not-checked" || got["held"] != true {
		t.Fatal("unsafe or ambiguous maintenance status")
	}
	id, ok := got["holdId"].(string)
	if !ok || len(id) != 32 {
		t.Fatal("cannot recover hold")
	}
	out.Reset()
	if err := write(&out, "release", "wrong"); !errors.Is(err, offlinejournal.ErrHoldID) || out.Len() != 0 {
		t.Fatal("invalid release produced an approval")
	}
	if err := write(lostOutput{}, "release", id); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatal("failed to report lost release response")
	}
	if err := write(&out, "status"); err != nil || strings.TrimSpace(out.String()) != `{"scope":"router-offline","runtime":"not-checked","held":false}` {
		t.Fatal("stale ID or misleading release result")
	}
}

type activeWriter struct {
	offlinejournal.Backend
	check func()
}

func (w activeWriter) CheckCreate(context.Context, incuslocal.Record) error {
	w.check()
	return incuslocal.ErrUnavailable
}

func TestMaintenanceAcrossProcesses(t *testing.T) {
	// Only this test executable accepts an isolated working directory.
	// Production has no path/UID override or backdoor to the CLI.
	if flag.Arg(0) == "hold-fixture" {
		dir, err := os.Getwd()
		if err != nil {
			t.Fatal(err)
		}
		root := filepath.Join(dir, "ledger")
		args := flag.Args()[1:]
		if args[0] == "busy" {
			if err := parseMaintenance([]string{"hold"}).write(io.Discard, root); !errors.Is(err, incuslocal.ErrBusy) {
				t.Fatal("simultaneous hold accepted")
			}
			return
		}
		if err := parseMaintenance(args).write(os.Stdout, root); err != nil {
			t.Fatal(err)
		}
		return
	}
	dir := t.TempDir()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	peer := func(args ...string) offlinejournal.MaintenanceStatus {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), exe, append([]string{"-test.run=^TestMaintenanceAcrossProcesses$", "--", "hold-fixture"}, args...)...)
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("maintenance process: %v: %s", err, out)
		}
		var st offlinejournal.MaintenanceStatus
		line, _, _ := bytes.Cut(out, []byte("\n"))
		if args[0] != "busy" && json.Unmarshal(line, &st) != nil {
			t.Fatal("no maintenance response")
		}
		return st
	}
	root := filepath.Join(dir, "ledger")
	s, err := offlinejournal.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	reserve := func() (string, error) { return s.Reserve(strings.Repeat("a", 64), "pool") }
	id, err := reserve()
	if err != nil {
		t.Fatal(err)
	}
	// A competing process must be rejected even during a read-side preflight.
	if _, err := s.Run(t.Context(), id, "create", activeWriter{check: func() { peer("busy") }}); !errors.Is(err, incuslocal.ErrUnavailable) {
		t.Fatal("writer preflight not exercised")
	}
	held := peer("hold")
	if !held.Held || held.HoldID == "" || peer("status") != held {
		t.Fatal("hold did not survive process exit")
	}
	if _, err := reserve(); !errors.Is(err, offlinejournal.ErrHeld) {
		t.Fatal("pre-opened writer bypassed hold")
	}
	if peer("release", held.HoldID).Held {
		t.Fatal("release failed")
	}
	if _, err := reserve(); err != nil {
		t.Fatal("writer failed after release")
	}
}
