package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"fnos-router/internal/lxclocal"
	"fnos-router/internal/offlinerequest"
)

func fixtureActive() activeRecord {
	return activeRecord{UID: "501", GID: "502", Dest: "/vol1/@appcenter/fnos-router", Data: "/vol1/@appdata/fnos-router", Version: "0.1.8", Manager: fixtureSHA, Service: strings.Repeat("34", 32), Phase: "active", Peer: "234", Receipt: "reply.1234", PID: 904}
}

func TestCanonicalEnrollment(t *testing.T) {
	r := fixtureActive()
	// Mirror the installer's anonymous identity embedding, not a second
	// serialization of the reviewer's local type.
	type identity struct{ UID, GID, Dest, Data, Version, Manager, Service string }
	wire, _ := json.Marshal(struct {
		identity
		Phase         string
		Peer, Receipt string
		PID           int
	}{
		identity{r.UID, r.GID, r.Dest, r.Data, r.Version, r.Manager, r.Service}, r.Phase, r.Peer, r.Receipt, r.PID,
	})
	if got, ok := decodeActive(wire); !ok || got != r {
		t.Fatalf("valid enrollment rejected: %s", wire)
	}
	for _, raw := range []string{"", string(wire) + "\n", strings.Repeat(" ", 2049), `{"extra":true,` + string(wire[1:]), `{"Phase":"active",` + string(wire[1:]), strings.Replace(string(wire), `"UID"`, `"uid"`, 1)} {
		if _, ok := decodeActive([]byte(raw)); ok {
			t.Fatal("accepted noncanonical record")
		}
	}
	for _, change := range []func(*activeRecord){
		func(r *activeRecord) { r.UID = "0" }, func(r *activeRecord) { r.GID = "0" }, func(r *activeRecord) { r.Peer = "0234" },
		func(r *activeRecord) { r.PID = 1 }, func(r *activeRecord) { r.PID = 234 }, func(r *activeRecord) { r.Manager = strings.ToUpper(r.Manager) },
		func(r *activeRecord) { r.Service = r.Manager }, func(r *activeRecord) { r.Service = strings.Repeat("0", 64) },
		func(r *activeRecord) { r.Version = "latest" }, func(r *activeRecord) { r.Receipt = "reply.1/../../test" },
		func(r *activeRecord) { r.Data = "/tmp/guest" }, func(r *activeRecord) { r.Dest = "/root" },
		func(r *activeRecord) { r.Phase = "launching" }, func(r *activeRecord) { r.Phase = "retired" }, func(r *activeRecord) { r.Phase = "idle" },
	} {
		bad := r
		change(&bad)
		raw, _ := json.Marshal(bad)
		if _, ok := decodeActive(raw); ok {
			t.Fatalf("accepted invalid record: %s", raw)
		}
	}
}

func TestReadyLeaseMustRemainHeld(t *testing.T) {
	dir := t.TempDir()
	test := func(text string, lock, correct bool) bool {
		t.Helper()
		w, err := os.CreateTemp(dir, "reply.")
		if err != nil {
			t.Fatal(err)
		}
		defer w.Close()
		if _, err = w.WriteString(text); err != nil {
			t.Fatal(err)
		}
		if lock && syscall.Flock(int(w.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
			t.Fatal("lock")
		}
		f, err := os.Open(w.Name())
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		info, _ := f.Stat()
		out, _ := w.Stat()
		if !correct {
			out, _ = os.Stat(dir)
		}
		return readyLease(f, info, out)
	}
	if !test("ready\n", true, true) || test("ready\n", false, true) || test("ready\n", true, false) || test("ready\nstopped\n", true, true) || test("other\n", true, true) {
		t.Fatal("incorrect stdout lease handling")
	}
	if err := os.Symlink(dir, filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	if _, ok := checkedFile(filepath.Join(dir, "link"), 0600, func(*os.File, os.FileInfo) bool { t.Fatal("symlink followed"); return true }); ok {
		t.Fatal("symlink")
	}
}

func TestInstalledArgumentsAndSessionRebinding(t *testing.T) {
	s := serviceSession{record: fixtureActive(), birth: "2233"}
	calls := 0
	read := func() (serviceSession, bool) { calls++; return s, true }
	args := []string{"--installed", fixtureSHA, "status", fixtureID}
	for _, bad := range [][]string{
		args[:3], append(args, "another"), {"--acceptance-input", fixtureSHA, "status", fixtureID},
		{"--installed", strings.ToUpper(fixtureSHA), "start", fixtureID},
		{"--installed", fixtureSHA, "create", fixtureID},
		{"--installed", fixtureSHA, "start", "new"},
		{"--installed", fixtureSHA, "prepared", fixtureID},
		{"--installed", fixtureSHA, "status", "/tmp/target"},
		{"--installed", fixtureSHA, "connect", fixtureID},
	} {
		if _, _, _, err := installedSelection(bad, read); !errors.Is(err, usage) {
			t.Fatal("malformed operator arguments accepted")
		}
	}
	if calls != 0 {
		t.Fatal("read before syntax checks")
	}
	if os.Getuid() != 0 && !errors.Is(run(t.Context(), args), offlinerequest.ErrUnavailable) {
		t.Fatal("nonroot accepted")
	}
	if _, _, _, err := installedSelection(args, func() (serviceSession, bool) { return s, false }); !errors.Is(err, offlinerequest.ErrUnavailable) {
		t.Fatal("missing lease accepted")
	}
	s.record.Manager = strings.Repeat("12", 32)
	if _, _, _, err := installedSelection(args, read); !errors.Is(err, offlinerequest.ErrUnavailable) {
		t.Fatal("unapproved digest accepted")
	}
	for _, drift := range []func(*serviceSession){
		func(s *serviceSession) { s.birth = "2234" }, func(s *serviceSession) { s.enrollment.inode++ },
		func(s *serviceSession) { s.receipt.changed.Sec++ }, func(s *serviceSession) { s.image.device++ },
		func(s *serviceSession) { s.record.Peer = "235" }, func(s *serviceSession) { s.record.Phase = "retired" },
	} {
		s = serviceSession{record: fixtureActive(), birth: "2233"}
		m, op, current, err := installedSelection(args, read)
		if err != nil || m.pid != 234 || m.uid != 501 || m.gid != 502 || op.Action != "status" || op.ID != fixtureID || !current() {
			t.Fatal("operator identity not matched")
		}
		drift(&s)
		if current() {
			t.Fatal("accepted prior session after change")
		}
	}
}

func TestInstalledSelectionNeverAuthorizesDispatch(t *testing.T) {
	for _, scenario := range []string{"confirmed", "declined", "changed-before", "changed-after"} {
		t.Run(scenario, func(t *testing.T) {
			s := serviceSession{record: fixtureActive(), birth: "153"}
			_, op, live, err := installedSelection([]string{"--installed", fixtureSHA, "start", fixtureID}, func() (serviceSession, bool) { return s, true })
			if err != nil {
				t.Fatal(err)
			}
			f := &fixtureBackend{op: op, before: lxclocal.Snapshot{Identity: [32]byte{20}, Revision: 5, State: "stopped"}}
			asked := 0
			term := terminal{backend: f, operation: op, stillSame: live,
				consume: func(string) error { return nil },
				rendezvous: func(ctx context.Context, _ time.Time, ticket string, handle handler) error {
					if scenario == "changed-before" {
						s.record.Phase = "idle"
					}
					proposal, _ := offlinerequest.Proposal(ticket, offlinerequest.Start)
					_, err := handle(ctx, proposal)
					return err
				},
				confirm: func(_ context.Context, r offlinerequest.Review) error {
					asked++
					if r.Target.Identity != f.before.Identity || r.Action != offlinerequest.Start {
						t.Fatal("wrong target")
					}
					if scenario == "changed-after" {
						s.receipt.inode++
					}
					if scenario == "declined" {
						return offlinerequest.ErrDeclined
					}
					return nil
				},
			}
			_, err = term.run(t.Context())
			if scenario == "confirmed" {
				if err != nil || f.dispatches != 1 || asked != 1 {
					t.Fatalf("unexpected confirmed result %d %d %v", f.dispatches, asked, err)
				}
			} else if err == nil || f.dispatches != 0 || (scenario == "changed-before" && asked != 0) {
				t.Fatalf("unexpected authorization %d %d %v", f.dispatches, asked, err)
			}
		})
	}
}
