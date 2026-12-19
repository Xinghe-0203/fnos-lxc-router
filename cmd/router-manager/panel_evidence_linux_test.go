package main

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"fnos-router/internal/offlinediag"
)

const syntheticSubject = "00000000000000000000000000000000000000000000000000000000000000ab"

func panelFixture(t *testing.T, state string) (panelReader, time.Time) {
	t.Helper()
	r := panelReader{run: t.TempDir(), owner: uint32(os.Geteuid()), group: uint32(os.Getegid())}
	write := func(name string, b []byte) {
		path := filepath.Join(r.run, name)
		if err := os.WriteFile(path, b, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0640); err != nil {
			t.Fatal(err)
		}
	}
	if state == "missing" {
		return r, time.Now()
	}
	write(pinFile, []byte(syntheticSubject+"\n"))
	if state == "no-sample" {
		return r, time.Now()
	}
	var stat syscall.Stat_t
	if err := syscall.Lstat(filepath.Join(r.run, pinFile), &stat); err != nil {
		t.Fatal(err)
	}
	// Virtual provider clock: the expected identity was committed first.
	at := time.UnixMilli(stat.Ctim.Nano()/int64(time.Millisecond) + 10)
	s := offlinediag.Unknown()
	s.ObservedAtMS = at.UnixMilli()
	s.Incus.State = state
	s.Journal = offlinediag.Journal{Binding: "bound", Pending: "not-seen"}
	line, err := offlinediag.EncodePanel(syntheticSubject, s, at)
	if err != nil {
		t.Fatal(err)
	}
	write(sampleFile, line)
	return r, at
}

func TestPanelReaderEvidenceGates(t *testing.T) {
	for _, mode := range []string{"running", "stopped", "missing", "no-sample", "expired", "future", "wrong-user", "wrong-group",
		"unsafe-base", "linked-base", "pin-readable", "sample-writable", "pin-hardlink", "sample-symlink", "other-instance",
		"pin-not-earlier", "oversized", "fifo", "incomplete"} {
		t.Run(mode, func(t *testing.T) {
			state := "running"
			if mode == "missing" || mode == "no-sample" || mode == "stopped" {
				state = mode
			}
			r, at := panelFixture(t, state)
			pin, sample := filepath.Join(r.run, pinFile), filepath.Join(r.run, sampleFile)
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			want := noPanelEvidence("untrusted")
			checked := at.Add(time.Second)
			switch mode {
			case "running", "stopped":
				want = guestObservation{Source: "operator-snapshot", State: state, Reason: "observed", ObservedAtMS: at.UnixMilli(), CheckedAtMS: checked.UnixMilli()}
			case "missing":
				want = noPanelEvidence("not-configured")
			case "no-sample":
				want = noPanelEvidence("no-sample")
			case "expired":
				checked = at.Add(offlinediag.MaxAge)
				want = noPanelEvidence("invalid-or-expired")
			case "future":
				checked = at.Add(-time.Millisecond)
				want = noPanelEvidence("invalid-or-expired")
			case "wrong-user":
				r.owner++
			case "wrong-group":
				r.group++
			case "unsafe-base":
				must(os.Chmod(r.run, 0770))
			case "linked-base":
				link := filepath.Join(t.TempDir(), "link")
				must(os.Symlink(r.run, link))
				r.run = link
			case "pin-readable":
				must(os.Chmod(pin, 0644))
			case "sample-writable":
				must(os.Chmod(sample, 0660))
			case "pin-hardlink":
				must(os.Link(pin, pin+".copy"))
			case "sample-symlink":
				must(os.Rename(sample, sample+".real"))
				must(os.Symlink(sample+".real", sample))
			case "other-instance":
				must(os.WriteFile(pin, []byte(strings.Repeat("c", 64)+"\n"), 0640))
				want = noPanelEvidence("invalid-or-expired")
			case "pin-not-earlier":
				data, err := os.ReadFile(sample)
				must(err)
				snap, err := offlinediag.ParsePanel([]byte(syntheticSubject+"\n"), data, at)
				must(err)
				snap.ObservedAtMS -= 10
				data, err = offlinediag.EncodePanel(syntheticSubject, snap, at)
				must(err)
				must(os.WriteFile(sample, data, 0640))
				want = noPanelEvidence("invalid-or-expired")
			case "oversized":
				must(os.WriteFile(sample, make([]byte, offlinediag.PanelMaxBytes+1), 0640))
			case "fifo":
				must(os.Rename(sample, sample+".base"))
				if err := syscall.Mkfifo(sample, 0640); err == syscall.EPERM || err == syscall.ENOTSUP {
					t.Skip("no FIFO fixtures")
				} else {
					must(err)
				}
			case "incomplete":
				must(os.WriteFile(sample, []byte("{}\n"), 0640))
				want = noPanelEvidence("invalid-or-expired")
			}
			got := r.observe(func() time.Time { return checked })
			if got != want {
				t.Fatalf("unexpected projection: %+v", got)
			}
		})
	}
}

func TestPanelEvidenceThroughFPKRoute(t *testing.T) {
	const prefix = "/app/fnos-router"
	s, err := NewServer(Config{Root: t.TempDir(), Key: testKey, Gateway: true, Prefix: prefix, Runtime: "lxc", fpk: true})
	if err != nil {
		t.Fatal(err)
	}
	defer s.cancelJobs()
	r, at := panelFixture(t, "running")
	calls := 0
	now := at
	s.panelRead = func() guestObservation {
		calls++
		return r.observe(func() time.Time { return now })
	}
	read := func() guestObservation {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest("GET", prefix+"/api/v1/instances", nil)
		req.Header.Set("X-Trim-Isadmin", "true")
		req.Header.Set("Authorization", "Bearer "+testKey)
		s.ServeHTTP(rec, req)
		var v struct {
			Runtime, InstanceControl string
			Instances                []json.RawMessage
			Guest                    guestObservation
		}
		if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &v) != nil || v.Runtime != "lxc" || v.InstanceControl != "unavailable" || v.Instances == nil || len(v.Instances) > 0 {
			t.Fatal("untrusted or actionable guest list")
		}
		for _, marker := range []string{r.run, syntheticSubject, testKey, "journal", "subject", "uuid", "pending", "connected", "trialId"} {
			if strings.Contains(rec.Body.String(), marker) {
				t.Fatal("private identity or action leaked")
			}
		}
		return v.Guest
	}
	if got := read(); got.State != "running" || got.Source != "operator-snapshot" || got.ObservedAtMS != at.UnixMilli() {
		t.Fatal("no observation")
	}
	now = at.Add(offlinediag.MaxAge)
	if got := read(); got != noPanelEvidence("invalid-or-expired") {
		t.Fatal("stale status reused")
	}
	s.cfg.fpk = false
	if got := read(); got != noPanelEvidence("standalone") {
		t.Fatal("standalone accessed FPK observation")
	}
	s.cfg.Demo = true
	if got := read(); got != noPanelEvidence("demo") || calls != 2 {
		t.Fatal("simulation accessed FPK observation")
	}
}
