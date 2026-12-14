package offlinejournal

import (
	"context"
	"crypto/sha256"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"fnos-router/internal/incuslocal"
	"fnos-router/internal/offlinediag"
)

type cellImage struct {
	hash  [32]byte
	mode  os.FileMode
	inode uint64
	mtime int64
}

func ledgerImage(t *testing.T, root string) map[string]cellImage {
	t.Helper()
	files, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.Lstat(root)
	if err != nil {
		t.Fatal(err)
	}
	result := map[string]cellImage{".": {mode: dir.Mode(), inode: dir.Sys().(*syscall.Stat_t).Ino, mtime: dir.ModTime().UnixNano()}}
	for _, f := range files {
		info, err := f.Info()
		if err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(filepath.Join(root, f.Name()))
		if err != nil {
			t.Fatal(err)
		}
		result[f.Name()] = cellImage{sha256.Sum256(b), info.Mode(), info.Sys().(*syscall.Stat_t).Ino, info.ModTime().UnixNano()}
	}
	return result
}

func TestDiagnosticReadOnlyUnderOneLock(t *testing.T) {
	for _, mode := range []string{"running", "stopped", "maintenance", "released", "pending", "reserved"} {
		t.Run(mode, func(t *testing.T) {
			s, id := createdTest(t)
			wantState, wantBinding, wantPending := "unknown", "bound", "not-seen"
			switch mode {
			case "running", "stopped":
				wantState = mode
			case "maintenance", "released":
				st, err := Hold(s.root)
				if err != nil {
					t.Fatal(err)
				}
				if mode == "released" {
					if _, err := Release(s.root, st.HoldID); err != nil {
						t.Fatal(err)
					}
					wantState = "stopped"
				}
			case "pending":
				s, id, _ = pendingReview(t, "stop")
				wantPending = "stop"
			case "reserved":
				s, id = reserveTest(t)
				wantBinding = "reserved"
			}
			before := ledgerImage(t, s.root)
			calls := 0
			out := Diagnostic(t.Context(), s.root, id, func(ctx context.Context, r incuslocal.Record) (incuslocal.Status, error) {
				calls++
				if r.UUID != testUUID || r.ID != id || wantState == "unknown" {
					t.Fatal("unverified read requested")
				}
				if end, ok := ctx.Deadline(); !ok || time.Until(end) > 5*time.Second {
					t.Fatal("unbounded observation")
				}
				if _, err := ReadStatus(s.root, id); err != nil {
					t.Fatal("not a shared reader")
				}
				if _, err := Hold(s.root); !errors.Is(err, incuslocal.ErrBusy) {
					t.Fatal("writer overlapped observation")
				}
				return incuslocal.Status{ID: id, Name: r.Name(), Arch: "x86_64", UUID: r.UUID, State: wantState}, nil
			})
			if (wantState == "unknown" && calls != 0) || (wantState != "unknown" && calls != 1) {
				t.Fatal("wrong read count")
			}
			if out.Incus.State != wantState || out.Journal.Binding != wantBinding || out.Journal.Pending != wantPending {
				t.Fatalf("bad projection: %+v", out)
			}
			if _, err := offlinediag.Encode(out, time.Now()); err != nil {
				t.Fatal(err)
			}
			if !maps.Equal(before, ledgerImage(t, s.root)) {
				t.Fatal("diagnostic changed files or permissions")
			}
		})
	}
}

func TestDiagnosticUntrustedEvidenceStaysUnknown(t *testing.T) {
	for _, mode := range []string{"lost", "uuid", "owner", "arch", "unknown state", "canceled", "drift", "busy", "unsafe permissions", "bad record", "bad marker", "missing UUID", "duplicate", "pending conflict"} {
		t.Run(mode, func(t *testing.T) {
			s, id := createdTest(t)
			path, _ := s.recordPath(id)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			write := func(file, body string) {
				if err := os.WriteFile(file, []byte(body), 0600); err != nil {
					t.Fatal(err)
				}
			}
			shouldCall := false
			switch mode {
			case "busy":
				lock, err := s.lock()
				if err != nil {
					t.Fatal(err)
				}
				defer lock.Close()
			case "unsafe permissions":
				if err := os.Chmod(path, 0644); err != nil {
					t.Fatal(err)
				}
			case "bad record":
				write(path, `{"record":{}}`)
			case "bad marker":
				write(filepath.Join(s.root, holdFile), `""`)
			case "missing UUID":
				v, err := s.read(id)
				if err != nil {
					t.Fatal(err)
				}
				v.Record.UUID = ""
				if err := s.write(path, v, false); err != nil {
					t.Fatal(err)
				}
			case "duplicate":
				write(path+".pending", `{"action":"create","action":"stop"}`)
			case "pending conflict":
				s, id = reserveTest(t)
				path, _ = s.recordPath(id)
				write(path+".pending", `{"action":"start"}`)
			default:
				shouldCall = true
			}
			before := ledgerImage(t, s.root)
			called := false
			out := Diagnostic(ctx, s.root, id, func(_ context.Context, r incuslocal.Record) (incuslocal.Status, error) {
				called = true
				st := incuslocal.Status{ID: id, Name: r.Name(), Arch: "aarch64", UUID: r.UUID, State: "running"}
				switch mode {
				case "lost":
					return st, errors.New("private backend detail")
				case "uuid":
					st.UUID = "0aa15ca0-1604-441a-890e-92a0b24af906"
				case "owner":
					st.Name = "other"
				case "arch":
					st.Arch = ""
				case "unknown state":
					st.State = "transition"
				case "canceled":
					cancel()
				case "drift":
					write(path+".pending", `{"action":"stop"}`)
				default:
					t.Fatal("invalid evidence triggered provider")
				}
				return st, nil
			})
			if shouldCall != called || out.Incus.State != "unknown" {
				t.Fatal("unverified live state")
			}
			if mode == "drift" || mode == "canceled" || (!shouldCall && mode != "missing UUID") {
				if out.Journal != offlinediag.Unknown().Journal {
					t.Fatal("incoherent journal published")
				}
			}
			if mode != "drift" && !maps.Equal(before, ledgerImage(t, s.root)) {
				t.Fatal("files changed")
			}
		})
	}
}

func TestDiagnosticNoInitialization(t *testing.T) {
	root := filepath.Join(t.TempDir(), "missing")
	id := strings.Repeat("a", 32)
	for _, missing := range []string{root, filepath.Join(root, ".lock")} {
		s := Diagnostic(t.Context(), root, id, nil)
		if s.Incus.State != "unknown" || s.Journal.Binding != "unknown" {
			t.Fatal("missing evidence accepted")
		}
		if _, err := os.Lstat(missing); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("created missing ledger or lock")
		}
		if missing == root {
			if _, err := Open(root); err != nil {
				t.Fatal(err)
			}
		}
	}
}
