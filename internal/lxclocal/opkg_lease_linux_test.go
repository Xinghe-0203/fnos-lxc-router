package lxclocal

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"fnos-router/internal/lxcnic"
)

func TestOpkgNativeLease(t *testing.T) {
	for _, scenario := range []string{"ok", "stopped", "reboot", "record", "lock", "suppressed", "new-catalog", "conflict", "canceled", "edited", "drift-during"} {
		t.Run(scenario, func(t *testing.T) {
			c, h, start := created(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if scenario == "stopped" {
				if _, err := c.ObserveOpkgGuest(ctx, start.ID); err == nil {
					t.Fatal("stopped guest accepted")
				}
				return
			}
			run(t, c, start)
			g, err := c.ObserveOpkgGuest(ctx, start.ID)
			must(t, err)
			if g.PID != 321 || g.InitGeneration != h.token || !g.NoNIC || g.State != "running" {
				t.Fatal("wrong guest")
			}
			if _, err := json.Marshal(g); err == nil {
				t.Fatal("serialized private evidence")
			}
			root, err := os.Open(filepath.Join(c.guestDir(g.Mapping), g.ID))
			must(t, err)
			defer root.Close()
			wrong, err := os.Open(c.root)
			must(t, err)
			defer wrong.Close()
			if !g.MatchesRoot(root) || g.MatchesRoot(wrong) || g.MatchesRoot(nil) || (OpkgGuest{}).MatchesRoot(root) {
				t.Fatal("unbound guest root")
			}
			switch scenario {
			case "reboot":
				h.token[0]++
			case "record":
				replaceNativeFile(t, c.meta(start.ID, ".json"))
			case "lock":
				replaceNativeFile(t, filepath.Join(c.root, ".lock"))
			case "edited":
				g.PID++
			case "canceled":
				cancel()
			case "suppressed":
				must(t, os.WriteFile(c.meta(start.ID, ".pending"), []byte("unknown"), 0600))
			case "new-catalog":
				must(t, os.Mkdir(filepath.Join(filepath.Dir(c.root), lxcnic.DirectoryName), 0700))
			}
			entered, issued := 0, 0
			enter := func() error {
				return c.WithOpkgGuest(ctx, g, func(ctx context.Context, check func() error) error {
					entered++
					if scenario == "drift-during" {
						replaceNativeFile(t, filepath.Join(c.root, ".lock"))
					}
					if err := check(); err != nil {
						return err
					}
					if _, err := c.Snapshot(ctx, Request{Action: "stop", ID: g.ID}); !errors.Is(err, ErrBusy) {
						t.Fatal("exclusive guard missing")
					}
					issued++
					return nil
				})
			}
			if scenario == "conflict" {
				err = c.locked(ctx, func(context.Context) error { return enter() })
			} else {
				err = enter()
			}
			if scenario == "ok" {
				if err != nil || issued != 1 {
					t.Fatal("allowed check failed", err)
				}
			} else if err == nil || issued != 0 || scenario != "drift-during" && entered != 0 {
				t.Fatal("stale dispatch", err, entered, issued)
			}
			if len(h.writes()) != 2 {
				t.Fatal("additional lxc mutation")
			}
		})
	}
}

func TestOpkgNativeLeaseNICConflict(t *testing.T) {
	for _, stage := range []string{"observe", "held", "stale", "mid-lease", "stable"} {
		t.Run(stage, func(t *testing.T) {
			c, h, op := created(t)
			run(t, c, op)
			ctx := t.Context()
			dir := nicStore(c)
			must(t, os.Mkdir(dir, 0700))
			marker := filepath.Join(dir, ".activation-pending")
			hold := func() { must(t, os.WriteFile(marker, []byte("unresolved"), 0600)) }
			if stage == "observe" {
				hold()
			}
			g, err := c.ObserveOpkgGuest(ctx, op.ID)
			if stage == "observe" {
				if err == nil || g != (OpkgGuest{}) {
					t.Fatal("accepted pending activation")
				}
				return
			}
			must(t, err)
			reader, err := os.Open(dir)
			must(t, err)
			defer reader.Close()
			lock := func() error { return syscall.Flock(int(reader.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) }
			if stage == "held" {
				must(t, lock())
			}
			if stage == "stale" {
				hold()
			}
			calls := 0
			err = c.WithOpkgGuest(ctx, g, func(_ context.Context, check func() error) error {
				if lock() != syscall.EWOULDBLOCK {
					t.Fatal("NIC lease missing")
				}
				if stage == "mid-lease" {
					hold()
				}
				if e := check(); e != nil {
					return e
				}
				calls++
				return nil
			})
			if stage == "stable" {
				if err != nil || calls != 1 {
					t.Fatal("valid lease refused", err)
				}
				must(t, lock())
			} else if err == nil || calls != 0 {
				t.Fatal("conflicting lease issued guest action")
			}
			if stage == "mid-lease" || stage == "stale" {
				body, err := os.ReadFile(marker)
				if err != nil || string(body) != "unresolved" {
					t.Fatal("disturbed pending marker")
				}
			}
			if len(h.writes()) != 2 {
				t.Fatal("modified lifecycle state")
			}
		})
	}
}
