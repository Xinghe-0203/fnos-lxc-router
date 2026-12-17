package lxclocal

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"fnos-router/internal/lxcnic"
)

type setupHost struct {
	*fakeHost
	actions  []string
	rejected string
}

func (h *setupHost) ready(ctx context.Context, action string, m Mapping) error {
	h.actions = append(h.actions, action)
	if action == h.rejected {
		return ErrUnavailable
	}
	return h.fakeHost.ready(ctx, action, m)
}

func TestCheckFreshSetupNoExecutionOrDiskChanges(t *testing.T) {
	for _, rejected := range []string{"", "create", "start"} {
		t.Run("reject-"+rejected, func(t *testing.T) {
			c, h, op := fixture(t)
			s := &setupHost{fakeHost: h, rejected: rejected}
			c.host = s
			before := diskInventory(t, c)
			err := c.CheckFreshSetup(t.Context(), op.Mapping)
			expected := []string{"create", "start"}
			if rejected == "create" {
				expected = expected[:1]
			}
			if rejected == "" && err != nil || rejected != "" && err != ErrUnavailable ||
				!slices.Equal(s.actions, expected) || len(h.calls) != 0 || diskInventory(t, c) != before {
				t.Fatalf("unexpected diagnostic %v, %v", s.actions, err)
			}
		})
	}
}

func TestCheckFreshSetupRejectsExistingOrUnsupportedLayout(t *testing.T) {
	for _, name := range []string{"mount", "wrong-owner", "wrong-reviews-mode", "lock-missing", "lock-alias",
		"lock-stale", "prepared", "records", "instances", "reviews", "extra", "guest", "nic", "linked-reviews"} {
		t.Run(name, func(t *testing.T) {
			c, h, op := fixture(t)
			p := func(leaf string) string { return filepath.Join(c.root, leaf) }
			hold := func(dir string) { must(t, os.WriteFile(filepath.Join(dir, "existing"), []byte("private"), 0600)) }
			switch name {
			case "mount":
				h.fsMounted = true
			case "wrong-owner":
				c.owner++
			case "wrong-reviews-mode":
				must(t, os.Chmod(p("reviews"), 0750))
			case "lock-missing":
				must(t, os.Rename(p(".lock"), c.root+".saved"))
			case "lock-alias":
				must(t, os.Link(p(".lock"), c.root+".alias"))
			case "lock-stale":
				must(t, os.WriteFile(p(".lock"), []byte("1"), 0600))
			case "guest":
				hold(c.guestDir(op.Mapping))
			case "extra":
				hold(c.root)
			case "nic":
				must(t, os.Mkdir(filepath.Join(filepath.Dir(c.root), lxcnic.DirectoryName), 0700))
			case "linked-reviews":
				must(t, os.Rename(p("reviews"), c.root+".saved"))
				must(t, os.Symlink(c.root+".saved", p("reviews")))
			default:
				hold(p(name))
			}
			h.preflight = func() { t.Fatal("unclear ownership reached host preflight") }
			before := diskInventory(t, c)
			if err := c.CheckFreshSetup(t.Context(), op.Mapping); err != ErrState || len(h.calls) != 0 || diskInventory(t, c) != before {
				t.Fatalf("accepted or changed existing storage: %v", err)
			}
		})
	}
}

func TestCheckFreshSetupRejectsChangesAndCancellation(t *testing.T) {
	c, h, op := fixture(t)
	if err := c.CheckFreshSetup(t.Context(), Mapping{}); err != ErrInvalid {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := c.CheckFreshSetup(ctx, op.Mapping); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	h.preflight = func() {
		h.preflight = nil
		p := filepath.Join(c.root, "records")
		must(t, os.Rename(p, c.root+".saved"))
		must(t, os.Mkdir(p, 0700))
	}
	if err := c.CheckFreshSetup(t.Context(), op.Mapping); err != ErrChanged || len(h.calls) > 0 {
		t.Fatal("replaced private store accepted", err)
	}
}
