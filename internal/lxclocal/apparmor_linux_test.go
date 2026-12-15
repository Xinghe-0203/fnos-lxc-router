package lxclocal

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// Keep the fixtures literal, independent of the generator in host_linux.go.
func TestInitAppArmorReadback(t *testing.T) {
	const id = "0123456789abcdef0123456789abcdef"
	const parent = "lxc-0123456789abcdef0123456789abcdef_</var/lib/fnos-router-lxc/instances>"
	const child = "lxc-0123456789abcdef0123456789abcdef_<-var-lib-fnos-router-lxc-instances>"
	const plain = parent + " (enforce)"
	const stacked = parent + "//&:" + child + ":unconfined (enforce)"
	binding := initBinding{"boot", "tick", plain, 321, []inode{{1, 2}}}
	// Preserve the original, unstacked running record even across an upgrade.
	legacy := hash(struct {
		Boot, Born, Profile string
		PID                 int
		Namespaces          []inode
	}{binding.Boot, binding.Born, plain, binding.PID, binding.Namespaces})
	var stackedToken [32]byte
	for _, label := range []string{plain, plain + "\n", stacked, stacked + "\n"} {
		binding.Profile = label
		got, err := binding.token(id)
		if err != nil || got == [32]byte{} {
			t.Fatalf("rejected %q: %v", label, err)
		}
		if strings.HasPrefix(label, plain) {
			if got != legacy {
				t.Fatal("unstacked token changed")
			}
		} else {
			if got == legacy || (stackedToken != [32]byte{} && got != stackedToken) {
				t.Fatal("stack was lost or LF changed token")
			}
			stackedToken = got
		}
	}
	for _, tt := range []struct{ name, label string }{
		{"empty", ""}, {"bare", "unconfined"}, {"no-host", ":" + child + ":unconfined (enforce)"},
		{"wrong-host", strings.Replace(stacked, id, strings.Repeat("2", 32), 1)},
		{"wrong-child", strings.Replace(stacked, child, strings.Replace(child, id, strings.Repeat("2", 32), 1), 1)},
		{"wrong-path", strings.Replace(stacked, "/lib/", "/tmp/", 1)},
		{"unescaped-child", parent + "//&:" + parent + ":unconfined (enforce)"},
		{"empty-child-profile", parent + "//&:" + child + ": (enforce)"},
		{"foreign-child-profile", strings.Replace(stacked, "unconfined", "other", 1)},
		{"extra-layer", parent + "//&:" + child + ":unconfined//&:" + child + ":unconfined (enforce)"},
		{"mixed", strings.Replace(stacked, "enforce", "mixed", 1)},
		{"complain", strings.Replace(stacked, "enforce", "complain", 1)},
		{"upper-case", strings.Replace(stacked, "enforce", "ENFORCE", 1)},
		{"missing-mode", parent}, {"space", " " + plain}, {"trailing", plain + " "},
		{"multiple-lines", plain + "\n\n"}, {"crlf", plain + "\r\n"}, {"nul", plain + "\x00"},
		{"oversize", strings.Repeat("x", 65536)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			v := binding
			v.Profile = tt.label
			if got, err := v.token(id); !errors.Is(err, ErrOwnership) || got != [32]byte{} {
				t.Fatal("accepted unexpected label")
			}
		})
	}
	for _, bad := range []string{"", strings.Repeat("0", 32), strings.ToUpper(id), id + "1"} {
		binding.Profile = strings.ReplaceAll(stacked, id, bad)
		if _, err := binding.token(bad); !errors.Is(err, ErrOwnership) {
			t.Fatal("accepted invalid ID")
		}
	}
}

type appArmorHost struct {
	*fakeHost
	attr string
}

func (h *appArmorHost) process(ctx context.Context, pid int, r record) ([32]byte, error) {
	if _, err := h.fakeHost.process(ctx, pid, r); err != nil {
		return [32]byte{}, err
	}
	return (initBinding{"boot", "tick", h.attr, pid, []inode{{1, 2}}}).token(r.ID)
}

func TestNativeStartWithGeneratedAppArmorStack(t *testing.T) {
	c, h, start := created(t)
	parent := "lxc-" + start.ID + "_</var/lib/fnos-router-lxc/instances>"
	stacked := parent + "//&:lxc-" + start.ID + "_<-var-lib-fnos-router-lxc-instances>:unconfined (enforce)\n"
	host := &appArmorHost{h, stacked}
	c.host = host
	running := run(t, c, start)
	if running.State != "running" || running.Revision != 3 {
		t.Fatal("start lost its readback")
	}
	e, err := c.Inspect(t.Context(), start.ID)
	if err != nil || e.Status != running || !e.NoNIC {
		t.Fatal("independent readback failed", err)
	}
	host.attr = parent + " (enforce)\n"
	if _, err := c.Inspect(t.Context(), start.ID); !errors.Is(err, ErrChanged) {
		t.Fatal("process changed stack unnoticed", err)
	}
	host.attr = stacked
	if stopped := run(t, c, Request{ID: start.ID, Action: "stop"}); stopped.State != "stopped" || stopped.Revision != 4 {
		t.Fatal("did not commit graceful stop")
	}
}

func TestNativeStartHoldsUnexpectedAppArmorStack(t *testing.T) {
	c, h, start := created(t)
	c.host = &appArmorHost{h, "lxc-" + start.ID + "_</var/lib/fnos-router-lxc/instances>//&:other:unconfined (enforce)\n"}
	s, err := c.Snapshot(t.Context(), start)
	must(t, err)
	if _, err := c.CompareAndRun(t.Context(), start, s); !errors.Is(err, ErrPending) || absent(c.meta(start.ID, ".pending")) {
		t.Fatal("lost uncertain start", err)
	}
	if _, err := c.Snapshot(t.Context(), start); !errors.Is(err, ErrPending) || len(h.writes()) != 2 {
		t.Fatal("re-admitted uncertain start", err)
	}
}
