package openclashmeta

import (
	"archive/tar"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"fnos-router/internal/lxclocal"
	"fnos-router/internal/lxcseed"
)

func simulatedPlan24(r Release, installed bool) string {
	var text strings.Builder
	for _, a := range r.Packages {
		fmt.Fprintf(&text, "Installing %s (%s) to root...\n", a.Name, a.Version)
	}
	if installed {
		for _, a := range r.Packages {
			fmt.Fprintf(&text, "Configuring %s.\n", a.Name)
		}
	}
	return text.String()
}

// Every test double is private to this file. No command is launched and no
// guest path, host application state, or real authorization is accessed.
func TestLXC24Transaction(t *testing.T) {
	for _, tc := range []struct {
		fault string
		steps int
		err   error
	}{
		{"success", 6, nil}, {"plug-in-runner", 0, ErrDeclined}, {"wrong-native", 0, ErrDeclined},
		{"disk-not-enrolled", 0, ErrDeclined}, {"native-revision", 0, ErrDeclined}, {"mounted", 0, ErrDeclined},
		{"conflict", 0, ErrUnconfirmed}, {"revoked", 0, ErrUnconfirmed}, {"wrong-ticket", 0, ErrUnconfirmed},
		{"expired-policy", 2, ErrUnconfirmed}, {"token-drift", 3, ErrUnconfirmed}, {"drift-while-preparing", 3, ErrUnconfirmed},
		{"no-solver", 3, ErrUnconfirmed}, {"unknown-package", 3, ErrUnconfirmed}, {"failed", 4, ErrUnconfirmed}, {"missing-configure", 4, ErrUnconfirmed},
		{"failed-cleanup", 5, ErrUnconfirmed}, {"post-suid", 4, ErrUnconfirmed}, {"wrong-read", 6, ErrUnconfirmed},
		{"lost-commit-lease", 6, ErrUnconfirmed}, {"revoked-during-read", 6, ErrUnconfirmed},
	} {
		t.Run(tc.fault, func(t *testing.T) {
			f := newProvisioning(t)
			if tc.fault != "plug-in-runner" {
				f.lock.ApplyOpkg = nil
			}
			id := f.initial.Guest
			g := lxclocal.OpkgGuest{Evidence: lxclocal.Evidence{Status: lxclocal.Status{
				ID: hex.EncodeToString(id.Instance[:]), Identity: id.Owner, State: "running", Revision: f.initial.Revision,
			}, RootfsSHA256: sum([]byte("derived-recipe")), Mapping: lxclocal.Mapping{UIDBase: 200000, GIDBase: 300000}, NoNIC: true, PID: 321}}
			copy(g.InitGeneration[:], id.Boot[:])
			initial := g
			switch tc.fault {
			case "wrong-native":
				g.NoNIC = false
			case "disk-not-enrolled":
				g.RootfsSHA256 = id.RootSHA256
			case "native-revision":
				g.Revision++
			case "wrong-ticket":
				begin := f.lock.Begin
				f.lock.Begin = func(ctx context.Context, r Review) (Pending, error) {
					p, err := begin(ctx, r)
					p.Ticket[0]++
					return p, err
				}
			}
			steps := 0
			locked := false
			moved := false
			b := guestBridge24{
				recipe: initial.RootfsSHA256, mapping: initial.Mapping,
				policy: func() bool { return tc.fault != "expired-policy" || steps < 2 },
				observe: func(_ context.Context, name string) (lxclocal.OpkgGuest, error) {
					if name != g.ID {
						t.Fatal("wrong instance")
					}
					return g, nil
				},
				lease: func(ctx context.Context, curr lxclocal.OpkgGuest, fn func(context.Context, func() error) error) error {
					if curr != initial || locked {
						t.Fatal("unbound or nested lease")
					}
					if tc.fault == "conflict" && f.begins > 0 || tc.fault == "lost-commit-lease" && f.reads == 2 {
						return ErrDeclined
					}
					locked = true
					defer func() { locked = false }()
					return fn(ctx, func() error {
						if !locked || moved || tc.fault == "token-drift" && steps == 3 {
							return ErrDeclined
						}
						return nil
					})
				},
				inspect: func(_ context.Context, curr lxclocal.OpkgGuest, w guestCheck24) error {
					if !locked || curr != initial || w.release != f.p.release {
						t.Fatal("unchecked guest or release")
					}
					if tc.fault == "mounted" || tc.fault == "post-suid" && w.installed || tc.fault == "wrong-read" && f.reads == 2 {
						return ErrDeclined
					}
					if w.stage == install24 && tc.fault == "drift-while-preparing" {
						moved = true
					}
					return nil
				},
				attach: func(_ context.Context, curr lxclocal.OpkgGuest, phase guestPhase24, p Pending, data Payload, authorize func() error) (string, error) {
					if err := authorize(); err != nil {
						return "", err
					}
					if !locked || curr != initial || p != f.marker || f.begins != 1 || int(phase) != steps+1 {
						t.Fatal("unchecked dispatch")
					}
					steps++
					if _, err := guestArgs24(curr, phase, p); err != nil {
						t.Fatal(err)
					}
					if phase == stage24 {
						in, err := transport24(data)
						if err != nil {
							t.Fatal(err)
						}
						ar := tar.NewReader(in)
						for i, a := range f.p.release.Packages {
							h, err := ar.Next()
							if err != nil || h.Format != tar.FormatUSTAR || h.Typeflag != tar.TypeReg || h.Name != slot24(i) || h.Mode != 0600 || h.Size != a.Size || h.Uid != 0 || h.Gid != 0 {
								t.Fatal("wrong slot")
							}
							body, err := io.ReadAll(ar)
							if err != nil || sum(body) != a.SHA256 {
								t.Fatal("unapproved bytes")
							}
						}
						if _, err := ar.Next(); err != io.EOF {
							t.Fatal("extra member")
						}
					}
					switch phase {
					case solve24:
						out := simulatedPlan24(f.p.release, false)
						if tc.fault == "no-solver" {
							return "", nil
						}
						if tc.fault == "unknown-package" {
							out += "Installing extra (1) to root...\n"
						}
						return out, nil
					case install24:
						if tc.fault == "failed" {
							return "", ErrUnconfirmed
						}
						return simulatedPlan24(f.p.release, tc.fault != "missing-configure"), nil
					case discard24:
						if tc.fault == "failed-cleanup" {
							return "", ErrUnconfirmed
						}
					}
					return "", nil
				},
			}
			op := GuestOperator24{Local: f.local, Current: func(_ context.Context, p Pending) error {
				if p != f.marker || f.begins != 1 || tc.fault == "revoked" || tc.fault == "revoked-during-read" && f.reads == 1 {
					return ErrDeclined
				}
				return nil
			}}
			local, err := b.bind(op)
			if err != nil {
				t.Fatal(err)
			}
			f.local = local
			r, err := f.run(t.Context())
			if !errors.Is(err, tc.err) || steps != tc.steps || f.attempts != 0 || locked || !f.mu.TryLock() {
				t.Fatalf("result %v, %d dispatches", err, steps)
			}
			f.mu.Unlock()
			if err == nil {
				if r.Pending != f.marker || f.begins != 1 || f.commits != 1 || f.reads != 2 {
					t.Fatal("missing durable evidence")
				}
			} else if f.commits != 0 || r != (Receipt{}) || errors.Is(err, ErrUnconfirmed) && (f.begins != 1 || f.initial.Pending == [16]byte{}) {
				t.Fatal("uncertain transaction cleared")
			}
		})
	}
}

func TestLXC24UnapprovedAndPayload(t *testing.T) {
	f := newProvisioning(t)
	for _, a := range []Approvals{{}, f.approvals} {
		if r, err := ProvisionLXC24(t.Context(), nil, nil, a, lxcseed.Recipe{}, GuestOperator24{Local: Local{Probe: func(context.Context, Release) (Resolution, error) {
			t.Fatal("unapproved probe")
			return Resolution{}, nil
		}}}); !errors.Is(err, ErrTrust) || r != (Receipt{}) {
			t.Fatal("synthetic approval")
		}
	}
	b := guestBridge24{}
	if _, err := b.bind(GuestOperator24{}); err == nil {
		t.Fatal("unconfigured operator")
	}
	if _, err := transport24(Payload{}); err == nil {
		t.Fatal("empty transport")
	}
	if err := b.apply(t.Context(), lxclocal.OpkgGuest{}, guestCheck24{release: f.p.release}, Pending{}, Payload{}, func() error { t.Fatal("payload not checked"); return nil }, time.Now()); !errors.Is(err, ErrMedia) {
		t.Fatal("changed package")
	}
}

func TestLXC24Arguments(t *testing.T) {
	p := Pending{Ticket: [16]byte{9}, Guest: Identity{Instance: [16]byte{2}}}
	g := lxclocal.OpkgGuest{}
	g.ID = hex.EncodeToString(p.Guest.Instance[:])
	dir := "/tmp/fnos-ipk-09000000000000000000000000000000"
	if stageDir24(p.Ticket) != dir {
		t.Fatal("unexpected path")
	}
	prefix := []string{"-P", "/var/lib/fnos-router-lxc/instances", "-n", g.ID, "--clear-env", "--set-var", "LC_ALL=C", "--set-var", "PATH=/usr/sbin:/usr/bin:/sbin:/bin", "--set-var", "IPKG_NO_SCRIPT=1", "--"}
	slots := []string{}
	for i := 0; i < 13; i++ {
		slots = append(slots, fmt.Sprintf("%s/slot%02d.ipk", dir, i))
	}
	for phase, want := range map[guestPhase24][]string{
		makeDir24: {"/bin/busybox", "mkdir", "-m", "0700", dir}, stage24: {"/bin/busybox", "tar", "-xf", "-", "-C", dir},
		solve24:   append([]string{"/bin/opkg", "--offline-root", "/", "--conf", "/etc/opkg.conf", "--noaction", "install"}, slots...),
		install24: append([]string{"/bin/opkg", "--offline-root", "/", "--conf", "/etc/opkg.conf", "install"}, slots...),
		discard24: append([]string{"/bin/busybox", "rm"}, slots...), emptyDir24: {"/bin/busybox", "rmdir", dir},
	} {
		got, err := guestArgs24(g, phase, p)
		if err != nil || !slices.Equal(got, append(prefix, want...)) {
			t.Fatalf("unexpected command for %d", phase)
		}
	}
	if _, err := guestArgs24(g, 0, p); err == nil {
		t.Fatal("unknown phase")
	}
	if _, err := guestArgs24(g, makeDir24, Pending{}); err == nil {
		t.Fatal("unknown ticket")
	}
	g.ID += "/other"
	if _, err := guestArgs24(g, install24, p); err == nil {
		t.Fatal("arbitrary target")
	}
	r := newProvisioning(t).p.release
	for _, mode := range []bool{false, true} {
		ok := simulatedPlan24(r, mode)
		for _, bad := range []string{"", strings.TrimSuffix(ok, "\n"), ok + ok, ok + "warning\n", strings.Repeat("a", 17000), strings.Replace(ok, "root", "ram", 1)} {
			if plan24(bad, r, mode) {
				t.Fatal("invalid transcript")
			}
		}
	}
	var out opkgOutput24
	if _, err := io.Copy(&out, strings.NewReader(strings.Repeat("x", 32<<10))); err != nil || !out.exceeded || out.buf.Len() > 16<<10 {
		t.Fatal("unbounded command output")
	}
}
