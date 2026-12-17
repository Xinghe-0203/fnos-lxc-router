package openclashmeta

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"fnos-router/internal/lxclocal"
	"fnos-router/internal/lxcseed"
)

// A fixture-only synthetic policy, lease, TTY and guest. Tests use the real
// grant parser, usign verification, command plan, controller, lock, journal
// and receipt checks. No host paths, devices, shell or actual installs.
func TestLXC24ConsoleUnapproved(t *testing.T) {
	for _, ctx := range []context.Context{nil, t.Context()} {
		got, err := ProvisionConsoleLXC24(ctx, func(context.Context, lxcseed.Request) (lxcseed.Recipe, error) {
			t.Fatal("attempted inspection without reviewed release")
			return lxcseed.Recipe{}, nil
		})
		if !errors.Is(err, ErrTrust) || got != (Receipt{}) {
			t.Fatal("unapproved control enabled")
		}
	}
}

func check24(t *testing.T, e error) {
	t.Helper()
	if e != nil {
		t.Fatal(e)
	}
}

func localFixture24(t *testing.T) (adminRoot24, string, string) {
	t.Helper()
	root := t.TempDir()
	base := filepath.Join(root, "var/lib", consoleDir24)
	media, journal := filepath.Join(base, "media"), filepath.Join(base, "journal")
	check24(t, os.MkdirAll(media, 0700))
	check24(t, os.Mkdir(journal, 0700))
	loc := adminRoot24{anchor: root, owner: lxclocal.Mapping{UIDBase: uint32(os.Geteuid()), GIDBase: uint32(os.Getegid())}}
	return loc, media, journal
}

func controlFixture24(t *testing.T, f *provisioningFixture) (console24, string, string) {
	t.Helper()
	loc, media, journal := localFixture24(t)
	r := f.initial
	permit := permit24{instance: r.Guest.Instance, owner: r.Guest.Owner, revision: r.Revision, recipe: sum([]byte("approved isolated disk")), set: f.p.release.digest()}
	for name, raw := range map[string]string{
		"permit": permit.wire(), "source.sig": string(f.approvals.SourceReview[:]), "build.sig": string(f.approvals.BuildReview[:]),
		"24-packages-Packages": r.RubyFeed.Packages, "24-packages-Packages.sig": r.RubyFeed.Signature,
		"24-addon-Packages": r.AddonFeed.Packages, "24-addon-Packages.sig": r.AddonFeed.Signature,
	} {
		check24(t, os.WriteFile(filepath.Join(media, name), []byte(raw), 0400))
	}
	dir, e := loc.open("media")
	check24(t, e)
	t.Cleanup(func() { dir.Close() })
	d := guestDisk24{dir, loc.owner}
	got, approved, stamp, e := readGrant24(t.Context(), d, f.p)
	if e != nil || got != permit || approved != f.approvals {
		t.Fatal("grant", e)
	}
	c := console24{loc: loc, media: d, permit: got, policy: f.p, grant: stamp,
		live: func() bool { return true },
		exchange: func(ctx context.Context, prompt string) (string, error) {
			for _, a := range f.p.release.Packages {
				if !strings.Contains(prompt, a.SHA256) || !strings.Contains(prompt, a.Name) || !strings.Contains(prompt, a.Version) {
					t.Fatal("incomplete prompt")
				}
			}
			if strings.Contains(prompt, hex.EncodeToString(permit.set[:])) || ctx.Err() != nil {
				t.Fatal("expected answer disclosed")
			}
			_, tail, ok := strings.Cut(prompt, "清单摘要> ")
			nonce, _, done := strings.Cut(tail, "，")
			if !ok || !done || len(nonce) != 24 {
				t.Fatal("unbound input")
			}
			return fmt.Sprintf("INSTALL %x %s\n", permit.set, nonce), nil
		},
		sample: func(ctx context.Context, p Pending) (sample24, error) {
			if p == (Pending{}) {
				return sample24{r.Read, map[string]string{f.p.rubyKeySHA: r.RubyFeed.PublicKey, f.p.release.AddonKeySHA256: r.AddonFeed.PublicKey}}, nil
			}
			next := f.applied
			next.Pending, next.Revision = p.Ticket, p.Revision
			return sample24{read: next}, nil
		},
	}
	return c, media, journal
}

func TestLXC24ConsoleTransaction(t *testing.T) {
	for _, tc := range []struct {
		name  string
		err   error
		steps int
	}{
		{"success", nil, 6}, {"bad-answer", ErrDeclined, 0}, {"suspended", ErrDeclined, 0},
		{"stale-grant", ErrDeclined, 0}, {"prior-intent", ErrDeclined, 0}, {"prior-receipt", ErrDeclined, 0},
		{"feed-substitution", ErrDeclined, 0}, {"signature-substitution", ErrDeclined, 0}, {"guest-key", ErrDeclined, 0},
		{"owner", ErrDeclined, 0}, {"second-probe", ErrDeclined, 0}, {"ticket-revoked", ErrUnconfirmed, 1},
		{"journal-replaced", ErrUnconfirmed, 2}, {"intent-replaced", ErrUnconfirmed, 3},
		{"interrupted", ErrUnconfirmed, 4}, {"bad-read", ErrUnconfirmed, 6}, {"commit-revoked", ErrUnconfirmed, 6},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newProvisioning(t)
			c, media, journal := controlFixture24(t, f)
			id := f.initial.Guest
			name := hex.EncodeToString(id.Instance[:])
			intent, receipt := filepath.Join(journal, name+".intent"), filepath.Join(journal, name+".receipt")
			replace := func(path string, raw string) {
				t.Helper()
				check24(t, os.WriteFile(path+".new", []byte(raw), 0400))
				check24(t, os.Rename(path+".new", path))
			}
			switch tc.name {
			case "prior-intent":
				check24(t, os.WriteFile(intent, nil, 0600))
			case "prior-receipt":
				check24(t, os.WriteFile(receipt, nil, 0600))
			case "feed-substitution":
				replace(filepath.Join(media, "24-addon-Packages"), "wrong")
			case "signature-substitution":
				replace(filepath.Join(media, "24-packages-Packages.sig"), f.initial.AddonFeed.Signature)
			}
			steps, probes, reads, confirms := 0, 0, 0, 0
			live := true
			c.live = func() bool { return live }
			exchange, sample := c.exchange, c.sample
			c.exchange = func(ctx context.Context, prompt string) (string, error) {
				confirms++
				// Never hold a lifecycle, NIC or journal lock during human input.
				other, e := c.loc.lock(id.Instance)
				check24(t, e)
				other.close()
				answer, e := exchange(ctx, prompt)
				switch tc.name {
				case "bad-answer":
					answer = "yes\n"
				case "suspended":
					live = false
				case "stale-grant":
					replace(filepath.Join(media, "permit"), c.permit.wire())
				}
				return answer, e
			}
			c.sample = func(ctx context.Context, p Pending) (sample24, error) {
				got, e := sample(ctx, p)
				if p == (Pending{}) {
					probes++
					if tc.name == "guest-key" {
						delete(got.keys, f.p.release.AddonKeySHA256)
					}
					if tc.name == "owner" {
						got.read.Guest.Owner[0]++
					}
					if tc.name == "second-probe" && probes == 2 {
						got.read.Guest.Boot[0]++
					}
				} else {
					reads++
					if tc.name == "bad-read" && reads == 2 {
						got.read.OpkgStatus += "extra"
					}
				}
				return got, e
			}
			g := lxclocal.OpkgGuest{Evidence: lxclocal.Evidence{Status: lxclocal.Status{ID: name, Identity: id.Owner, State: "running", Revision: f.initial.Revision},
				RootfsSHA256: c.permit.recipe, Mapping: lxclocal.Mapping{UIDBase: 100000, GIDBase: 200000}, NoNIC: true, PID: 100}}
			copy(g.InitGeneration[:], id.Boot[:])
			locked := false
			var seen Pending
			bridge := guestBridge24{
				recipe: c.permit.recipe, mapping: g.Mapping, policy: func() bool { return true },
				observe: func(context.Context, string) (lxclocal.OpkgGuest, error) { return g, nil },
				lease: func(ctx context.Context, actual lxclocal.OpkgGuest, fn func(context.Context, func() error) error) error {
					if locked || actual != g {
						t.Fatal("lease mismatch")
					}
					locked = true
					defer func() { locked = false }()
					return fn(ctx, func() error { return ctx.Err() })
				},
				inspect: func(_ context.Context, actual lxclocal.OpkgGuest, w guestCheck24) error {
					if !locked || actual != g || w.release != f.p.release {
						t.Fatal("unleased inspect")
					}
					if tc.name == "commit-revoked" && reads == 2 && w.installed {
						live = false
					}
					return nil
				},
				attach: func(_ context.Context, actual lxclocal.OpkgGuest, phase guestPhase24, p Pending, _ Payload, authorize func() error) (string, error) {
					if !locked || actual != g || probes != 2 || confirms != 1 || authorize() != nil {
						t.Fatal("unchecked dispatch")
					}
					if steps == 0 {
						seen = p
					}
					if seen != p {
						t.Fatal("changed ticket")
					}
					raw, e := os.ReadFile(intent)
					if e != nil || string(raw) != intent24(p) {
						t.Fatal("missing durable intent")
					}
					if other, e := c.loc.lock([16]byte{22}); e == nil {
						other.close()
						t.Fatal("not exclusive")
					}
					steps++
					switch {
					case tc.name == "ticket-revoked" && steps == 1:
						check24(t, os.Remove(filepath.Join(media, "permit")))
					case tc.name == "journal-replaced" && steps == 2:
						check24(t, os.Rename(journal, journal+".old"))
						check24(t, os.Mkdir(journal, 0700))
					case tc.name == "intent-replaced" && steps == 3:
						check24(t, os.WriteFile(intent+".other", raw, 0600))
						check24(t, os.Rename(intent+".other", intent))
					case tc.name == "interrupted" && steps == 4:
						return "", ErrUnconfirmed
					}
					if phase == solve24 || phase == install24 {
						return simulatedPlan24(f.p.release, phase == install24), nil
					}
					return "", nil
				},
			}
			var e error
			f.local, e = bridge.bind(c.operator())
			check24(t, e)
			got, e := f.run(t.Context())
			if !errors.Is(e, tc.err) || steps != tc.steps || locked {
				t.Fatalf("wrong outcome: %v, %d stages", e, steps)
			}
			if e == nil {
				raw, e := os.ReadFile(receipt)
				if e != nil || string(raw) != receipt24(got) || got.Pending != seen || reads != 2 {
					t.Fatal("missing durable receipt")
				}
			} else if got != (Receipt{}) {
				t.Fatal("false receipt")
			}
			if steps > 0 && tc.name != "journal-replaced" {
				if _, e := os.Stat(intent); e != nil {
					t.Fatal("lost intent")
				}
				if other, e := c.loc.lock(id.Instance); e == nil {
					other.close()
					t.Fatal("restart allowed retry")
				}
				if tc.err != nil {
					if _, e := os.Stat(receipt); !os.IsNotExist(e) {
						t.Fatal("false commit")
					}
				}
			}
		})
	}
}

func TestLXC24ConsoleStorage(t *testing.T) {
	for _, name := range []string{"ancestor", "directory-symlink", "world-readable", "grant-symlink", "fifo", "hardlink", "writable", "invalid-sig", "bad-permit", "cancelled"} {
		t.Run(name, func(t *testing.T) {
			f := newProvisioning(t)
			c, media, _ := controlFixture24(t, f)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			path := filepath.Join(media, "permit")
			switch name {
			case "ancestor":
				check24(t, os.Chmod(filepath.Dir(media), 0755))
			case "directory-symlink":
				check24(t, os.Rename(media, media+".old"))
				check24(t, os.Symlink(media+".old", media))
			case "world-readable":
				check24(t, os.Chmod(path, 0444))
			case "grant-symlink":
				check24(t, os.Rename(path, path+".old"))
				check24(t, os.Symlink(path+".old", path))
			case "fifo":
				check24(t, os.Remove(path))
				check24(t, syscall.Mkfifo(path, 0400))
			case "hardlink":
				check24(t, os.Link(path, path+".old"))
			case "writable":
				check24(t, os.Chmod(path, 0600))
			case "invalid-sig":
				check24(t, os.Remove(filepath.Join(media, "source.sig")))
				check24(t, os.WriteFile(filepath.Join(media, "source.sig"), f.approvals.BuildReview[:], 0400))
			case "bad-permit":
				check24(t, os.Remove(path))
				check24(t, os.WriteFile(path, []byte(c.permit.wire()+"\n"), 0400))
			case "cancelled":
				cancel()
			}
			if c.active(ctx) {
				t.Fatal("unauthorized grant")
			}
		})
	}
}
