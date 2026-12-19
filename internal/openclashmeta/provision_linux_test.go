package openclashmeta

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"fnos-router/internal/downloads"
)

// The private fixture is the ONLY source of populated release policy keys.
// Its synthetic package bytes and receipt transport do not run a guest.
type provisioningFixture struct {
	p                                releasePolicy
	approvals                        Approvals
	bytes                            map[string]string
	core                             *os.File
	local                            Local
	lock                             Locked
	mu                               sync.Mutex
	initial                          Resolution
	applied                          Read
	marker                           Pending
	begins, attempts, reads, commits int
	clock                            time.Time
}

var fixtureIPKs sync.Map

func testIPK(t *testing.T, m Manifest) []byte {
	t.Helper()
	if b, ok := fixtureIPKs.Load(m.Name); ok {
		return b.([]byte)
	}
	var b []byte
	if m.Name == "mihomo" {
		b = coreFixtureIPK(t, m, "ustar")
	} else {
		b = ipkFixture(t, m)
	}
	fixtureIPKs.Store(m.Name, b)
	return b
}

func newProvisioning(t *testing.T) *provisioningFixture {
	t.Helper()
	f := &provisioningFixture{p: pinned24(), bytes: map[string]string{}, clock: time.Now()}
	db := sampleFiles(f.p.guest)
	r := &f.p.release
	r.InitialDBSHA256 = sum(db[opkgDB])
	r.RootSHA256 = sum([]byte("fixture-only-rootfs"))
	f.p.guest.rootSHA = r.RootSHA256
	r.CoreExecutableSHA256 = sum(syntheticCore())
	r.Packages[11] = IPK{Name: "mihomo", Version: "1.0-r1", Arch: "x86_64"}
	for i := range r.Packages {
		a := &r.Packages[i]
		m := Manifest{Name: a.Name, Arch: a.Arch, Version: a.Version, Depends: []string{"libc"}}
		if i == 12 {
			m = example(f.p.guest)
		}
		b := testIPK(t, m)
		switch i {
		case 11:
			file := filepath.Join(t.TempDir(), "core.ipk")
			if err := os.WriteFile(file, b, 0600); err != nil {
				t.Fatal(err)
			}
			fd, err := os.Open(file)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { fd.Close() })
			f.core = fd
		case 12:
			f.p.guest.pluginSHA, f.p.guest.pluginSize = sum(b), int64(len(b))
			f.bytes["openclash-ipk"] = string(b)
		default:
			f.bytes[downloads.Ruby24Packages()[i].ID] = string(b)
		}
		a.Size = int64(len(b))
		a.SHA256 = sum(b)
	}
	rubyFeed, addonFeed := syntheticIndexes(t, &f.p)
	sign := func(role string, key *[32]byte, sig *[64]byte) {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		copy(key[:], pub)
		copy(sig[:], ed25519.Sign(priv, claim(role, r.digest())))
	}
	sign("source", &f.p.sourceKey, &f.approvals.SourceReview)
	sign("build", &f.p.buildKey, &f.approvals.BuildReview)
	f.initial = Resolution{
		RubyFeed: rubyFeed, AddonFeed: addonFeed,
		Read: Read{Guest: Identity{Owner: [32]byte{1}, Session: [32]byte{2}, Instance: [16]byte{3}, Boot: [16]byte{4}, RootSHA256: r.RootSHA256},
			Revision: 3, KeySHA256: r.GuestKeySHA256, Running: true, Unprivileged: true, NoNIC: true, NoHostMounts: true, NoMaintenance: true, ServiceDisabled: true, HasNoCore: true,
			ReleaseFile: string(db[releasePath]), OpkgStatus: string(db[opkgDB])},
		Packages: r.Packages, NativeSignatures: true, ExactTransaction: true, CompatibleABI: true,
	}
	f.applied = f.initial.Read
	f.applied.HasNoCore = false
	f.applied.CoreHash = r.CoreExecutableSHA256
	for _, a := range r.Packages {
		f.applied.OpkgStatus += fmt.Sprintf("Package: %s\nVersion: %s\nArchitecture: %s\nStatus: install ok installed\n\n", a.Name, a.Version, a.Arch)
	}
	f.local = Local{
		Probe: func(context.Context, Release) (Resolution, error) {
			f.mu.Lock()
			defer f.mu.Unlock()
			return f.initial, nil
		},
		Confirm: func(_ context.Context, q Review) (Consent, error) { return Consent{q, true}, nil },
		TryLock: func(context.Context, Identity) (Locked, error) {
			if !f.mu.TryLock() {
				return Locked{}, ErrDeclined
			}
			return f.lock, nil
		},
	}
	f.lock = Locked{
		Unlock: f.mu.Unlock,
		Probe:  func(context.Context, Release) (Resolution, error) { return f.initial, nil },
		Begin: func(_ context.Context, q Review) (Pending, error) {
			f.begins++
			f.marker = Pending{Ticket: q.Ticket, Guest: q.Guest, Revision: q.Revision + 1, Set: q.Release.digest()}
			f.initial.Pending = q.Ticket
			f.applied.Revision = f.marker.Revision
			f.applied.Pending = q.Ticket
			return f.marker, nil
		},
		ApplyOpkg: func(_ context.Context, m Pending, b Payload) (Pending, error) {
			f.attempts++
			if m != f.marker || m.Ticket == [16]byte{} || m.Set != r.digest() {
				return Pending{}, ErrUnconfirmed
			}
			for i, a := range r.Packages {
				rd, err := b.Open(i)
				if err != nil {
					return Pending{}, err
				}
				blob, err := io.ReadAll(rd)
				if err != nil || sum(blob) != a.SHA256 || int64(len(blob)) != a.Size {
					return Pending{}, ErrMedia
				}
			}
			return m, nil
		},
		Readback: func(context.Context, Pending) (Read, error) { f.reads++; return f.applied, nil },
		Commit: func(_ context.Context, r Receipt) error {
			if r.Pending != f.marker {
				return ErrUnconfirmed
			}
			f.commits++
			f.initial.Read = f.applied
			f.initial.Pending = [16]byte{}
			return nil
		},
	}
	return f
}
func (f *provisioningFixture) run(ctx context.Context) (Receipt, error) {
	return provision(ctx, f.p, f.approvals, func(_ context.Context, id string) (string, error) { return f.bytes[id], nil }, f.core, f.local, func() time.Time { return f.clock })
}

func TestGuestInstallProductionBlocked(t *testing.T) {
	f := newProvisioning(t)
	for _, sig := range []Approvals{{}, f.approvals} {
		r, err := Provision24(t.Context(), nil, nil, sig, Local{Probe: func(context.Context, Release) (Resolution, error) {
			t.Fatal("unauthorized probe")
			return Resolution{}, nil
		}})
		if !errors.Is(err, ErrTrust) || r != (Receipt{}) {
			t.Fatal("production accepted fixture policy")
		}
	}
	for _, v := range []any{f.initial.Read, f.initial, f.initial.Guest, Review{}, Receipt{}} {
		if _, err := json.Marshal(v); err == nil {
			t.Fatal("local identity or snapshot was serializable")
		}
	}
	for _, i := range []int{-1, 0, 13} {
		if _, err := (Payload{}).Open(i); err == nil {
			t.Fatal("empty payload vector accepted")
		}
	}
	if validDigest(strings.Repeat("a", 66)) || validDigest(strings.Repeat("0", 64)) {
		t.Fatal("bad digest")
	}
}

func TestGuestInstallReviewedFixture(t *testing.T) {
	f := newProvisioning(t)
	// After approval, media on disk may be replaced. Only the captured, bound
	// bytes can reach the fixture adapter, not new data reopened by pathname.
	f.local.Confirm = func(_ context.Context, r Review) (Consent, error) {
		f.bytes["openclash-ipk"] = "changed"
		if err := os.Truncate(f.core.Name(), 0); err != nil {
			t.Fatal(err)
		}
		return Consent{r, true}, nil
	}
	got, err := f.run(t.Context())
	if err != nil || got.Pending != f.marker || got.Revision != 4 || got.CoreExecutableSHA256 != f.applied.CoreHash ||
		got.InstalledDBSHA256 != sum([]byte(f.applied.OpkgStatus)) || f.begins != 1 || f.attempts != 1 || f.reads != 2 || f.commits != 1 {
		t.Fatal("wrong fixture receipt", err)
	}
}

func TestGuestInstallNoDispatch(t *testing.T) {
	cases := map[string]func(*provisioningFixture){
		"missingBuildProof":   func(f *provisioningFixture) { f.approvals.BuildReview = [64]byte{} },
		"sourceProofMismatch": func(f *provisioningFixture) { f.approvals.SourceReview[31] ^= 1 },
		"sameTrustRoot":       func(f *provisioningFixture) { f.p.buildKey = f.p.sourceKey },
		"differentManifest":   func(f *provisioningFixture) { f.p.release.Packages[3].Version = "other" },
		"missingPrerequisite": func(f *provisioningFixture) { delete(f.bytes, downloads.Ruby24Packages()[2].ID) },
		"pluginBytes": func(f *provisioningFixture) {
			b := []byte(f.bytes["openclash-ipk"])
			b[0] ^= 1
			f.bytes["openclash-ipk"] = string(b)
		},
		"coreBytes": func(f *provisioningFixture) {
			if err := os.WriteFile(f.core.Name(), make([]byte, f.p.release.Packages[11].Size), 0600); err != nil {
				t.Fatal(err)
			}
		},
		"expired": func(f *provisioningFixture) {
			f.local.Confirm = func(_ context.Context, r Review) (Consent, error) {
				f.clock = f.clock.Add(time.Minute)
				return Consent{r, true}, nil
			}
		},
		"clockRollback": func(f *provisioningFixture) {
			f.local.Confirm = func(_ context.Context, r Review) (Consent, error) {
				f.clock = f.clock.Add(-time.Second)
				return Consent{r, true}, nil
			}
		},
		"editedApproval": func(f *provisioningFixture) {
			f.local.Confirm = func(_ context.Context, r Review) (Consent, error) { r.Guest.Boot[0]++; return Consent{r, true}, nil }
		},
		"missingLocalConfirmation": func(f *provisioningFixture) { f.local.Confirm = nil },
		"wrongTicket": func(f *provisioningFixture) {
			f.local.Confirm = func(_ context.Context, r Review) (Consent, error) { r.Ticket[0]++; return Consent{r, true}, nil }
		},
		"notIsolated":            func(f *provisioningFixture) { f.initial.NoNIC = false },
		"privileged":             func(f *provisioningFixture) { f.initial.Unprivileged = false },
		"hostMount":              func(f *provisioningFixture) { f.initial.NoHostMounts = false },
		"maintenance":            func(f *provisioningFixture) { f.initial.NoMaintenance = false },
		"ownerMissing":           func(f *provisioningFixture) { f.initial.Guest.Owner = [32]byte{} },
		"guestKeysChanged":       func(f *provisioningFixture) { f.initial.KeySHA256[0] = strings.Repeat("a", 64) },
		"wrongGuest":             func(f *provisioningFixture) { f.initial.ReleaseFile = string(sampleFiles(profiles[1])[releasePath]) },
		"wrongABI":               func(f *provisioningFixture) { f.initial.CompatibleABI = false },
		"nativeSignatureUnknown": func(f *provisioningFixture) { f.initial.NativeSignatures = false },
		"extraChanges":           func(f *provisioningFixture) { f.initial.ExactTransaction = false },
		"changedSolver":          func(f *provisioningFixture) { f.initial.Packages[1].Version = "other" },
		"unresolved":             func(f *provisioningFixture) { f.initial.Pending = [16]byte{1} },
		"dbChanged":              func(f *provisioningFixture) { f.initial.OpkgStatus += "\n" },
		"oldCore":                func(f *provisioningFixture) { f.initial.HasNoCore = false },
		"revisionDrift": func(f *provisioningFixture) {
			f.lock.Probe = func(context.Context, Release) (Resolution, error) { r := f.initial; r.Revision++; return r, nil }
		},
		"sessionDrift": func(f *provisioningFixture) {
			f.lock.Probe = func(context.Context, Release) (Resolution, error) {
				r := f.initial
				r.Guest.Session[0]++
				return r, nil
			}
		},
		"missingCommit": func(f *provisioningFixture) { f.lock.Commit = nil },
	}
	for name, edit := range cases {
		t.Run(name, func(t *testing.T) {
			f := newProvisioning(t)
			edit(f)
			r, err := f.run(t.Context())
			if err == nil || errors.Is(err, ErrUnconfirmed) || r != (Receipt{}) || f.begins+f.attempts+f.commits != 0 {
				t.Fatal("unsafe dispatch", err)
			}
		})
	}
}

func TestGuestInstallUncertain(t *testing.T) {
	cases := map[string]func(*provisioningFixture){
		"pendingMismatch": func(f *provisioningFixture) {
			old := f.lock.Begin
			f.lock.Begin = func(c context.Context, q Review) (Pending, error) { m, e := old(c, q); m.Revision++; return m, e }
		},
		"lostAck": func(f *provisioningFixture) {
			f.lock.ApplyOpkg = func(context.Context, Pending, Payload) (Pending, error) {
				f.attempts++
				return Pending{}, io.ErrUnexpectedEOF
			}
		},
		"ownerMismatch":     func(f *provisioningFixture) { f.applied.Guest.Owner[0]++ },
		"guestReboot":       func(f *provisioningFixture) { f.applied.Guest.Boot[0]++ },
		"pluginStarted":     func(f *provisioningFixture) { f.applied.ServiceDisabled = false },
		"wrongCore":         func(f *provisioningFixture) { f.applied.CoreHash = strings.Repeat("c", 64) },
		"dependencyMissing": func(f *provisioningFixture) { f.applied.OpkgStatus = f.initial.OpkgStatus },
		"priorLibraryChanged": func(f *provisioningFixture) {
			f.applied.OpkgStatus = strings.Replace(f.applied.OpkgStatus, "1.2-r1", "1.2-r2", 1)
		},
		"newVersionChanged": func(f *provisioningFixture) {
			f.applied.OpkgStatus = strings.Replace(f.applied.OpkgStatus, pluginVersion, "other", 1)
		},
		"unexpectedPackage": func(f *provisioningFixture) {
			f.applied.OpkgStatus += "Package: extra\nVersion: 1\nArchitecture: all\nStatus: install ok installed\n\n"
		},
		"secondReadDrift": func(f *provisioningFixture) {
			old := f.lock.Readback
			f.lock.Readback = func(c context.Context, m Pending) (Read, error) {
				r, e := old(c, m)
				if f.reads == 2 {
					r.Guest.Instance[0]++
				}
				return r, e
			}
		},
		"undurableCommit": func(f *provisioningFixture) {
			f.lock.Commit = func(context.Context, Receipt) error { return io.ErrShortWrite }
		},
	}
	for name, edit := range cases {
		t.Run(name, func(t *testing.T) {
			f := newProvisioning(t)
			edit(f)
			r, err := f.run(t.Context())
			if !errors.Is(err, ErrUnconfirmed) || r != (Receipt{}) || f.initial.Pending == [16]byte{} || f.commits != 0 {
				t.Fatal("uncertain write got success", err)
			}
			attempts := f.attempts
			if _, err := f.run(t.Context()); !errors.Is(err, ErrDeclined) || f.attempts != attempts || f.begins != 1 {
				t.Fatal("pending transaction replayed", err)
			}
		})
	}
}

func TestGuestInstallCompetingApprovals(t *testing.T) {
	f := newProvisioning(t)
	const n = 12
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	waiting := make(chan struct{}, n)
	release := make(chan struct{})
	f.local.Confirm = func(c context.Context, r Review) (Consent, error) {
		waiting <- struct{}{}
		select {
		case <-release:
			return Consent{r, true}, nil
		case <-c.Done():
			return Consent{}, c.Err()
		}
	}
	result := make(chan error, n)
	for range n {
		go func() { _, err := f.run(ctx); result <- err }()
	}
	for range n {
		select {
		case <-waiting:
		case <-ctx.Done():
			t.Fatal("concurrent prompt missing")
		}
	}
	close(release)
	success := 0
	for range n {
		if e := <-result; e == nil {
			success++
		} else if !errors.Is(e, ErrDeclined) {
			t.Fatal(e)
		}
	}
	if success != 1 || f.attempts != 1 || f.begins != 1 || f.commits != 1 || f.reads != 2 {
		t.Fatal("competing transactions committed")
	}
}

func TestGuestInstallSourceMedia(t *testing.T) {
	f := newProvisioning(t)
	m := Manifest{Name: "mihomo", Version: "1.0-r1", Arch: "x86_64", Depends: []string{"libc"}}
	for _, b := range [][]byte{[]byte("raw executable"), ipkFixture(t, Manifest{Name: "other", Version: "1.0-r1", Arch: "x86_64", Depends: []string{"libc"}}),
		coreFixtureIPK(t, m, "script"), coreFixtureIPK(t, m, "setuid"), coreFixtureIPK(t, m, "extra")} {
		if err := os.WriteFile(f.core.Name(), b, 0600); err != nil {
			t.Fatal(err)
		}
		f.p.release.Packages[11].SHA256 = sum(b)
		f.p.release.Packages[11].Size = int64(len(b))
		_, err := media(t.Context(), f.p, func(_ context.Context, id string) (string, error) { return f.bytes[id], nil }, f.core)
		if !errors.Is(err, ErrMedia) {
			t.Fatal("unexpected core payload accepted")
		}
	}
}

func TestGuestInstallCancellation(t *testing.T) {
	for _, phase := range []string{"approval", "begin", "apply", "readback"} {
		t.Run(phase, func(t *testing.T) {
			f := newProvisioning(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			want := ErrUnconfirmed
			switch phase {
			case "approval":
				f.local.Confirm = func(ctx context.Context, r Review) (Consent, error) { cancel(); return Consent{r, true}, nil }
				want = ErrDeclined
			case "begin":
				prev := f.lock.Begin
				f.lock.Begin = func(ctx context.Context, r Review) (Pending, error) { m, e := prev(ctx, r); cancel(); return m, e }
			case "apply":
				prev := f.lock.ApplyOpkg
				f.lock.ApplyOpkg = func(ctx context.Context, r Pending, b Payload) (Pending, error) {
					m, e := prev(ctx, r, b)
					cancel()
					return m, e
				}
			case "readback":
				prev := f.lock.Readback
				f.lock.Readback = func(ctx context.Context, r Pending) (Read, error) { m, e := prev(ctx, r); cancel(); return m, e }
			}
			r, err := f.run(ctx)
			if !errors.Is(err, want) || r != (Receipt{}) || f.commits != 0 || f.attempts > 1 || phase == "begin" && f.attempts != 0 {
				t.Fatal("cancelled operation was acknowledged", err)
			}
		})
	}
}
