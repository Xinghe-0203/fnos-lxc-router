package lxcportable

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"fnos-router/internal/guest"
	"fnos-router/internal/lxcportable/coldlan"
)

func lanFixture(t *testing.T) (sample, LANChange) {
	t.Helper()
	x := fixture(t)
	lab, files := serviceFixture(t)
	// Independently captured at synthetic source, before export.
	pin := sha256.Sum256([]byte(files[lanPath]))
	p, err := coldlan.Preview(coldlan.ColdCopy{Source: lab.Source.Network, ExpectedSHA256: pin, Network: files[lanPath], DHCP: files[dhcpPath]}, lab.Target.Network)
	must(t, err)
	writeServiceFiles(t, x.src.root, files)
	return x, LANChange{Source: lab.Source.Network, Target: lab.Target.Network, ExpectedSourceSHA256: pin, Reviewed: p}
}

func reviewFixture(t *testing.T, x sample, c LANChange) (LANReview, []byte) {
	t.Helper()
	m, wire := x.export(t)
	approved, err := x.store.Verify(t.Context(), bytes.NewReader(wire), x.pub)
	must(t, err)
	if approved != m {
		t.Fatal("wrong signed source")
	}
	r, err := x.store.ReviewLAN(t.Context(), bytes.NewReader(wire), x.pub, approved, c)
	must(t, err)
	if r.Source != approved || r.SourceKeySHA256 != sha256.Sum256(x.pub) || r.SourceArchiveSHA256 != sha256.Sum256(wire) || r.UnsignedRootfsSHA256 == m.SHA256 || r.inventory().valid(maxBytes) {
		t.Fatal("unsigned inventory confused with signed source")
	}
	noFiles(t, x.dst.private)
	noFiles(t, x.store.Dir)
	return r, wire
}

// Compare EVERY entry with the independently opened S tree, including
// unrelated files, long PAX names, links, mode, owner and nanosecond mtimes.
// No re-signing of the resulting disk. A fresh inventory must match its review.
func checkLANDisk(t *testing.T, x sample, wire []byte, r LANReview, c LANChange) {
	t.Helper()
	root := filepath.Join(x.dst.private, r.UnsignedRootfsSHA256, "rootfs")
	got, err := writeTree(t.Context(), root, Manifest{}, maxBytes, io.Discard, x.local, privateRoot)
	must(t, err)
	if got != r.inventory() || r.inventory().valid(maxBytes) || r.Entries != r.Source.Entries || r.SourceArchiveSHA256 != sha256.Sum256(wire) ||
		r.BeforeSHA256 != c.ExpectedSourceSHA256 || r.AfterSHA256 != sha256.Sum256([]byte(c.Reviewed.Network)) {
		t.Fatal("wrong unsigned inventory or source pins")
	}
	count := 0
	must(t, filepath.Walk(x.src.root, func(p string, old os.FileInfo, err error) error {
		must(t, err)
		name, err := filepath.Rel(x.src.root, p)
		must(t, err)
		next := filepath.Join(root, name)
		now, err := os.Lstat(next)
		must(t, err)
		count++
		a, b := old.Sys().(*syscall.Stat_t), now.Sys().(*syscall.Stat_t)
		if os.SameFile(old, now) || old.Mode() != now.Mode() || !old.ModTime().Equal(now.ModTime()) || a.Uid != b.Uid || a.Gid != b.Gid {
			t.Fatal("unexpected inode, metadata or mapping", name)
		}
		switch {
		case old.Mode().IsRegular():
			expect, err := os.ReadFile(p)
			must(t, err)
			actual, err := os.ReadFile(next)
			must(t, err)
			if name == lanPath {
				if sha256.Sum256(expect) != c.ExpectedSourceSHA256 || bytes.Equal(expect, actual) {
					t.Fatal("stale or changed source network")
				}
				expect = []byte(c.Reviewed.Network)
			}
			if !bytes.Equal(actual, expect) {
				t.Fatal("unexpected bytes", name)
			}
		case old.Mode()&os.ModeSymlink != 0:
			from, err := os.Readlink(p)
			must(t, err)
			to, err := os.Readlink(next)
			must(t, err)
			if from != to {
				t.Fatal("unexpected symlink", name)
			}
		}
		return nil
	}))
	if count != r.Entries {
		t.Fatal("extra or missing entries")
	}
}

func TestLANRestoreDNSGrowthAndShrink(t *testing.T) {
	for _, grow := range []bool{true, false} {
		name := "shrink"
		if grow {
			name = "grow"
		}
		t.Run(name, func(t *testing.T) {
			x, c := lanFixture(t)
			c.Target.Address = "10.91.2.19/25"
			c.Target.DNS = []string{"10.91.2.3", "10.91.2.1", "10.91.2.2"}
			if !grow {
				c.Source, c.Target = c.Target, c.Source
			}
			n, d, err := guest.InitialLAN(c.Source)
			must(t, err)
			c.ExpectedSourceSHA256 = sha256.Sum256([]byte(n))
			c.Reviewed, err = coldlan.Preview(coldlan.ColdCopy{Source: c.Source, Network: n, DHCP: d, ExpectedSHA256: c.ExpectedSourceSHA256}, c.Target)
			must(t, err)
			writeServiceFiles(t, x.src.root, map[string]string{lanPath: n})
			must(t, os.Chmod(filepath.Join(x.src.root, lanPath), 0644))
			// Exercise streaming beyond a single tar read quota.
			must(t, os.WriteFile(filepath.Join(x.src.root, "etc/openclash/rules.db"), bytes.Repeat([]byte{1, 0, 2}, 1<<17), 0600))
			r, wire := reviewFixture(t, x, c)
			if len(c.Reviewed.Changes) != 6 || r.DataBytes-r.Source.DataBytes != int64(len(c.Reviewed.Network)-len(n)) || (r.DataBytes > r.Source.DataBytes) != grow {
				t.Fatal("incorrect DNS delta")
			}
			must(t, x.store.restoreLAN(t.Context(), bytes.NewReader(wire), x.pub, r, c, x.dst, x.mapping))
			checkLANDisk(t, x, wire, r, c)
			if err := x.store.restoreLAN(t.Context(), bytes.NewReader(wire), x.pub, r, c, x.dst, x.mapping); !errors.Is(err, errBusy) {
				t.Fatal("duplicate disk replaced", err)
			}
			checkLANDisk(t, x, wire, r, c)
			noFiles(t, x.store.Dir)
		})
	}
}

func TestLANRejectStaleEvidenceBeforeReceiver(t *testing.T) {
	x, c := lanFixture(t)
	r, wire := reviewFixture(t, x, c)
	mp := Mapping{700000, 900000}
	restore := func(w []byte, key ed25519.PublicKey, r LANReview, c LANChange) error {
		return x.store.RestoreLAN(t.Context(), bytes.NewReader(w), key, r, c, x.dst, mp)
	}
	// The receiver is never allowed to attempt a real ID translation.
	x.dst.mode = "reserved"
	for name, edit := range map[string]func(*LANReview, *LANChange){
		"generation":   func(r *LANReview, c *LANChange) { r.Source.Revision += 2 },
		"source-owner": func(r *LANReview, c *LANChange) { r.Source.SourceBinding = strings.Repeat("b", 64) },
		"source-key":   func(r *LANReview, c *LANChange) { r.SourceKeySHA256[0] ^= 1 },
		"envelope":     func(r *LANReview, c *LANChange) { r.SourceArchiveSHA256[0] ^= 1 },
		"missing-pin":  func(r *LANReview, c *LANChange) { c.ExpectedSourceSHA256 = [32]byte{} },
		"changed-pin":  func(r *LANReview, c *LANChange) { c.ExpectedSourceSHA256[0] ^= 1 },
		"false-matching-pin": func(r *LANReview, c *LANChange) {
			c.ExpectedSourceSHA256[0] ^= 1
			c.Reviewed.BeforeSHA256 = c.ExpectedSourceSHA256
			r.BeforeSHA256 = c.ExpectedSourceSHA256
		},
		"stale-before": func(r *LANReview, c *LANChange) { r.BeforeSHA256[0] ^= 1 },
		"stale-after":  func(r *LANReview, c *LANChange) { r.AfterSHA256[0] ^= 1 },
		"forged-output": func(r *LANReview, c *LANChange) {
			c.Reviewed.Network += "\n"
			c.Reviewed.AfterSHA256 = sha256.Sum256([]byte(c.Reviewed.Network))
			r.AfterSHA256 = c.Reviewed.AfterSHA256
		},
		"unreviewed-line": func(r *LANReview, c *LANChange) { c.Reviewed.Changes[0].Line++ },
		"missing-diff":    func(r *LANReview, c *LANChange) { c.Reviewed.Changes = nil },
		"old-tuple":       func(r *LANReview, c *LANChange) { c.Source.Gateway = "10.91.1.2" },
		"invalid-dns":     func(r *LANReview, c *LANChange) { c.Target.DNS = nil },
		"other-target":    func(r *LANReview, c *LANChange) { c.Target.Address = "10.91.2.20/24" },
		"no-change":       func(r *LANReview, c *LANChange) { c.Target = c.Source },
		"mac-only-drift":  func(r *LANReview, c *LANChange) { c.Target.MAC = "02:00:00:11:22:33" },
		"unsigned-root":   func(r *LANReview, c *LANChange) { r.UnsignedRootfsSHA256 = r.Source.SHA256 },
		"data-size":       func(r *LANReview, c *LANChange) { r.DataBytes++ },
		"tar-size":        func(r *LANReview, c *LANChange) { r.TarBytes += 512 },
		"count":           func(r *LANReview, c *LANChange) { r.Entries++ },
	} {
		t.Run(name, func(t *testing.T) {
			approval, change := r, c
			change.Reviewed.Changes = slices.Clone(c.Reviewed.Changes)
			edit(&approval, &change)
			if err := restore(wire, x.pub, approval, change); err == nil || x.dst.calls != 0 {
				t.Fatal("stale data escaped preflight", err)
			}
		})
	}
	other, key, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	changed := bytes.Clone(wire)
	changed[len(changed)-1] ^= 1
	for _, w := range [][]byte{changed, wire[:len(wire)-1], append(bytes.Clone(wire), 0)} {
		if err := restore(w, x.pub, r, c); err == nil {
			t.Fatal("damaged envelope")
		}
	}
	if err := restore(wire, other, r, c); !errors.Is(err, ErrOwner) {
		t.Fatal("untrusted signer", err)
	}
	// Even an otherwise identical source re-signed by another synthetic key
	// cannot consume the prior review. Nor can a changed, valid signed tree.
	x.pub, x.key = other, key
	m, again := x.export(t)
	if m != r.Source || !errors.Is(restore(again, other, r, c), ErrOwner) {
		t.Fatal("envelope substitution")
	}
	must(t, os.WriteFile(filepath.Join(x.src.root, hostsPath), []byte("changed"), 0600))
	_, changed = x.export(t)
	if err := restore(changed, other, r, c); !errors.Is(err, ErrOwner) {
		t.Fatal("changed source", err)
	}
	if x.dst.calls != 0 {
		t.Fatal("unverified input reached receiver")
	}
	noFiles(t, x.dst.private)
	noFiles(t, x.store.Dir)
}

func TestLANRejectAuthenticCustomOrAliasedInputs(t *testing.T) {
	for _, name := range []string{"extra-uci", "server-dhcp", "oversized", "missing-network", "missing-dhcp", "alias-file", "alias-directory", "hard-alias-first", "hard-alias-last", "case-alias", "link-network", "link-dhcp", "link-parent", "unsafe-config", "unsafe-file", "executable"} {
		t.Run(name, func(t *testing.T) {
			x, c := lanFixture(t)
			root := x.src.root
			n, d := filepath.Join(root, lanPath), filepath.Join(root, dhcpPath)
			switch name {
			case "extra-uci":
				raw, err := os.ReadFile(n)
				must(t, err)
				raw = append(raw, []byte("# custom\n")...)
				must(t, os.WriteFile(n, raw, 0600))
				c.ExpectedSourceSHA256 = sha256.Sum256(raw)
				c.Reviewed.BeforeSHA256 = c.ExpectedSourceSHA256
			case "server-dhcp":
				raw, err := os.ReadFile(d)
				must(t, err)
				must(t, os.WriteFile(d, bytes.Replace(raw, []byte("ignore '1'"), []byte("ignore '0'"), 1), 0600))
			case "oversized":
				must(t, os.WriteFile(n, make([]byte, 4097), 0600))
			case "missing-network":
				must(t, os.Rename(n, n+".saved"))
			case "missing-dhcp":
				must(t, os.Rename(d, d+".saved"))
			case "hard-alias-first":
				must(t, os.Link(n, filepath.Join(root, "backup")))
			case "hard-alias-last":
				must(t, os.Link(d, filepath.Join(root, "usr/dhcp")))
			case "alias-file":
				must(t, os.Symlink("/etc/./config//network", filepath.Join(root, "backup")))
			case "alias-directory":
				must(t, os.Symlink("../etc/config", filepath.Join(root, "usr/backup")))
			case "case-alias":
				must(t, os.WriteFile(filepath.Join(root, "etc/config/NETWORK"), []byte("alias"), 0600))
			case "link-network", "link-dhcp", "link-parent":
				path := map[string]string{"link-network": n, "link-dhcp": d, "link-parent": filepath.Dir(n)}[name]
				must(t, os.Rename(path, path+".real"))
				must(t, os.Symlink(filepath.Base(path)+".real", path))
			case "unsafe-config":
				must(t, os.Chmod(filepath.Dir(n), 0775))
			case "unsafe-file":
				must(t, os.Chmod(d, 0664))
			case "executable":
				must(t, os.Chmod(n, 0700))
			}
			var out bytes.Buffer
			measured, files, err := x.store.exportLAN(t.Context(), x.src, sampleID, x.key, &out, c.Source, x.local, privateRoot)
			if err == nil || measured != (Manifest{}) || files != (LANFileDigests{}) || out.Len() != 0 {
				t.Fatal("unsupported pair produced a source measurement or archive")
			}
			// Ordinary v1 export and exact verification still work.
			m, wire := x.export(t)
			_, err = x.store.Verify(t.Context(), bytes.NewReader(wire), x.pub)
			must(t, err)
			r, err := x.store.ReviewLAN(t.Context(), bytes.NewReader(wire), x.pub, m, c)
			if err == nil || r != (LANReview{}) || x.dst.calls != 0 {
				t.Fatal("unsafe review", err)
			}
			noFiles(t, x.store.Dir)
			noFiles(t, x.dst.private)
		})
	}
	for _, h := range []*tar.Header{
		{Name: networkFile, Typeflag: tar.TypeReg, Uid: 1, Size: 1, Mode: 0600},
		{Name: dhcpFile, Typeflag: tar.TypeReg, Gid: 1, Size: 1, Mode: 0644},
		{Name: "etc/config", Typeflag: tar.TypeDir, Gid: 1, Mode: 0755},
		{Name: "etc", Typeflag: tar.TypeDir, Mode: 0777},
	} {
		if lanEntry(h) {
			t.Fatal("invalid LAN metadata", h.Name)
		}
	}
}

func TestLANNoPartialPublishAndR0Survives(t *testing.T) {
	x, c := lanFixture(t)
	r, wire := reviewFixture(t, x, c)
	must(t, x.restore(t, r.Source, wire))
	pristine := x
	pristine.src.root = filepath.Join(x.dst.private, r.Source.SHA256, "rootfs")
	check := func() {
		t.Helper()
		entries, err := os.ReadDir(x.dst.private)
		must(t, err)
		if len(entries) != 1 || entries[0].Name() != r.Source.SHA256 {
			t.Fatal("partial publication or lost R0")
		}
		for _, disk := range []sample{x, pristine} {
			m, w := disk.export(t)
			if m != r.Source || !bytes.Equal(w, wire) {
				t.Fatal("changed S or R0")
			}
		}
		noFiles(t, x.store.Dir)
	}
	x.dst.calls = 0
	if err := x.store.RestoreLAN(t.Context(), bytes.NewReader(wire), x.pub, r, c, x.dst, Mapping{}); !errors.Is(err, ErrOwner) || x.dst.calls != 0 {
		t.Fatal("unsafe mapping", err)
	}
	x.dst.mode = "reserved"
	mp := Mapping{700000, 900000}
	if err := x.store.RestoreLAN(t.Context(), bytes.NewReader(wire), x.pub, r, c, x.dst, mp); !errors.Is(err, errBusy) || x.dst.checked != mp {
		t.Fatal("receiver mapping bypassed", err)
	}
	for _, mode := range []string{"omit", "preexisting", "not-private", "link", "ignore", "rollback"} {
		x.dst.mode = mode
		if err := x.store.restoreLAN(t.Context(), bytes.NewReader(wire), x.pub, r, c, x.dst, x.mapping); err == nil {
			t.Fatal("published despite failure", mode)
		}
		check()
	}
	x.dst.mode = ""
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	d := &cancelBeforePublish{destination: x.dst, cancel: cancel}
	err := x.store.restoreLAN(ctx, bytes.NewReader(wire), x.pub, r, c, d, x.mapping)
	if !errors.Is(err, context.Canceled) || !d.verified {
		t.Fatal("not canceled immediately before commit", err)
	}
	check()

	// Fault after review: corrupt an unrelated file in the anonymous spool.
	got, f, err := x.store.deriveLAN(t.Context(), bytes.NewReader(wire), x.pub, r.Source, c)
	must(t, err)
	defer f.Close()
	raw := make([]byte, r.TarBytes)
	_, err = f.ReadAt(raw, 0)
	must(t, err)
	off := bytes.Index(raw, []byte("video.policy.test"))
	if got != r || off < 0 {
		t.Fatal("missing deterministic unsigned fixture")
	}
	_, err = f.WriteAt([]byte("!"), int64(off))
	must(t, err)
	if err := prepareVerified(t.Context(), f, r.inventory(), x.dst, x.mapping); !errors.Is(err, ErrBundle) {
		t.Fatal("staging corruption undetected", err)
	}
	check()
}

// An arbitrary reader must not change the review in progress via a shared
// slice. Reusing the changed inputs on a subsequent call must fail.
type firstRead struct {
	io.Reader
	mutate func()
}

func (r *firstRead) Read(b []byte) (int, error) {
	if r.mutate != nil {
		r.mutate()
		r.mutate = nil
	}
	return r.Reader.Read(b)
}

func TestLANReviewSnapshotsAndBounds(t *testing.T) {
	x, c := lanFixture(t)
	r, wire := reviewFixture(t, x, c)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := x.store.ReviewLAN(ctx, bytes.NewReader(wire), x.pub, r.Source, c); !errors.Is(err, context.Canceled) || got != (LANReview{}) {
		t.Fatal("canceled review", err)
	}
	if _, err := x.store.ReviewLAN(t.Context(), nil, x.pub, r.Source, c); !errors.Is(err, ErrOwner) {
		t.Fatal("missing input", err)
	}
	if _, err := x.store.ReviewLAN(t.Context(), bytes.NewReader(wire), x.pub, r.inventory(), c); !errors.Is(err, ErrOwner) {
		t.Fatal("unsigned provenance accepted", err)
	}
	if err := x.store.RestoreLAN(t.Context(), bytes.NewReader(wire), x.pub, r, c, nil, Mapping{700000, 900000}); !errors.Is(err, ErrOwner) {
		t.Fatal("missing destination", err)
	}
	large := c
	large.Reviewed.Changes = make([]coldlan.Change, 7)
	if _, err := x.store.ReviewLAN(t.Context(), bytes.NewReader(wire), x.pub, r.Source, large); !errors.Is(err, coldlan.ErrLayout) {
		t.Fatal("excess changes", err)
	}
	pub := bytes.Clone(x.pub)
	in := &firstRead{bytes.NewReader(wire), func() {
		pub[0] ^= 1
		c.Source.DNS[0] = "10.91.1.4"
		c.Target.DNS[0] = "10.91.2.4"
		c.Reviewed.Changes[0].Line++
	}}
	got, err := x.store.ReviewLAN(t.Context(), in, pub, r.Source, c)
	if err != nil || got != r {
		t.Fatal("review changed while reading", err)
	}
	if err := x.store.RestoreLAN(t.Context(), bytes.NewReader(wire), x.pub, r, c, x.dst, Mapping{700000, 900000}); err == nil || x.dst.calls != 0 {
		t.Fatal("modified input consumed previous review")
	}
	noFiles(t, x.dst.private)
	noFiles(t, x.store.Dir)
}

func TestExportLANOnlyAfterCompleteStoppedCapture(t *testing.T) {
	for _, name := range []string{"stale-ip", "stale-mask", "stale-gateway", "dns-order", "dhcp", "invalid-mac", "busy", "after-failure", "omit", "duplicate", "owner", "live", "short-output", "cancel", "unshifted"} {
		t.Run(name, func(t *testing.T) {
			x, change := lanFixture(t)
			n := change.Source
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var b bytes.Buffer
			var out io.Writer = &b
			switch name {
			case "stale-ip":
				n.Address = "10.91.1.10/24"
			case "stale-mask":
				n.Address = "10.91.1.9/25"
			case "stale-gateway":
				n.Gateway = "10.91.1.2"
			case "dns-order":
				n.DNS = []string{"10.91.1.1", "10.91.1.2"}
				network, _, err := guest.InitialLAN(n)
				must(t, err)
				must(t, os.WriteFile(filepath.Join(x.src.root, networkFile), []byte(network), 0600))
				slices.Reverse(n.DNS)
			case "dhcp":
				n = guest.Network{AddressMode: "dhcp", MAC: n.MAC}
			case "invalid-mac":
				n.MAC = ""
			case "busy":
				x.src.busy = true
			case "after-failure":
				x.src.afterFailure = true
			case "omit":
				x.src.omit = true
			case "duplicate":
				x.src.duplicate = true
			case "owner":
				x.src.wrongOwner = true
			case "live":
				x.src.liveRevision = true
			case "short-output":
				out = shortWriter{}
			case "cancel":
				cancel()
			}
			var m Manifest
			var files LANFileDigests
			var err error
			if name == "unshifted" {
				m, files, err = x.store.ExportLAN(ctx, x.src, sampleID, x.key, out, n)
			} else {
				m, files, err = x.store.exportLAN(ctx, x.src, sampleID, x.key, out, n, x.local, privateRoot)
			}
			if err == nil || m != (Manifest{}) || files != (LANFileDigests{}) || b.Len() != 0 {
				t.Fatal("incomplete or mismatched source produced evidence", err)
			}
			if name == "short-output" && !errors.Is(err, io.ErrShortWrite) {
				t.Fatal("did not reach output failure", err)
			}
			noFiles(t, x.store.Dir)
		})
	}
}
