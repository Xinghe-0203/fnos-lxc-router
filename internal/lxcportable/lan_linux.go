package lxcportable

import (
	"archive/tar"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"slices"
	"strings"

	"fnos-router/internal/guest"
	"fnos-router/internal/lxcportable/coldlan"
)

// LANChange contains the exact local preview and a SEPARATE network-file
// digest from the source record. A proposal is never an authorization token.
type LANChange struct {
	Source, Target       guest.Network
	ExpectedSourceSHA256 [sha256.Size]byte
	Reviewed             coldlan.Proposal
}

// LANReview separates the authenticated input from the locally derived,
// UNSIGNED inventory. Only Source is covered by the original signature.
// No mapping, bridge, address availability or permission to connect is implied.
type LANReview struct {
	Source                               Manifest
	SourceArchiveSHA256, SourceKeySHA256 [sha256.Size]byte
	SourceMAC, TargetMAC                 string
	BeforeSHA256, AfterSHA256            [sha256.Size]byte
	UnsignedRootfsSHA256                 string
	TarBytes, DataBytes                  int64
	Entries                              int
}

// Only the inventory fields are used by readTree and populate. Leave all
// signer-bound provenance blank: this can never pass Manifest.valid.
func (r LANReview) inventory() Manifest {
	return Manifest{SHA256: r.UnsignedRootfsSHA256, TarBytes: r.TarBytes, DataBytes: r.DataBytes, Entries: r.Entries, Hardlinks: r.Source.Hardlinks, UserAttrs: r.Source.UserAttrs}
}

// ReviewLAN rechecks the signed backup against an independently approved
// Verify result and recomputes the exact coldlan preview from its actual files.
// No payload is written to a named file. The controller must separately review the
// result, receiver and fresh mapping before allowing RestoreLAN.
func (s Store) ReviewLAN(ctx context.Context, src io.Reader, pinned ed25519.PublicKey, original Manifest, change LANChange) (LANReview, error) {
	review, f, err := s.deriveLAN(ctx, src, pinned, original, change)
	if f != nil {
		f.Close()
	}
	return review, err
}

// RestoreLAN derives a NEW detached disk from a fresh read of the original
// signed stream. Never opens the original guest or a previously prepared disk.
// Destination must reserve a different free mapping and commit without replace.
func (s Store) RestoreLAN(ctx context.Context, src io.Reader, pinned ed25519.PublicKey, approved LANReview, change LANChange, target Destination, mapping Mapping) error {
	if !mapping.valid() {
		return ErrOwner
	}
	return s.restoreLAN(ctx, src, pinned, approved, change, target, mapping)
}

func (s Store) restoreLAN(ctx context.Context, src io.Reader, pinned ed25519.PublicKey, approved LANReview, change LANChange, target Destination, mapping Mapping) error {
	if target == nil {
		return ErrOwner
	}
	got, f, err := s.deriveLAN(ctx, src, pinned, approved.Source, change)
	if err != nil {
		return err
	}
	defer f.Close()
	if got != approved {
		return ErrOwner
	}
	return prepareVerified(ctx, f, got.inventory(), target, mapping)
}

func (s Store) deriveLAN(ctx context.Context, src io.Reader, pinned ed25519.PublicKey, original Manifest, change LANChange) (LANReview, *os.File, error) {
	if err := ctx.Err(); err != nil {
		return LANReview{}, nil, err
	}
	if src == nil || len(pinned) != ed25519.PublicKeySize || !original.valid(s.limit()) {
		return LANReview{}, nil, ErrOwner
	}
	if change.ExpectedSourceSHA256 == ([sha256.Size]byte{}) || change.ExpectedSourceSHA256 != change.Reviewed.BeforeSHA256 {
		return LANReview{}, nil, coldlan.ErrSource
	}
	// Snapshot the only mutable review inputs before calling an external reader.
	// The template can change at most three fixed options and three DNS lines.
	if len(change.Source.DNS) > 3 || len(change.Target.DNS) > 3 || len(change.Reviewed.Changes) > 6 {
		return LANReview{}, nil, coldlan.ErrLayout
	}
	change.Source.DNS = slices.Clone(change.Source.DNS)
	change.Target.DNS = slices.Clone(change.Target.DNS)
	change.Reviewed.Changes = slices.Clone(change.Reviewed.Changes)
	pinned = slices.Clone(pinned)
	whole := sha256.New()
	m, source, err := s.receive(ctx, io.TeeReader(src, whole), pinned)
	if err != nil {
		return LANReview{}, nil, err
	}
	defer source.Close()
	if m != original {
		return LANReview{}, nil, ErrOwner
	}

	// Use a second unlinked, bounded file. Revalidate the source on the very
	// pass that copies it, and independently re-read the resulting inventory.
	f, err := s.spool()
	if err != nil {
		return LANReview{}, nil, err
	}
	sum := sha256.New()
	out := &sink{ctx, io.MultiWriter(f, sum), s.limit()}
	stage := lanWriter{writer: tar.NewWriter(out), change: change}
	if err := readTree(ctx, source, m, &stage); err != nil {
		f.Close()
		return LANReview{}, nil, err
	}
	r := LANReview{
		Source: m, SourceKeySHA256: sha256.Sum256(pinned),
		SourceMAC: change.Source.MAC, TargetMAC: change.Target.MAC,
		BeforeSHA256: change.ExpectedSourceSHA256, AfterSHA256: change.Reviewed.AfterSHA256,
		UnsignedRootfsSHA256: hex.EncodeToString(sum.Sum(nil)),
		TarBytes:             s.limit() - out.left,
		DataBytes:            m.DataBytes + stage.delta,
		Entries:              m.Entries,
	}
	copy(r.SourceArchiveSHA256[:], whole.Sum(nil))
	if r.DataBytes > maxData {
		f.Close()
		return LANReview{}, nil, fail(ctx, ErrLimit)
	}
	if r.UnsignedRootfsSHA256 == m.SHA256 || f.Sync() != nil {
		f.Close()
		return LANReview{}, nil, fail(ctx, ErrStage)
	}
	if err := readTree(ctx, f, r.inventory(), nil); err != nil {
		f.Close()
		return LANReview{}, nil, err
	}
	return r, f, nil
}

const (
	networkFile = "etc/config/network"
	dhcpFile    = "etc/config/dhcp"
)

// readTree already rejects noncanonical names, indirect hard links, duplicates and
// nondirectory ancestors. For the LAN pair also match the detached NIC's
// guest ownership/mode policy and reject alternate spellings and link aliases.
func lanEntry(h *tar.Header) bool {
	var link string
	if h.Typeflag == tar.TypeSymlink {
		link = guestTarget(h.Name, h.Linkname)
	} else if h.Typeflag == tar.TypeLink {
		// A LAN rewrite must never also rewrite another path to the same inode.
		// The reverse ordering is rejected by the regular-file check below.
		link = h.Linkname
	}
	for _, name := range [...]string{"etc", "etc/config", networkFile, dhcpFile} {
		if strings.EqualFold(link, name) {
			return false
		}
		if !strings.EqualFold(h.Name, name) {
			continue
		}
		if h.Name != name || h.Uid != 0 || h.Gid != 0 || len(h.PAXRecords) != 0 {
			return false
		}
		if name == networkFile || name == dhcpFile {
			return h.Typeflag == tar.TypeReg && h.Mode&^0644 == 0 && h.Mode&0400 != 0 && h.Size > 0 && h.Size <= 4096
		}
		return h.Typeflag == tar.TypeDir && h.Mode&^0755 == 0 && h.Mode&0500 == 0500
	}
	return true
}

type lanWriter struct {
	writer   *tar.Writer
	change   LANChange
	dhcp     string
	replaced bool
	delta    int64
}

func (w *lanWriter) put(ctx context.Context, h *tar.Header, src io.Reader, canonical io.Writer) error {
	if !lanEntry(h) {
		return coldlan.ErrLayout
	}
	if h.Name != networkFile && h.Name != dhcpFile {
		if err := w.writer.WriteHeader(h); err != nil {
			return err
		}
		_, err := io.CopyN(io.MultiWriter(canonical, w.writer), src, h.Size)
		return err
	}
	// Canonical sibling order guarantees dhcp precedes network. Never mutate
	// the header used for the original hash or interpret a guest path on host.
	b := make([]byte, h.Size)
	if _, err := io.ReadFull(src, b); err != nil {
		return fail(ctx, ErrBundle)
	}
	if _, err := canonical.Write(b); err != nil {
		return fail(ctx, ErrBundle)
	}
	next := *h
	if h.Name == dhcpFile {
		w.dhcp = string(b)
	} else {
		p, err := coldlan.Preview(coldlan.ColdCopy{
			Network: string(b), DHCP: w.dhcp, ExpectedSHA256: w.change.ExpectedSourceSHA256, Source: w.change.Source,
		}, w.change.Target)
		if err != nil {
			return err
		}
		want := w.change.Reviewed
		if p.BeforeSHA256 != want.BeforeSHA256 || p.AfterSHA256 != want.AfterSHA256 || p.Network != want.Network || !slices.Equal(p.Changes, want.Changes) {
			return ErrOwner
		}
		b = []byte(p.Network)
		next.Size = int64(len(b))
		w.delta = next.Size - h.Size
		w.replaced = true
	}
	if err := w.writer.WriteHeader(&next); err != nil {
		return err
	}
	_, err := w.writer.Write(b)
	return err
}

func (w *lanWriter) finish(ctx context.Context) error {
	if !w.replaced {
		return coldlan.ErrSource
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return w.writer.Close()
}
