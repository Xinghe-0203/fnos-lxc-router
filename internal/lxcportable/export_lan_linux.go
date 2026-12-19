package lxcportable

import (
	"archive/tar"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"io"

	"fnos-router/internal/guest"
	"fnos-router/internal/lxcportable/coldlan"
)

// LANFileDigests belong only in the private source operator's record,
// alongside the reviewed tuple and final artifact identity. Neither that
// record nor the operator-supplied MAC is covered by the v1 signature.
type LANFileDigests struct {
	Network string `json:"sourceNetworkSHA256"`
	DHCP    string `json:"sourceDHCPSHA256"`
}

// ExportLAN emits the same v1 stream as Export. Additionally require the
// canonical static pair and return measurements only on complete success.
// The caller must still discard partial output and verify the published bytes.
func (s Store) ExportLAN(ctx context.Context, source Source, id string, key ed25519.PrivateKey, dst io.Writer, reviewed guest.Network) (Manifest, LANFileDigests, error) {
	return s.exportLAN(ctx, source, id, key, dst, reviewed, checkedMapping, shiftedRoot(id))
}

func (s Store) exportLAN(ctx context.Context, source Source, id string, key ed25519.PrivateKey, dst io.Writer, reviewed guest.Network, check func(Mapping) error, policy diskPolicy) (Manifest, LANFileDigests, error) {
	network, dhcp, err := coldlan.StaticPair(reviewed)
	if err != nil {
		return Manifest{}, LANFileDigests{}, coldlan.ErrLayout
	}
	lan := sourceLANCheck{network: network, dhcp: dhcp}
	m, err := s.exportObserved(ctx, source, id, key, dst, check, policy, &lan)
	if err != nil {
		return Manifest{}, LANFileDigests{}, err
	}
	return m, lan.files, nil
}

type sourceLANCheck struct {
	network, dhcp string
	files         LANFileDigests
}

func (c *sourceLANCheck) put(ctx context.Context, h *tar.Header, src io.Reader, canonical io.Writer) error {
	if !lanEntry(h) {
		return coldlan.ErrLayout
	}
	if h.Name != networkFile && h.Name != dhcpFile {
		_, err := io.CopyN(canonical, src, h.Size)
		return err
	}
	// lanEntry caps these regular files at 4 KiB. Measure the actual
	// stopped-source bytes, not a rendered template or a destination copy.
	b := make([]byte, h.Size)
	if _, err := io.ReadFull(src, b); err != nil {
		return fail(ctx, ErrBundle)
	}
	if _, err := canonical.Write(b); err != nil {
		return fail(ctx, ErrBundle)
	}
	want, digest := c.network, &c.files.Network
	if h.Name == dhcpFile {
		want, digest = c.dhcp, &c.files.DHCP
	}
	if string(b) != want {
		return coldlan.ErrLayout
	}
	sum := sha256.Sum256(b)
	*digest = hex.EncodeToString(sum[:])
	return nil
}

func (c *sourceLANCheck) finish(ctx context.Context) error {
	if !validHex(c.files.Network, 64) || !validHex(c.files.DHCP, 64) {
		return coldlan.ErrSource
	}
	return ctx.Err()
}
