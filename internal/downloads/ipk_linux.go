package downloads

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"strings"
)

// ReadPinnedIPK returns an immutable copy of the actual bytes hashed, never
// a path to reopen. It does not fetch, extract or authorize their execution.
// Callers must bind the digest and length to an independent trust decision.
func (m *Manager) ReadPinnedIPK(ctx context.Context, id string) (string, error) {
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	a, err := m.begin(id)
	if err != nil {
		return "", err
	}
	defer m.end(id)
	if a.URL == "" || a.Kind != "package" || a.Format != "ipk" || a.Size <= 0 || a.Size > guestPackageLimit || !validPin(a.SHA256) {
		return "", ErrUnknown
	}
	f, pin, err := m.open(a)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	var out strings.Builder
	out.Grow(int(a.Size))
	n, err := copyLimited(ctx, io.MultiWriter(h, &out), f, a.Size, nil)
	if err != nil {
		return "", err
	}
	if n != a.Size {
		return "", ErrSize
	}
	if pin != a.SHA256 || hex.EncodeToString(h.Sum(nil)) != pin {
		return "", ErrChecksum
	}
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	return out.String(), nil
}
