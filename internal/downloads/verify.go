package downloads

import (
	"context"
	"io"
	"os"
)

// Verification is the result of one explicit read, never a durable trust bit.
// Package files have no structural check and intentionally omit Structure.
type Verification struct {
	ID        string `json:"id"`
	Size      int64  `json:"size"`
	SHA256    string `json:"sha256"`
	Structure string `json:"structure,omitempty"`
}

// Verify checks a pinned release without Download's repair/fetch fallback.
// Do not queue disk scans. Reuse the slot guard shared by import/remove.
func (m *Manager) Verify(ctx context.Context, id string) (Verification, error) {
	a, err := m.begin(id)
	if err != nil {
		return Verification{}, err
	}
	defer m.end(id)
	if a.URL == "" || !validPin(a.SHA256) || a.Size <= 0 || a.Size > a.limit() {
		return Verification{}, ErrUnknown
	}
	var structure string
	switch {
	case a.Kind == "rootfs" && a.Format == "tar.gz", a.Kind == "image" && a.Format == "img.gz":
		structure = a.Kind
	case a.Kind == "package" && (a.Format == "ipk" || a.Format == "apk"):
	default:
		return Verification{}, ErrUnknown
	}
	if !m.verifyMu.TryLock() {
		return Verification{}, ErrBusy
	}
	defer m.verifyMu.Unlock()

	f, err := m.verified(ctx, a) // Regular file, pinned size and SHA-256; also checks rootfs.
	if err != nil {
		return Verification{}, err
	}
	defer f.Close()
	if a.Kind == "image" {
		if err := unpack(ctx, a, f, io.Discard, MaxImageBytes); err != nil {
			return Verification{}, err
		}
	}
	// Catch a cache entry replaced during the scan.
	if err := m.checkDir(); err != nil {
		return Verification{}, err
	}
	checked, err := f.Stat()
	if err != nil {
		return Verification{}, err
	}
	current, err := os.Lstat(f.Name())
	if err != nil {
		return Verification{}, err
	}
	if !os.SameFile(checked, current) || current.Size() != a.Size {
		return Verification{}, ErrSize
	}
	if err := ctx.Err(); err != nil {
		return Verification{}, err
	}
	return Verification{ID: id, Size: a.Size, SHA256: a.SHA256, Structure: structure}, nil
}
