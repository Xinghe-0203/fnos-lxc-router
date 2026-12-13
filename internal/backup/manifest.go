// Package backup writes and restores portable cold guest backups. It does not
// talk to a hypervisor or activate imported networking. The caller owns the
// lifecycle lock and must recheck the stopped state while holding it.
//
// A .fnrb v1 is a standard tar.gz with manifest.json, SHA256SUMS and
// raw disk images in manifest order. No path, link, owner or permission
// from an archive is applied. SHA-256 detects accidental damage, not
// malicious replacement. Backups are NOT encrypted; use an authenticated
// channel and private encrypted storage.
package backup

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	maxHeaderBytes   = 8192
	maxManifestBytes = 64 << 10
	maxDisks         = 8
	maxEFIBytes      = int64(16 << 20)
	// MaxDiskBytes is the aggregate limit, not a per-disk allowance.
	MaxDiskBytes = int64(64 << 30)
	// MaxArchiveBytes bounds the wire body including the gzip framing.
	MaxArchiveBytes = MaxDiskBytes + maxEFIBytes + (MaxDiskBytes+maxEFIBytes)/16 + (2 << 20)
)

var (
	validID     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,47}$`)
	validHash   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	errManifest = errors.New("迁移包清单格式错误、版本不兼容或超出限额")
	errChecksum = errors.New("迁移包校验失败，文件可能已损坏")
)

// Manifest is inert source metadata, not the imported guest's launch config.
// Settings may describe the previous bridge/MAC/IP. Never apply it directly.
type Manifest struct {
	Version               int             `json:"version"`
	Arch                  string          `json:"arch"`
	CreatedAt             time.Time       `json:"createdAt"`
	SourceID              string          `json:"sourceId"`
	Settings              json.RawMessage `json:"settings"`
	Files                 []File          `json:"files"`
	RequiresNetworkReview bool            `json:"requiresNetworkReview"`
}

// File names are generated: disk0.raw is the OS, then consecutive data
// disks, then optional efi.vars. Disk bytes must always be treated as raw.
type File struct {
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

func diskName(i int) string { return fmt.Sprintf("disk%d.raw", i) }

func validDiskSize(n int64) bool {
	return n > 0 && n <= MaxDiskBytes && n%512 == 0
}

func (m *Manifest) check() (int64, error) {
	if m.Version != 1 || m.Arch != "x86_64" || m.CreatedAt.IsZero() ||
		!m.RequiresNetworkReview || !validID.MatchString(m.SourceID) ||
		len(m.Files) == 0 || len(m.Files) > maxDisks+1 || !validSettings(m.Settings) {
		return 0, errManifest
	}
	var total int64
	for i, f := range m.Files {
		if !validHash.MatchString(f.SHA256) {
			return 0, errManifest
		}
		if f.Name == "efi.vars" {
			if i == 0 || i != len(m.Files)-1 || f.Size <= 0 || f.Size > maxEFIBytes {
				return 0, errManifest
			}
		} else if i >= maxDisks || f.Name != diskName(i) ||
			!validDiskSize(f.Size) || f.Size > MaxDiskBytes-total {
			return 0, errManifest
		}
		total += f.Size
	}
	// Do not silently drop disks when a manager record disagrees with the
	// physical inventory. Small callers may omit these redundant fields.
	var record struct {
		ID    json.RawMessage `json:"id"`
		Disks json.RawMessage `json:"disks"`
		Arch  json.RawMessage `json:"arch"`
	}
	count := len(m.Files)
	if m.Files[count-1].Name == "efi.vars" {
		count--
	}
	var id, arch string
	var disks int
	if json.Unmarshal(m.Settings, &record) != nil ||
		(record.ID != nil && (json.Unmarshal(record.ID, &id) != nil || id != m.SourceID)) ||
		(record.Arch != nil && (json.Unmarshal(record.Arch, &arch) != nil || arch != m.Arch)) ||
		(record.Disks != nil && (json.Unmarshal(record.Disks, &disks) != nil || disks != count)) {
		return 0, errManifest
	}
	return total, nil
}

func validSettings(b []byte) bool {
	b = bytes.TrimSpace(b)
	return len(b) > 0 && len(b) <= maxManifestBytes && b[0] == '{' &&
		utf8.Valid(b) && json.Valid(b) && uniqueKeys(b)
}

// encoding/json normally accepts duplicate keys and matches struct fields
// case-insensitively. Reject ambiguity, including in nested network settings.
func uniqueKeys(b []byte) bool {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var value func(int) bool
	value = func(depth int) bool {
		if depth > 32 {
			return false
		}
		token, err := dec.Token()
		if err != nil {
			return false
		}
		d, ok := token.(json.Delim)
		if !ok {
			return true
		}
		seen := map[string]bool{}
		for dec.More() {
			if d == '{' {
				k, err := dec.Token()
				key, ok := k.(string)
				if err != nil || !ok {
					return false
				}
				key = strings.Map(func(r rune) rune {
					for next := unicode.SimpleFold(r); next > r; next = unicode.SimpleFold(r) {
						r = next
					}
					return unicode.SimpleFold(r)
				}, key)
				if seen[key] {
					return false
				}
				seen[key] = true
			}
			if !value(depth + 1) {
				return false
			}
		}
		_, err = dec.Token()
		return err == nil
	}
	return value(0)
}

func encodeManifest(m *Manifest) ([]byte, error) {
	if _, err := m.check(); err != nil {
		return nil, err
	}
	b, err := json.Marshal(m)
	if err != nil || len(b) > maxManifestBytes || !uniqueKeys(b) {
		return nil, errManifest
	}
	return b, nil
}

func checksumFile(m *Manifest, b []byte) []byte {
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "%x  manifest.json\n", sha256.Sum256(b))
	for _, f := range m.Files {
		fmt.Fprintf(&buf, "%s  %s\n", f.SHA256, f.Name)
	}
	return buf.Bytes()
}

func fileHeader(w *tar.Writer, name string, n int64) error {
	return w.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: name, Mode: 0600, Size: n, Format: tar.FormatPAX})
}

func writeMember(w *tar.Writer, name string, b []byte) error {
	if err := fileHeader(w, name, int64(len(b))); err != nil {
		return err
	}
	_, err := w.Write(b)
	return err
}

// Limit decompressed header consumption separately for every tar member,
// including hidden PAX headers and padding. Permit PAX size for >= 8 GiB.
type archiveReader struct {
	tr    *tar.Reader
	limit *io.LimitedReader
}

func newArchiveReader(r io.Reader) *archiveReader {
	lim := &io.LimitedReader{R: r}
	return &archiveReader{tar.NewReader(lim), lim}
}

func (a *archiveReader) next(name string, max int64) (int64, error) {
	a.limit.N = maxHeaderBytes
	h, err := a.tr.Next()
	if err != nil || h.Name != name || h.Typeflag != tar.TypeReg || h.Linkname != "" ||
		h.Size < 1 || h.Size > max || (h.Format != tar.FormatUSTAR && h.Format != tar.FormatPAX) {
		return 0, errManifest
	}
	for key, v := range h.PAXRecords {
		if key != "size" || v != strconv.FormatInt(h.Size, 10) {
			return 0, errManifest
		}
	}
	a.limit.N = h.Size
	return h.Size, nil
}

func (a *archiveReader) metadata(name string, max int64) ([]byte, error) {
	n, err := a.next(name, max)
	if err != nil {
		return nil, err
	}
	data := make([]byte, n)
	_, err = io.ReadFull(a.tr, data)
	return data, err
}

func (a *archiveReader) readHeader() (*Manifest, []byte, int64, error) {
	b, err := a.metadata("manifest.json", maxManifestBytes)
	if err != nil {
		return nil, nil, 0, err
	}
	var m Manifest
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if !utf8.Valid(b) || !json.Valid(b) || !uniqueKeys(b) || dec.Decode(&m) != nil {
		return nil, nil, 0, errManifest
	}
	total, err := m.check()
	if err != nil {
		return nil, nil, 0, err
	}
	want := checksumFile(&m, b)
	sums, err := a.metadata("SHA256SUMS", int64(len(want)))
	if err != nil || !bytes.Equal(sums, want) {
		return nil, nil, 0, errChecksum
	}
	return &m, b, total, nil
}

func (a *archiveReader) end(lastSize int64) bool {
	// The last member has already been read exactly. Check the physical
	// zero padding and both tar end blocks. tar.Reader.Next alone also
	// accepts EOF following a hidden PAX record and no end blocks.
	padding := (512 - lastSize%512) % 512
	a.limit.N = padding + 1024
	var tail [1536]byte
	if _, err := io.ReadFull(a.limit, tail[:a.limit.N]); err != nil {
		return false
	}
	return tail == [1536]byte{}
}
