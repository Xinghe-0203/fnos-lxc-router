package lxcmigrate

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"syscall"
)

const (
	manifestName        = "manifest.json"
	signatureName       = "manifest.ed25519"
	nativeName          = "incus.tar.gz"
	maxManifest         = 64 << 10
	maxBytes      int64 = 64 << 30
)

// Store uses an existing, private local directory on an encrypted volume.
// Zero limits use the 64 GiB ceiling. Set smaller values for a small NAS.
// Callers must also enforce free space, a deadline and bounded transport reads.
type Store struct {
	Dir                              string
	MaxNativeBytes, MaxExpandedBytes int64
}

func (s Store) limits() (Store, error) {
	if s.MaxNativeBytes == 0 {
		s.MaxNativeBytes = maxBytes
	}
	if s.MaxExpandedBytes == 0 {
		s.MaxExpandedBytes = maxBytes
	}
	if s.MaxNativeBytes < 1 || s.MaxNativeBytes > maxBytes || s.MaxExpandedBytes < 1 || s.MaxExpandedBytes > maxBytes {
		return Store{}, errLimit
	}
	return s, nil
}

// Pin the directory and unlink the empty file before writing any guest bytes.
// Neither an uploaded path nor a re-opened path ever reaches the importer.
func (s Store) spool() (*os.File, error) {
	resolved, err := filepath.EvalSymlinks(s.Dir)
	if err != nil || !filepath.IsAbs(s.Dir) || resolved != s.Dir {
		return nil, errOwner
	}
	root, err := os.OpenRoot(s.Dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	st, err := root.Stat(".")
	if err != nil || !st.IsDir() || st.Mode().Perm()&0077 != 0 {
		return nil, errOwner
	}
	stat, ok := st.Sys().(*syscall.Stat_t)
	if !ok || int(stat.Uid) != os.Geteuid() {
		return nil, errOwner
	}
	name := ".transfer-" + rand.Text()
	f, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err := root.Remove(name); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

type contextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r contextReader) Read(b []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(b)
}

// Keep the first failure even if an adapter mistakenly ignores a write error.
type sink struct {
	ctx  context.Context
	w    io.Writer
	left int64
	err  error
}

func (s *sink) Write(b []byte) (int, error) {
	if s.err == nil {
		s.err = s.ctx.Err()
	}
	if s.err == nil && int64(len(b)) > s.left {
		s.err = errLimit
	}
	if s.err != nil {
		return 0, s.err
	}
	n, err := s.w.Write(b)
	if err == nil && n != len(b) {
		err = io.ErrShortWrite
	}
	s.left -= int64(n)
	s.err = err
	return n, err
}

// NativeExporter invokes ONLY the given local plan and must return success
// only after the upstream operation itself succeeded. Keep stderr separate.
type NativeExporter func(context.Context, []string, io.Writer) error

// Export signs the inventory of a successful native export using a protected
// application key. It is not a generic signing endpoint. Publish dst only on
// success and after syncing it; partial writes must be discarded by the caller.
func (s Store) Export(ctx context.Context, c Capture, key ed25519.PrivateKey, run NativeExporter, dst io.Writer) (Manifest, error) {
	if err := ctx.Err(); err != nil {
		return Manifest{}, err
	}
	s, err := s.limits()
	if err != nil {
		return Manifest{}, err
	}
	if len(key) != ed25519.PrivateKeySize || !ed25519.NewKeyFromSeed(key.Seed()).Equal(key) || run == nil || dst == nil {
		return Manifest{}, errOwner
	}
	if !c.BackupAllowed {
		return Manifest{}, errBackupPolicy
	}
	plan, m, err := observe(c.Instance, c.Identity, c.Caps)
	if err != nil {
		return Manifest{}, err
	}
	f, err := s.spool()
	if err != nil {
		return Manifest{}, err
	}
	defer f.Close()
	h := sha256.New()
	out := &sink{ctx: ctx, w: io.MultiWriter(f, h), left: s.MaxNativeBytes}
	if err := run(ctx, plan.Argv, out); err != nil {
		return Manifest{}, err
	}
	if out.err != nil {
		return Manifest{}, out.err
	}
	if err := ctx.Err(); err != nil {
		return Manifest{}, err
	}
	if err := f.Sync(); err != nil {
		return Manifest{}, err
	}
	m.NativeBytes = s.MaxNativeBytes - out.left
	m.SHA256 = hex.EncodeToString(h.Sum(nil))
	m.ExpandedBytes, err = inspect(ctx, io.NewSectionReader(f, 0, m.NativeBytes), m, s.MaxExpandedBytes)
	if err != nil {
		return Manifest{}, err
	}
	data, err := json.Marshal(m)
	if err != nil || len(data) > maxManifest {
		return Manifest{}, errBundle
	}
	sig := ed25519.Sign(key, data)
	if err := writeBundle(ctx, dst, data, sig, m, f); err != nil {
		return Manifest{}, err
	}
	return m, nil
}

func header(name string, n int64) *tar.Header {
	return &tar.Header{Name: name, Mode: 0600, Typeflag: tar.TypeReg, Size: n, Format: tar.FormatPAX}
}

func writeBundle(ctx context.Context, dst io.Writer, data, sig []byte, m Manifest, f *os.File) error {
	tw := tar.NewWriter(dst)
	for _, v := range []struct {
		name string
		b    []byte
	}{{manifestName, data}, {signatureName, sig}} {
		if err := tw.WriteHeader(header(v.name, int64(len(v.b)))); err != nil {
			return err
		}
		if _, err := tw.Write(v.b); err != nil {
			return err
		}
	}
	if err := tw.WriteHeader(header(nativeName, m.NativeBytes)); err != nil {
		return err
	}
	h := sha256.New()
	r := contextReader{ctx, io.NewSectionReader(f, 0, m.NativeBytes)}
	if n, err := io.Copy(io.MultiWriter(tw, h), r); err != nil {
		return err
	} else if n != m.NativeBytes || hex.EncodeToString(h.Sum(nil)) != m.SHA256 {
		return errBundle
	}
	if err := tw.Close(); err != nil {
		return err
	}
	return ctx.Err()
}

type stage struct {
	m                 Manifest
	mu                sync.Mutex
	f                 *os.File
	proposal, binding string
}

// Verified owns a single private, already validated native stream. Copies of
// Verified share its one-shot state. Always defer Close after Verify.
type Verified struct{ state *stage }

func (v *Verified) Manifest() Manifest {
	if v == nil || v.state == nil {
		return Manifest{}
	}
	return v.state.m.clone()
}

func (v *Verified) Close() error {
	if v == nil || v.state == nil {
		return nil
	}
	s := v.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.f == nil {
		return nil
	}
	f := s.f
	s.f = nil
	return f.Close()
}

// Verify authenticates the canonical manifest BEFORE accepting a large body.
// The trusted public key must come from independent pairing, not the upload.
func (s Store) Verify(ctx context.Context, src io.Reader, pinned ed25519.PublicKey) (*Verified, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s, err := s.limits()
	if err != nil {
		return nil, err
	}
	if src == nil || len(pinned) != ed25519.PublicKeySize || bytes.Equal(pinned, make([]byte, ed25519.PublicKeySize)) {
		return nil, errOwner
	}
	r := contextReader{ctx, src}
	m, err := s.readManifest(r, pinned)
	if err != nil {
		return nil, err
	}
	f, err := s.spool()
	if err != nil {
		return nil, err
	}
	keep := false
	defer func() {
		if !keep {
			f.Close()
		}
	}()
	h := sha256.New()
	if _, err := io.CopyN(io.MultiWriter(f, h), r, m.NativeBytes); err != nil {
		return nil, err
	}
	if hex.EncodeToString(h.Sum(nil)) != m.SHA256 || !match(r, make([]byte, padding(m.NativeBytes)+1024)) || !end(r) {
		return nil, errBundle
	}
	if err := f.Sync(); err != nil {
		return nil, err
	}
	expanded, err := inspect(ctx, io.NewSectionReader(f, 0, m.NativeBytes), m, m.ExpandedBytes)
	if err != nil {
		return nil, err
	}
	if expanded != m.ExpandedBytes {
		return nil, errBundle
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	keep = true
	return &Verified{state: &stage{m: m, f: f}}, nil
}

func padding(n int64) int64 { return (-n) & 511 }

func end(r io.Reader) bool {
	var b [1]byte
	_, err := io.ReadFull(r, b[:])
	return errors.Is(err, io.EOF)
}

func match(r io.Reader, want []byte) bool {
	got := make([]byte, len(want))
	_, err := io.ReadFull(r, got)
	return err == nil && bytes.Equal(got, want)
}

// Generate exactly the header written by this format (including the bounded
// PAX size header for large bodies). Unknown entries, links, duplicate names,
// path overrides, alternate padding and ambiguous tar forms are not accepted.
func matchHeader(r io.Reader, name string, n int64) bool {
	var b bytes.Buffer
	err := tar.NewWriter(&b).WriteHeader(header(name, n))
	return err == nil && match(r, b.Bytes())
}

func (s Store) readManifest(r io.Reader, pinned ed25519.PublicKey) (Manifest, error) {
	var block [512]byte
	if _, err := io.ReadFull(r, block[:]); err != nil {
		return Manifest{}, err
	}
	h, err := tar.NewReader(bytes.NewReader(block[:])).Next()
	if err != nil || h.Size <= 0 || h.Size > maxManifest || !matchHeader(bytes.NewReader(block[:]), manifestName, h.Size) {
		return Manifest{}, errBundle
	}
	data := make([]byte, h.Size)
	sig := make([]byte, ed25519.SignatureSize)
	if _, err := io.ReadFull(r, data); err != nil || !match(r, make([]byte, padding(h.Size))) || !matchHeader(r, signatureName, ed25519.SignatureSize) {
		return Manifest{}, errBundle
	}
	if _, err := io.ReadFull(r, sig); err != nil || !match(r, make([]byte, padding(ed25519.SignatureSize))) || !ed25519.Verify(pinned, data, sig) {
		return Manifest{}, errBundle
	}
	var m Manifest
	if json.Unmarshal(data, &m) != nil || m.inventory() != nil || !validHex(m.SHA256, hashPattern) {
		return Manifest{}, errBundle
	}
	if m.NativeBytes <= 0 || m.NativeBytes > s.MaxNativeBytes || m.ExpandedBytes <= 0 || m.ExpandedBytes > s.MaxExpandedBytes {
		return Manifest{}, errLimit
	}
	// A single spelling and order also rejects unknown, duplicate, case-folded
	// and escaped aliases at every nesting level, even in correctly signed data.
	canonical, err := json.Marshal(m)
	if err != nil || !bytes.Equal(data, canonical) || !matchHeader(r, nativeName, m.NativeBytes) {
		return Manifest{}, errBundle
	}
	return m, nil
}
