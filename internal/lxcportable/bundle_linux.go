// Package lxcportable handles cold copies of a single managed, directory-backed
// native LXC rootfs. Never use it on Incus or KVM data. The local controller,
// not a web client or the archive, supplies all paths, locks and identity pins.
package lxcportable

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"runtime"
	"strings"
	"syscall"

	"fnos-router/internal/lxcattrs"
)

const (
	magic             = "fnos-router/native-lxc-rootfs/v1\n"
	maxManifest       = 4096
	maxBytes    int64 = 5 << 30 // canonical tar including headers and padding
	maxData     int64 = 4 << 30
	maxFile     int64 = 1 << 30
	maxEntries        = 100000
	maxNames          = 16 << 20
)

var (
	ErrOwner  = errors.New("未核实受管实例、来源签名、架构、身份或映射")
	ErrTree   = errors.New("根目录不是受支持的隔离静态目录树")
	ErrBundle = errors.New("冷备归档不完整、非规范或摘要不符")
	ErrLimit  = errors.New("冷备超过大小或条目上限")
	ErrStage  = errors.New("未确认独立暂存和提交；先检查本地记录，不自动重试")
)

// Source must authenticate a local registered name, hold its lifecycle lock
// throughout fn, and check it is stopped with no active leases or mounts both
// before and after. It must never accept a path from a request.
type Source interface {
	WithStoppedIdentity(ctx context.Context, id string, fn func(root string, identity [32]byte, revision uint64) error) error
}

// Destination must preapprove an exclusive, unallocated receiver UID/GID
// range under lock before invoking populate. It owns the new 0700 stage and
// no-replace commit into prepared/<digest>/rootfs. On callback failure it
// rolls back only the newly created stage. It must not create/start a guest.
type Destination interface {
	WithPreparedMapping(ctx context.Context, digest string, uidBase, gidBase uint32, populate func(root string) error) error
}

type Mapping struct{ UIDBase, GIDBase uint32 }

func (m Mapping) valid() bool {
	valid := func(n uint32) bool { return n >= 65536 && n <= ^uint32(0)-65536 }
	return valid(m.UIDBase) && valid(m.GIDBase)
}

type Manifest struct {
	SourceID      string `json:"sourceId"`
	SourceBinding string `json:"sourceBinding"`
	Revision      uint64 `json:"revision"`
	Arch          string `json:"arch"`
	SHA256        string `json:"sha256"`
	TarBytes      int64  `json:"tarBytes"`
	DataBytes     int64  `json:"dataBytes"`
	Entries       int    `json:"entries"`
	Hardlinks     int    `json:"hardLinks,omitempty"` // signed extension; absent on all legacy single-link archives
	UserAttrs     int    `json:"userAttrs,omitempty"` // one charge per guest annotation, not per alias
}

// Dir is a separate, private helper scratch directory. MaxTarBytes may lower
// the default 5 GiB limit, including file data, PAX headers and padding.
type Store struct {
	Dir         string
	MaxTarBytes int64
}

func (s Store) limit() int64 {
	if s.MaxTarBytes == 0 {
		return maxBytes
	}
	if s.MaxTarBytes < 1 || s.MaxTarBytes > maxBytes {
		return -1
	}
	return s.MaxTarBytes
}
func validHex(s string, n int) bool {
	if len(s) != n || strings.Trim(s, "0") == "" || strings.ToLower(s) != s {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}
func (m Manifest) valid(limit int64) bool {
	return validHex(m.SourceID, 32) && validHex(m.SourceBinding, 64) && m.Revision >= 2 && m.Revision%2 == 0 && validHex(m.SHA256, 64) &&
		(m.Arch == "amd64" || m.Arch == "arm64") && m.Arch == runtime.GOARCH &&
		m.TarBytes > 0 && m.TarBytes <= limit && m.TarBytes%512 == 0 &&
		m.DataBytes > 0 && m.DataBytes <= maxData && m.DataBytes < m.TarBytes && m.Entries >= 2 && m.Entries <= maxEntries &&
		m.Hardlinks >= 0 && m.Hardlinks <= m.Entries-2 &&
		m.UserAttrs >= 0 && m.UserAttrs <= lxcattrs.MaxCount && m.UserAttrs <= (m.Entries-m.Hardlinks)*lxcattrs.MaxPerNode
}

// Unlink the private file before any payload is written. No archive-supplied
// path is ever used as an archive filename or a staging parent.
func (s Store) spool() (*os.File, error) {
	if s.limit() < 1 {
		return nil, ErrLimit
	}
	dir, err := openStaticDir(s.Dir)
	if err != nil {
		return nil, ErrOwner
	}
	defer dir.Close()
	if !localFS(dir) || !noAttrs(procfd(dir)+"/.") {
		return nil, ErrOwner
	}
	root, err := os.OpenRoot(procfd(dir))
	if err != nil {
		return nil, ErrOwner
	}
	defer root.Close()
	st, err := root.Stat(".")
	if err != nil || !privateDir(st) {
		return nil, ErrOwner
	}
	name := ".cold-" + rand.Text()
	f, err := root.OpenFile(name, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return nil, ErrStage
	}
	if root.Remove(name) != nil {
		f.Close()
		return nil, ErrStage
	}
	return f, nil
}

func privateDir(st os.FileInfo) bool {
	stat, ok := st.Sys().(*syscall.Stat_t)
	return ok && st.Mode() == os.ModeDir|0700 && stat.Uid == uint32(os.Geteuid())
}

type reader struct {
	ctx context.Context
	r   io.Reader
}

func (r reader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := r.r.Read(p)
	if n == 0 && len(p) > 0 && err == nil {
		return 0, io.ErrNoProgress
	}
	return n, err
}

type sink struct {
	ctx  context.Context
	dst  io.Writer
	left int64
}

func (w *sink) Write(b []byte) (int, error) {
	if err := w.ctx.Err(); err != nil {
		return 0, err
	}
	if int64(len(b)) > w.left {
		return 0, ErrLimit
	}
	n, err := w.dst.Write(b)
	w.left -= int64(n)
	if err == nil && n != len(b) {
		err = io.ErrShortWrite
	}
	return n, err
}

func fail(ctx context.Context, fallback error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return fallback
}

// Export writes an authenticated, unencrypted stream. The caller must discard
// partial output and only publish/sync a successful export to private storage.
func (s Store) Export(ctx context.Context, source Source, id string, key ed25519.PrivateKey, dst io.Writer) (Manifest, error) {
	return s.export(ctx, source, id, key, dst, checkedMapping, shiftedRoot(id))
}

func checkedMapping(m Mapping) error {
	if !m.valid() {
		return ErrOwner
	}
	return nil
}

func (s Store) export(ctx context.Context, source Source, id string, key ed25519.PrivateKey, dst io.Writer, checkMapping func(Mapping) error, policy diskPolicy) (Manifest, error) {
	return s.exportObserved(ctx, source, id, key, dst, checkMapping, policy, nil)
}

// MeasureStopped reads the same canonical archive as Export under the same
// stopped-source lock. Only its size escapes; no staging, signature, archive
// or authorization is created. The caller must still review a fresh export.
func (s Store) MeasureStopped(ctx context.Context, source Source, id string) (int64, error) {
	m, err := s.scanStopped(ctx, source, id, io.Discard, checkedMapping, shiftedRoot(id), nil)
	if err != nil {
		return 0, err
	}
	return m.TarBytes, nil
}

func validSource(source Source, id string) bool {
	return (runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64") && source != nil && validHex(id, 32)
}

func (s Store) scanStopped(ctx context.Context, source Source, id string, dst io.Writer, checkMapping func(Mapping) error, policy diskPolicy, recheck func(Manifest) error) (Manifest, error) {
	if err := ctx.Err(); err != nil {
		return Manifest{}, err
	}
	if !validSource(source, id) {
		return Manifest{}, ErrOwner
	}
	if s.limit() < 1 {
		return Manifest{}, ErrLimit
	}
	var m Manifest
	var called bool
	status := ErrOwner
	err := source.WithStoppedIdentity(ctx, id, func(root string, identity [32]byte, revision uint64) error {
		prior := called
		called = true
		if prior || identity == [32]byte{} || revision < 2 || revision%2 != 0 {
			status = ErrOwner
			return status
		}
		binding := sha256.Sum256(append([]byte(magic+"source\x00"+id+"\x00"), identity[:]...))
		base := Manifest{SourceID: id, SourceBinding: hex.EncodeToString(binding[:]), Revision: revision, Arch: runtime.GOARCH}
		m, status = writeTree(ctx, root, base, s.limit(), dst, checkMapping, policy)
		if status == nil && recheck != nil {
			status = recheck(m)
		}
		return status
	})
	if err != nil {
		return Manifest{}, err
	}
	if status != nil {
		return Manifest{}, status
	}
	if err := ctx.Err(); err != nil {
		return Manifest{}, err
	}
	if !m.valid(s.limit()) {
		return Manifest{}, ErrTree
	}
	return m, nil
}

func (s Store) exportObserved(ctx context.Context, source Source, id string, key ed25519.PrivateKey, dst io.Writer, checkMapping func(Mapping) error, policy diskPolicy, observer treeWriter) (Manifest, error) {
	if err := ctx.Err(); err != nil {
		return Manifest{}, err
	}
	if !validSource(source, id) || dst == nil || len(key) != ed25519.PrivateKeySize || !ed25519.NewKeyFromSeed(key.Seed()).Equal(key) {
		return Manifest{}, ErrOwner
	}
	tmp, err := s.spool()
	if err != nil {
		return Manifest{}, err
	}
	defer tmp.Close()
	var recheck func(Manifest) error
	if observer != nil {
		// Re-read only the spool from this scan before releasing its lock.
		recheck = func(m Manifest) error { return readTree(ctx, tmp, m, observer) }
	}
	m, err := s.scanStopped(ctx, source, id, tmp, checkMapping, policy, recheck)
	if err != nil {
		return Manifest{}, err
	}
	if tmp.Sync() != nil {
		return Manifest{}, ErrTree
	}
	data, err := json.Marshal(m)
	if err != nil || len(data) > maxManifest {
		return Manifest{}, ErrBundle
	}
	signed := binary.BigEndian.AppendUint32([]byte(magic), uint32(len(data)))
	signed = append(signed, data...)
	sig := ed25519.Sign(key, signed)
	output := &sink{ctx, dst, int64(len(signed)+len(sig)) + m.TarBytes}
	if _, err = output.Write(signed); err != nil {
		return Manifest{}, err
	}
	if _, err = output.Write(sig); err != nil {
		return Manifest{}, err
	}
	copied := sha256.New()
	if _, err = io.CopyN(io.MultiWriter(output, copied), io.NewSectionReader(tmp, 0, m.TarBytes), m.TarBytes); err != nil {
		return Manifest{}, err
	}
	if hex.EncodeToString(copied.Sum(nil)) != m.SHA256 {
		return Manifest{}, ErrBundle
	}
	if err := ctx.Err(); err != nil {
		return Manifest{}, err
	}
	return m, nil
}

// Verify authenticates and validates the entire archive before returning
// review data. The public key must be pinned independently of the archive.
func (s Store) Verify(ctx context.Context, src io.Reader, pinned ed25519.PublicKey) (Manifest, error) {
	m, f, err := s.receive(ctx, src, pinned)
	if f != nil {
		f.Close()
	}
	return m, err
}

func (s Store) receive(ctx context.Context, src io.Reader, pinned ed25519.PublicKey) (Manifest, *os.File, error) {
	return s.receiveObserved(ctx, src, pinned, nil)
}

func (s Store) receiveObserved(ctx context.Context, src io.Reader, pinned ed25519.PublicKey, observer treeWriter) (Manifest, *os.File, error) {
	if err := ctx.Err(); err != nil {
		return Manifest{}, nil, err
	}
	if src == nil || len(pinned) != ed25519.PublicKeySize || bytes.Equal(pinned, make([]byte, ed25519.PublicKeySize)) {
		return Manifest{}, nil, ErrOwner
	}
	in := reader{ctx, src}
	head := make([]byte, len(magic)+4)
	if _, err := io.ReadFull(in, head); err != nil || string(head[:len(magic)]) != magic {
		return Manifest{}, nil, fail(ctx, ErrBundle)
	}
	n := binary.BigEndian.Uint32(head[len(magic):])
	if n == 0 || n > maxManifest {
		return Manifest{}, nil, ErrLimit
	}
	body := make([]byte, n)
	var signature [ed25519.SignatureSize]byte
	if _, err := io.ReadFull(in, body); err != nil {
		return Manifest{}, nil, fail(ctx, ErrBundle)
	}
	if _, err := io.ReadFull(in, signature[:]); err != nil {
		return Manifest{}, nil, fail(ctx, ErrBundle)
	}
	if !ed25519.Verify(pinned, append(head, body...), signature[:]) {
		return Manifest{}, nil, ErrOwner
	}
	var m Manifest
	if json.Unmarshal(body, &m) != nil {
		return Manifest{}, nil, ErrBundle
	}
	canonical, err := json.Marshal(m)
	if err != nil || !bytes.Equal(canonical, body) {
		return Manifest{}, nil, ErrBundle
	}
	if m.TarBytes > s.limit() {
		return Manifest{}, nil, ErrLimit
	}
	if !m.valid(s.limit()) {
		return Manifest{}, nil, ErrOwner
	}
	f, err := s.spool()
	if err != nil {
		return Manifest{}, nil, err
	}
	h := sha256.New()
	var end [1]byte
	_, err = io.CopyN(io.MultiWriter(f, h), in, m.TarBytes)
	if err != nil || hex.EncodeToString(h.Sum(nil)) != m.SHA256 {
		f.Close()
		return Manifest{}, nil, fail(ctx, ErrBundle)
	}
	if _, err := io.ReadFull(in, end[:]); err != io.EOF {
		f.Close()
		return Manifest{}, nil, fail(ctx, ErrBundle)
	}
	if err := readTree(ctx, f, m, observer); err != nil {
		f.Close()
		return Manifest{}, nil, err
	}
	return m, f, nil
}

// Restore only prepares a verified fresh root. approved is the complete
// manifest from a prior Verify, confirmed out of band by the local controller.
// The UID/GID range is supplied by the target, never trusted from the wire.
func (s Store) Restore(ctx context.Context, src io.Reader, pinned ed25519.PublicKey, approved Manifest, target Destination, mapping Mapping) error {
	if !mapping.valid() {
		return ErrOwner
	}
	return s.restore(ctx, src, pinned, approved, target, mapping)
}

func (s Store) restore(ctx context.Context, src io.Reader, pinned ed25519.PublicKey, approved Manifest, target Destination, mapping Mapping) error {
	if target == nil || !approved.valid(s.limit()) {
		return ErrOwner
	}
	m, f, err := s.receive(ctx, src, pinned)
	if err != nil {
		return err
	}
	defer f.Close()
	if m != approved {
		return ErrOwner
	}
	return prepareVerified(ctx, f, m, target, mapping)
}

// Both unchanged and LAN-derived disks go through the same fresh-stage,
// full readback and no-replacement contract, keyed by their actual tar hash.
func prepareVerified(ctx context.Context, f *os.File, m Manifest, target Destination, mapping Mapping) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	status := ErrStage
	called := false
	err := target.WithPreparedMapping(ctx, m.SHA256, mapping.UIDBase, mapping.GIDBase, func(root string) error {
		if called {
			status = ErrStage
			return status
		}
		called = true
		status = populate(ctx, root, f, m, mapping)
		return status
	})
	if err != nil {
		return err
	}
	return status
}
