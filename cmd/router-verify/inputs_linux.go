package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

const (
	maxPublicKey = 4096
	maxWireBytes = (64 << 30) + (128 << 10) // native cap + bounded outer headers and padding
)

// Do not accept untrusted parent directories, symbolic aliases or implicit
// relative paths. Sticky system temporary parents are allowed, never as work.
func localPath(p string) bool {
	if !filepath.IsAbs(p) || filepath.Clean(p) != p || strings.ContainsAny(p, "\x00\r\n") {
		return false
	}
	for dir := filepath.Dir(p); ; dir = filepath.Dir(dir) {
		st, err := os.Lstat(dir)
		if err != nil || !st.IsDir() || (st.Mode().Perm()&0022 != 0 && st.Mode()&os.ModeSticky == 0) {
			return false
		}
		u, ok := st.Sys().(*syscall.Stat_t)
		if !ok || (u.Uid != 0 && int(u.Uid) != os.Geteuid()) {
			return false
		}
		if dir == "/" {
			return true
		}
	}
}

type inputKind uint8

const (
	archiveInput inputKind = iota
	keyInput
	evidenceInput
)

func openInput(p string, kind inputKind) (*os.File, os.FileInfo, error) {
	if !localPath(p) {
		return nil, nil, errArchive
	}
	dir, err := os.OpenRoot(filepath.Dir(p))
	if err != nil {
		return nil, nil, errArchive
	}
	defer dir.Close()
	name := filepath.Base(p)
	before, err := dir.Lstat(name)
	if err != nil || !before.Mode().IsRegular() {
		return nil, nil, errArchive
	}
	// Avoid following a substituted link or blocking on a replaced FIFO.
	f, err := dir.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, errArchive
	}
	st, err := f.Stat()
	if err != nil || !os.SameFile(before, st) || !safeInput(st, kind) {
		f.Close()
		return nil, nil, errArchive
	}
	return f, st, nil
}

func safeInput(st os.FileInfo, kind inputKind) bool {
	mode := st.Mode()
	u, ok := st.Sys().(*syscall.Stat_t)
	if !ok || u.Nlink != 1 || !mode.IsRegular() || mode&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 || st.Size() <= 0 {
		return false
	}
	switch kind {
	case keyInput:
		return st.Size() <= maxPublicKey && (u.Uid == 0 || int(u.Uid) == os.Geteuid()) && mode.Perm()&0133 == 0 && mode.Perm()&0400 != 0
	case archiveInput:
		if st.Size() > maxWireBytes || st.Size()%512 != 0 {
			return false
		}
	case evidenceInput:
		if st.Size() > maxEvidenceBytes {
			return false
		}
	default:
		return false
	}
	return int(u.Uid) == os.Geteuid() && (mode.Perm() == 0400 || mode.Perm() == 0600)
}

func unchanged(f *os.File, before os.FileInfo) bool {
	after, err := f.Stat()
	if err != nil || !os.SameFile(before, after) || after.Size() != before.Size() || !after.ModTime().Equal(before.ModTime()) {
		return false
	}
	a, ok := before.Sys().(*syscall.Stat_t)
	b, ok2 := after.Sys().(*syscall.Stat_t)
	return ok && ok2 && a.Ctim == b.Ctim
}

func readKey(p string) (ed25519.PublicKey, error) {
	f, st, err := openInput(p, keyInput)
	if err != nil {
		return nil, errKey
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxPublicKey+1))
	if err != nil || int64(len(b)) != st.Size() || !unchanged(f, st) {
		return nil, errKey
	}
	// PKIX PUBLIC KEY only. Reject accidental private keys, bundles, comments,
	// leading data skipped by pem.Decode, and extra PEM headers.
	b = bytes.ReplaceAll(b, []byte("\r\n"), []byte("\n"))
	block, rest := pem.Decode(b)
	if block == nil || block.Type != "PUBLIC KEY" || len(block.Headers) != 0 || len(rest) != 0 || !bytes.Equal(b, pem.EncodeToMemory(block)) {
		return nil, errKey
	}
	value, err := x509.ParsePKIXPublicKey(block.Bytes)
	pub, ok := value.(ed25519.PublicKey)
	if err != nil || !ok || len(pub) != ed25519.PublicKeySize || bytes.Equal(pub, make([]byte, ed25519.PublicKeySize)) {
		return nil, errKey
	}
	return pub, nil
}

func workspace(p string, n int64) bool {
	if !localPath(p) {
		return false
	}
	st, err := os.Lstat(p)
	if err != nil || !st.IsDir() || st.Mode().Perm() != 0700 {
		return false
	}
	u, ok := st.Sys().(*syscall.Stat_t)
	if !ok || int(u.Uid) != os.Geteuid() {
		return false
	}
	var stat syscall.Statfs_t
	if syscall.Statfs(p, &stat) != nil || stat.Bsize <= 0 {
		return false
	}
	// Verification stores only the compressed native stream, never the
	// expanded guest tree. Leave a small margin; a write error still fails.
	return stat.Bavail >= uint64((n+(1<<20)-1)/stat.Bsize+1)
}
