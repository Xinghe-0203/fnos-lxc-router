package downloads

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

func validPin(pin string) bool {
	if len(pin) != sha256.Size*2 {
		return false
	}
	_, err := hex.DecodeString(pin)
	return err == nil && pin == strings.ToLower(pin)
}

func (m *Manager) path(a Artifact, pin string) string {
	return filepath.Join(m.dir, a.ID+"-"+pin+"."+a.Format)
}

func (m *Manager) index(a Artifact) string { return filepath.Join(m.dir, a.ID+".current") }

// os.Remove also removes empty directories. Cache cleanup may only unlink
// individual files or links, never a directory under an unexpected entry.
func unlink(name string) error {
	if err := syscall.Unlink(name); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func (m *Manager) checkDir() error {
	s, err := os.Lstat(m.dir)
	if err != nil {
		return err
	}
	if !s.IsDir() {
		return errors.New("依赖缓存目录无效")
	}
	return nil
}

// Never follow a symlink in place of a cache entry or a local pin.
func regular(path string) (*os.File, error) {
	before, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !before.Mode().IsRegular() {
		return nil, errors.New("缓存条目不是普通文件")
	}
	// On fnOS, refuse links even if a directory entry is swapped between
	// Lstat and Open. A transient FIFO must not block all catalog requests.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	after, err := f.Stat()
	if err != nil || !os.SameFile(before, after) {
		f.Close()
		return nil, errors.New("读取时缓存条目发生变化")
	}
	return f, nil
}

// Local slots have a tiny, atomically replaced active digest. The only
// permitted path components are internal constants and lowercase hex.
func (m *Manager) pin(a Artifact) (string, error) {
	if err := m.checkDir(); err != nil {
		return "", err
	}
	if a.URL != "" {
		return a.SHA256, nil
	}
	f, err := regular(m.index(a))
	if err != nil {
		return "", err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, sha256.Size*2+1))
	if err != nil {
		return "", err
	}
	if !validPin(string(b)) {
		return "", ErrChecksum
	}
	return string(b), nil
}

func (m *Manager) open(a Artifact) (*os.File, string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	pin, err := m.pin(a)
	if err != nil {
		return nil, "", err
	}
	f, err := regular(m.path(a, pin))
	if err != nil {
		return nil, "", err
	}
	s, err := f.Stat()
	if err != nil || s.Size() == 0 || s.Size() > a.limit() || a.Size > 0 && s.Size() != a.Size {
		f.Close()
		return nil, "", ErrSize
	}
	return f, pin, nil
}

// copyLimited reads at most one byte past max, never writes an extra byte,
// and avoids io.Copy optimizations that bypass cancellation or progress.
func copyLimited(ctx context.Context, dst io.Writer, src io.Reader, max int64, progress func(int64)) (int64, error) {
	buf := make([]byte, 128<<10)
	var written int64
	emptyReads := 0
	for {
		if err := ctx.Err(); err != nil {
			return written, err
		}
		n, err := src.Read(buf[:min(int64(len(buf)), max-written+1)])
		if ctx.Err() != nil {
			return written, ctx.Err()
		}
		if int64(n) > max-written {
			return written, ErrSize
		}
		if n > 0 {
			emptyReads = 0
			count, werr := dst.Write(buf[:n])
			written += int64(count)
			if werr != nil {
				return written, werr
			}
			if count != n {
				return written, io.ErrShortWrite
			}
			if progress != nil {
				progress(written)
			}
		}
		if err == io.EOF {
			return written, ctx.Err()
		}
		if err != nil {
			return written, err
		}
		if n == 0 {
			// io.Reader permits an occasional (0,nil). Do not spuriously
			// reject a valid body or busy-loop forever on a broken reader.
			emptyReads++
			if emptyReads >= 100 {
				return written, io.ErrNoProgress
			}
		}
	}
}

func (m *Manager) verified(ctx context.Context, a Artifact) (*os.File, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f, pin, err := m.open(a)
	if err != nil {
		return nil, err
	}
	hash := sha256.New()
	_, err = copyLimited(ctx, hash, f, a.limit(), nil)
	if err == nil && hex.EncodeToString(hash.Sum(nil)) != pin {
		err = ErrChecksum
	}
	if err == nil {
		_, err = f.Seek(0, io.SeekStart)
	}
	// Recheck older caches too. Their digests could cover a gzip stream that
	// predates archive validation. Do not remove such files automatically.
	if err == nil && a.Kind == "rootfs" {
		err = checkRootFS(ctx, f)
		if err == nil {
			_, err = f.Seek(0, io.SeekStart)
		}
	}
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

func (m *Manager) store(ctx context.Context, a Artifact, r io.Reader, progress func(int64, int64)) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if err := os.MkdirAll(m.dir, 0700); err != nil {
		return "", err
	}
	if err := m.checkDir(); err != nil {
		return "", err
	}
	tmp, err := os.CreateTemp(m.dir, "."+a.ID+"-*.part")
	if err != nil {
		return "", err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()

	limit := a.limit()
	if a.Size > 0 {
		limit = min(limit, a.Size)
	}
	hash := sha256.New()
	n, err := copyLimited(ctx, io.MultiWriter(tmp, hash), r, limit, func(done int64) {
		if progress != nil {
			progress(done, a.Size)
		}
	})
	if err != nil {
		return "", err
	}
	if n == 0 || a.Size > 0 && n != a.Size {
		return "", ErrSize
	}
	if hex.EncodeToString(hash.Sum(nil)) != a.SHA256 {
		return "", ErrChecksum
	}
	// Check the shape of all rootfs archives, including pinned downloads,
	// before replacing any previous copy. This does not extract guest files.
	if a.URL == "" || a.Kind == "rootfs" {
		if _, err := tmp.Seek(0, io.SeekStart); err != nil {
			return "", err
		}
		switch a.Kind {
		case "rootfs":
			if err := checkRootFS(ctx, tmp); err != nil {
				return "", err
			}
		case "image":
			if err := unpack(ctx, a, tmp, io.Discard, MaxImageBytes); err != nil {
				return "", err
			}
		default:
			return "", ErrUnknown
		}
	}
	if err := tmp.Sync(); err != nil {
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	return m.publish(ctx, a, tmp.Name())
}

func (m *Manager) publish(ctx context.Context, a Artifact, staged string) (string, error) {
	path := m.path(a, a.SHA256)
	var index string
	if a.URL == "" {
		f, err := os.CreateTemp(m.dir, "."+a.ID+"-*.index")
		if err != nil {
			return "", err
		}
		index = f.Name()
		defer os.Remove(index)
		_, err = f.WriteString(a.SHA256)
		if err == nil {
			err = f.Sync()
		}
		closeErr := f.Close()
		if err != nil || closeErr != nil {
			return "", errors.Join(err, closeErr)
		}
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	var old string
	if index != "" {
		pin, err := m.pin(a)
		// A damaged digest pointer can be replaced by a verified reimport.
		// Never guess a stale filename from malformed pointer contents.
		if err != nil && !errors.Is(err, os.ErrNotExist) && !errors.Is(err, ErrChecksum) {
			return "", err
		}
		if pin != "" {
			old = m.path(a, pin)
		}
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if err := os.Rename(staged, path); err != nil {
		return "", err
	}
	if index != "" && old != path {
		if err := os.Rename(index, m.index(a)); err != nil {
			os.Remove(path)
			return "", err
		}
		if old != "" {
			_ = unlink(old)
		}
	}
	return path, nil
}
