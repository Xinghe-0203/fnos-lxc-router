package main

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	"fnos-router/internal/backup"
)

const (
	exportRetention           = 80
	maxExportDirectoryEntries = 4096
)

var exportID = regexp.MustCompile(`^[a-f0-9]{24}$`)

func (s *Server) openExportDir() (*os.File, error) {
	fd, err := syscall.Open(filepath.Join(s.cfg.Root, "exports"), syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), "exports")
	info, err := f.Stat()
	if err != nil || !privateExport(info, false) {
		f.Close()
		return nil, errors.New("unsafe export directory")
	}
	return f, nil
}

func privateExport(info os.FileInfo, regular bool) bool {
	if info == nil || info.Mode().Perm()&0077 != 0 ||
		info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != uint32(os.Geteuid()) {
		return false
	}
	if !regular {
		return info.IsDir()
	}
	return info.Mode().IsRegular() && stat.Nlink == 1 &&
		info.Size() > 0 && info.Size() <= backup.MaxArchiveBytes
}

// The caller holds the write mutex, which also protects export reservations.
// Count only managed names, including an unsafe file occupying such a name;
// this check does not remove or replace anything.
func (s *Server) hasExportSlot() (bool, error) {
	f, err := s.openExportDir()
	if err != nil {
		return false, err
	}
	defer f.Close()
	names, err := managedExportNames(f)
	if err != nil {
		return false, err
	}
	used := len(s.exporting)
	return used+len(names) < exportRetention, nil
}

func managedExportNames(f *os.File) ([]string, error) {
	names, err := f.Readdirnames(maxExportDirectoryEntries + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if len(names) > maxExportDirectoryEntries {
		return nil, errors.New("export directory has too many entries")
	}
	ids := names[:0]
	for _, name := range names {
		if id, ok := strings.CutSuffix(name, ".fnrb"); ok && exportID.MatchString(id) {
			ids = append(ids, id)
		}
	}
	return ids, nil
}

func openExportFile(dir *os.File, id string) (*os.File, os.FileInfo, error) {
	fd, err := syscall.Openat(int(dir.Fd()), id+".fnrb", syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	f := os.NewFile(uintptr(fd), "export")
	info, err := f.Stat()
	if err != nil || !privateExport(info, true) {
		f.Close()
		return nil, nil, errors.New("unsafe export file")
	}
	return f, info, nil
}

type exportEntry struct {
	ID         string    `json:"id"`
	SizeBytes  int64     `json:"sizeBytes"`
	ModifiedAt time.Time `json:"modifiedAt"`
}

func (s *Server) listExports(w http.ResponseWriter, _ *http.Request) {
	if !s.available() {
		failure(w, 404, "仅 KVM 实验支持此归档列表")
		return
	}
	dir, err := s.openExportDir()
	if err != nil {
		failure(w, 500, "无法核对导出目录，请保留现有归档")
		return
	}
	defer dir.Close()
	ids, err := managedExportNames(dir)
	if err != nil {
		failure(w, 500, "无法核对导出目录，请保留现有归档")
		return
	}
	entries := make([]exportEntry, 0, min(exportRetention, len(ids)))
	for _, id := range ids {
		f, info, err := openExportFile(dir, id)
		if err != nil {
			continue
		}
		f.Close()
		entries = append(entries, exportEntry{ID: id, SizeBytes: info.Size(), ModifiedAt: info.ModTime().UTC()})
	}
	slices.SortFunc(entries, func(a, b exportEntry) int {
		if n := b.ModifiedAt.Compare(a.ModifiedAt); n != 0 {
			return n
		}
		return cmp.Compare(a.ID, b.ID)
	})
	truncated := len(entries) > exportRetention
	if truncated {
		entries = entries[:exportRetention]
	}
	jsonOut(w, 200, map[string]any{"exports": entries, "limit": exportRetention, "truncated": truncated})
}

func (s *Server) exportFile(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !s.available() || !exportID.MatchString(id) {
		failure(w, 404, "找不到导出包")
		return
	}
	dir, err := s.openExportDir()
	if err != nil {
		failure(w, 404, "找不到导出包")
		return
	}
	defer dir.Close()
	f, info, err := openExportFile(dir, id)
	if err != nil {
		failure(w, 404, "找不到导出包")
		return
	}
	defer f.Close()
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=router-%s.fnrb", id))
	w.Header().Set("Content-Type", "application/octet-stream")
	http.ServeContent(w, r, "router.fnrb", info.ModTime(), f)
}

// The caller has closed and synced the temporary file. Create the final name
// without replacing an existing archive, then persist the directory entries.
// If directory sync fails, preserve the published bytes for manual inspection.
func publishExport(dir *os.File, fullPath string) error {
	partial := fullPath + ".partial"
	if err := os.Link(partial, fullPath); err != nil {
		return err
	}
	if err := os.Remove(partial); err != nil {
		return err
	}
	return dir.Sync()
}
