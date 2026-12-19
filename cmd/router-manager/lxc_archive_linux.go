package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"fnos-router/internal/lxcroot"
)

var (
	archiveNameRE = regexp.MustCompile(`^router-[a-f0-9]{10}-[0-9]{10,}\.tar\.gz$`)
	sha256RE      = regexp.MustCompile(`^[a-f0-9]{64}$`)
)

const lxcArchiveRoot = "/var/lib/fnos-router-lxc-archives"

func (s *Server) lxcArchiveAllowed(w http.ResponseWriter) bool {
	if !s.cfg.fpk || s.cfg.Demo || s.cfg.Runtime != "lxc" {
		failure(w, http.StatusConflict, "当前模式不提供容器归档操作")
		return false
	}
	return true
}

func (s *Server) artifactSpec(id string) (lxcroot.PackageSpec, error) {
	path, err := s.dl.Path(id)
	if err != nil {
		return lxcroot.PackageSpec{}, err
	}
	for _, a := range s.dl.Catalog() {
		if a.ID == id {
			if a.Kind != "package" {
				return lxcroot.PackageSpec{}, errors.New("只能安装来宾软件包")
			}
			return lxcroot.PackageSpec{ID: a.ID, Path: path, SHA256: a.SHA256, Size: a.Size, Format: a.Format}, nil
		}
	}
	return lxcroot.PackageSpec{}, errors.New("未知的依赖编号")
}

// lxcInstall installs a verified guest package (OpenClash) into a container.
func (s *Server) lxcInstall(w http.ResponseWriter, r *http.Request, id string) {
	var body struct {
		ArtifactID string `json:"artifactId"`
	}
	if err := decode(w, r, &body); err != nil || body.ArtifactID == "" {
		failure(w, 400, "请指定要安装的依赖编号")
		return
	}
	spec, err := s.artifactSpec(body.ArtifactID)
	if err != nil {
		failure(w, 400, err.Error())
		return
	}
	result, err := (lxcroot.Client{}).LXCInstall(r.Context(), id, spec)
	if err != nil {
		failure(w, 409, err.Error())
		return
	}
	jsonOut(w, 200, result)
}

func (s *Server) lxcExport(w http.ResponseWriter, r *http.Request, id string) {
	if r.ContentLength > 1024 {
		failure(w, 400, "导出不接受参数")
		return
	}
	archive, err := (lxcroot.Client{}).LXCExport(r.Context(), id)
	if err != nil {
		failure(w, 409, err.Error())
		return
	}
	jsonOut(w, 200, archive)
}

func (s *Server) lxcSnapshot(w http.ResponseWriter, r *http.Request, id string) {
	if r.ContentLength > 1024 {
		failure(w, 400, "快照不接受参数")
		return
	}
	archive, err := (lxcroot.Client{}).LXCSnapshot(r.Context(), id)
	if err != nil {
		failure(w, 409, err.Error())
		return
	}
	jsonOut(w, 200, archive)
}

func (s *Server) lxcRestore(w http.ResponseWriter, r *http.Request, id string) {
	var body struct {
		Snapshot string `json:"snapshot"`
	}
	if err := decode(w, r, &body); err != nil || !archiveNameRE.MatchString(body.Snapshot) {
		failure(w, 400, "请指定有效的快照名称")
		return
	}
	if err := (lxcroot.Client{}).LXCRestore(r.Context(), id, body.Snapshot); err != nil {
		failure(w, 409, err.Error())
		return
	}
	jsonOut(w, 200, map[string]any{"ok": true})
}

// lxcArchives lists container exports or snapshots.
func (s *Server) lxcArchives(w http.ResponseWriter, r *http.Request) {
	if !s.lxcArchiveAllowed(w) {
		return
	}
	kind := "exports"
	if r.URL.Query().Get("kind") == "snapshots" {
		kind = "snapshots"
	} else if r.URL.RawQuery != "" && r.URL.Query().Get("kind") != "exports" {
		failure(w, 400, "只支持 exports 或 snapshots")
		return
	}
	items, err := (lxcroot.Client{}).LXCArchives(r.Context(), kind)
	if err != nil {
		failure(w, 503, err.Error())
		return
	}
	if items == nil {
		items = []lxcroot.Archive{}
	}
	jsonOut(w, 200, items)
}

// lxcArchiveFile streams one stored archive to the browser.
func (s *Server) lxcArchiveFile(w http.ResponseWriter, r *http.Request) {
	if !s.lxcArchiveAllowed(w) {
		return
	}
	kind, name := r.PathValue("kind"), r.PathValue("name")
	if (kind != "exports" && kind != "snapshots") || !archiveNameRE.MatchString(name) {
		failure(w, 400, "归档名称无效")
		return
	}
	path := filepath.Join(lxcArchiveRoot, kind, name)
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		failure(w, 404, "归档不存在")
		return
	}
	f, err := os.Open(path)
	if err != nil {
		failure(w, 503, "归档无法读取")
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", "attachment; filename=\""+name+"\"")
	http.ServeContent(w, r, name, info.ModTime(), f)
}

func (s *Server) lxcArchiveDelete(w http.ResponseWriter, r *http.Request) {
	if !s.lxcArchiveAllowed(w) {
		return
	}
	var body struct {
		Snapshot string `json:"snapshot"`
		Export   string `json:"export"`
		SHA256   string `json:"sha256"`
	}
	backup := r.URL.Path == "/api/v1/lxc/exports/delete"
	if decode(w, r, &body) != nil || r.URL.RawQuery != "" || !validArchiveDelete(backup, body.Export, body.Snapshot, body.SHA256) {
		failure(w, 400, "请核对归档类型、文件名与 SHA-256")
		return
	}
	name := body.Snapshot
	if backup {
		name = body.Export
	}
	if err := (lxcroot.Client{}).LXCDeleteArchive(r.Context(), name, body.SHA256, backup); err != nil {
		failure(w, 409, err.Error())
		return
	}
	jsonOut(w, 200, map[string]any{"ok": true})
}

func validArchiveDelete(backup bool, export, snapshot, sum string) bool {
	if backup {
		return snapshot == "" && archiveNameRE.MatchString(export) && sha256RE.MatchString(sum)
	}
	return export == "" && archiveNameRE.MatchString(snapshot) && (sum == "" || sha256RE.MatchString(sum))
}

// lxcImport stores an uploaded container archive and restores it as a new
// container. The optional X-Fnos-Import header overrides name/bridge/address.
func (s *Server) lxcImport(w http.ResponseWriter, r *http.Request) {
	if !s.lxcArchiveAllowed(w) {
		return
	}
	var opts lxcroot.ImportOptions
	if raw := r.Header.Get("X-Fnos-Import"); raw != "" {
		if len(raw) > 2048 || json.Unmarshal([]byte(raw), &opts) != nil {
			failure(w, 400, "导入参数无效")
			return
		}
	}
	if opts.SHA256 != "" && !sha256RE.MatchString(opts.SHA256) {
		failure(w, 400, "导入摘要格式无效")
		return
	}
	dir := filepath.Join(s.cfg.Root, "imports")
	if err := os.MkdirAll(dir, 0700); err != nil {
		failure(w, 503, "无法准备导入目录")
		return
	}
	c := lxcroot.DiskCapacity(dir)
	if c == nil || c.Available <= lxcroot.ReserveBytes {
		failure(w, http.StatusInsufficientStorage, "应用数据盘空间不足或无法读取，请核实容量")
		return
	}
	limit := min(lxcroot.MaxArchiveBytes, c.Available-lxcroot.ReserveBytes)
	if r.ContentLength > limit {
		failure(w, http.StatusRequestEntityTooLarge, "归档超过 4 GiB 或应用数据盘可用额度")
		return
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		failure(w, 503, "无法生成导入文件名")
		return
	}
	path := filepath.Join(dir, hex.EncodeToString(nonce[:])+".tar.gz")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		failure(w, 503, "无法写入导入文件")
		return
	}
	hash := sha256.New()
	written, copyErr := io.Copy(io.MultiWriter(f, hash), http.MaxBytesReader(w, r.Body, limit))
	closeErr := f.Close()
	if copyErr != nil || closeErr != nil || written == 0 {
		os.Remove(path)
		failure(w, 400, "导入文件写入失败或过大")
		return
	}
	defer os.Remove(path)
	sum := hex.EncodeToString(hash.Sum(nil))
	if opts.SHA256 != "" && !strings.EqualFold(opts.SHA256, sum) {
		failure(w, 400, "上传文件的 SHA-256 与提供的摘要不符")
		return
	}
	opts.SHA256 = sum
	spec, err := (lxcroot.Client{}).LXCImport(r.Context(), path, opts)
	if err != nil {
		failure(w, 409, err.Error())
		return
	}
	jsonOut(w, 200, map[string]any{"imported": true, "sha256": sum, "bytes": written, "config": spec})
}
