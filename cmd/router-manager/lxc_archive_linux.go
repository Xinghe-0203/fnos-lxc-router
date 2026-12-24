package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"

	"fnos-router/internal/lxcroot"
)

var (
	managedIDRE   = regexp.MustCompile(`^router-[a-f0-9]{10}$`)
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

func (s *Server) beginInstanceWrite(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lxcWrites[id] {
		return false
	}
	for _, j := range s.jobs {
		if j.Target == id && j.Status == "running" {
			return false
		}
	}
	if s.lxcWrites == nil {
		s.lxcWrites = make(map[string]bool)
	}
	s.lxcWrites[id] = true
	return true
}

func (s *Server) endInstanceWrite(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.lxcWrites, id)
}

// The existing job ledger is bounded and survives a page reload. Long file
// operations belong to the manager once accepted, not to the POST connection.
func (s *Server) archiveJobs() []Job {
	s.mu.Lock()
	defer s.mu.Unlock()
	items := []Job{}
	for _, j := range s.jobs {
		if j.Target != "" {
			items = append(items, *j)
		}
	}
	sort.Slice(items, func(i, j int) bool { return items[i].Started < items[j].Started })
	return items
}

func (s *Server) lxcArchiveJob(w http.ResponseWriter, r *http.Request, id, action string) {
	if !s.lxcArchiveAllowed(w) {
		return
	}
	op := operationID(r)
	if r.URL.RawQuery != "" || (len(r.Header.Values(operationHeader)) > 0 && op == "") {
		failure(w, 400, "归档请求参数无效")
		return
	}
	var body struct {
		Snapshot string `json:"snapshot"`
		SHA256   string `json:"sha256"`
	}
	if action == "restore" {
		if decode(w, r, &body) != nil || !archiveNameRE.MatchString(body.Snapshot) || !strings.HasPrefix(body.Snapshot, id+"-") || !sha256RE.MatchString(body.SHA256) {
			failure(w, 400, "请选择本容器快照并核对完整 SHA-256")
			return
		}
	} else if r.ContentLength != 0 && decode(w, r, &struct{}{}) != nil {
		failure(w, 400, "创建归档不接受其他参数")
		return
	}
	if r.Context().Err() != nil {
		failure(w, 408, "归档请求已中断")
		return
	}
	client := lxcroot.Client{}
	meta := Job{Target: id, Kind: "lxc-" + action, operation: op, selection: body.Snapshot + "/" + body.SHA256}
	job, err := s.launchJob(meta, func(ctx context.Context, j *Job) (string, error) {
		var a lxcroot.Archive
		var err error
		switch action {
		case "export":
			a, err = client.LXCExport(ctx, id)
		case "snapshot":
			a, err = client.LXCSnapshot(ctx, id)
		case "restore":
			a, err = client.LXCRestore(ctx, id, body.Snapshot, body.SHA256)
		default:
			return "", errors.New("不支持的归档操作")
		}
		if archiveNameRE.MatchString(a.Name) && strings.HasPrefix(a.Name, id+"-") && a.Container == id &&
			a.Size > 0 && a.Size <= lxcroot.MaxArchiveBytes && sha256RE.MatchString(a.SHA256) {
			s.mu.Lock()
			j.Archive = &a
			s.mu.Unlock()
		} else if err == nil {
			return "", lxcroot.ErrUnconfirmed
		}
		return "", err
	})
	if err != nil {
		failure(w, 409, err.Error())
		return
	}
	jsonOut(w, http.StatusAccepted, job)
}

func archiveQuery(query url.Values) (kind, id string, page int, ok bool) {
	for k, v := range query {
		if len(v) != 1 || (k != "kind" && k != "container" && k != "page") {
			return
		}
	}
	kind = query.Get("kind")
	if kind == "" && !query.Has("kind") {
		kind = "exports"
	}
	if kind != "exports" && kind != "snapshots" {
		return
	}
	id = query.Get("container")
	if id != "" && !managedIDRE.MatchString(id) {
		return
	}
	if query.Has("page") {
		n, err := strconv.Atoi(query.Get("page"))
		if err != nil || n < 1 {
			return
		}
		page = n
	}
	ok = true
	return
}

func (s *Server) lxcArchives(w http.ResponseWriter, r *http.Request) {
	if !s.lxcArchiveAllowed(w) {
		return
	}
	query, err := url.ParseQuery(r.URL.RawQuery)
	kind, id, page, ok := archiveQuery(query)
	if err != nil || !ok {
		failure(w, 400, "请核对归档类型、容器和页码")
		return
	}
	client := lxcroot.Client{}
	result, err := client.LXCArchives(r.Context(), kind, id, max(1, page))
	if err != nil {
		failure(w, 503, err.Error())
		return
	}
	if page > 0 {
		jsonOut(w, 200, result)
		return
	}
	// Compatibility for v1 clients that predate pagination. Each root reply
	// remains bounded; no digest calculation occupies the control channel.
	items := result.Items
	for n := 2; n <= result.Pages; n++ {
		p, err := client.LXCArchives(r.Context(), kind, id, n)
		if err != nil || p.Page != n || p.Total != result.Total {
			failure(w, 409, "归档列表已变化，请刷新")
			return
		}
		items = append(items, p.Items...)
	}
	for i, a := range items {
		sum, err := selectedDigest(r.Context(), filepath.Join(lxcArchiveRoot, kind, a.Name), a.Version)
		if err != nil {
			failure(w, 409, err.Error())
			return
		}
		items[i].SHA256 = sum
	}
	jsonOut(w, 200, items)
}

// Only hash one pinned file, on demand, without holding the privileged
// control socket. The version must still match when the read completes.
func selectedDigest(ctx context.Context, path, version string) (string, error) {
	changed := errors.New("归档已变化或不可读，请刷新后重新选择")
	if !sha256RE.MatchString(version) {
		return "", changed
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", changed
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || lxcroot.ArchiveVersion(info) != version {
		return "", changed
	}
	hash := sha256.New()
	for left := info.Size(); left > 0; {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		n, err := io.CopyN(hash, f, min(left, 4<<20))
		if err != nil || n <= 0 {
			return "", changed
		}
		left -= n
	}
	if after, err := os.Lstat(path); err != nil || lxcroot.ArchiveVersion(after) != version {
		return "", changed
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func (s *Server) lxcArchiveDigest(w http.ResponseWriter, r *http.Request) {
	if !s.lxcArchiveAllowed(w) {
		return
	}
	kind, name := r.PathValue("kind"), r.PathValue("name")
	version := r.URL.Query().Get("version")
	if (kind != "exports" && kind != "snapshots") || !archiveNameRE.MatchString(name) || !sha256RE.MatchString(version) {
		failure(w, 400, "归档参数无效")
		return
	}
	sum, err := selectedDigest(r.Context(), filepath.Join(lxcArchiveRoot, kind, name), version)
	if err != nil {
		failure(w, 409, err.Error())
		return
	}
	jsonOut(w, 200, map[string]string{"name": name, "version": version, "sha256": sum})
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
