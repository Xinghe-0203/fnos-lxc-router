package main

import (
	"context"
	"errors"
	"net/http"
	"time"

	"fnos-router/internal/downloads"
)

// Existing fnOS administrator and manager-key gates apply. The browser
// selects neither mirror, package names, digest nor guest. No install API.
func (s *Server) allowRuby24(w http.ResponseWriter, r *http.Request) bool {
	if s.cfg.Demo || s.cfg.Runtime != "lxc" {
		failure(w, 409, "仅非演示 LXC 模式提供此缓存组")
		return false
	}
	if r.ContentLength != 0 || len(r.TransferEncoding) != 0 || r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Header.Values("X-Artifact-SHA256")) != 0 {
		failure(w, 400, "只接受固定的 OpenWrt 24.10.8 缓存组，不接受自定义参数")
		return false
	}
	if r.Context().Err() != nil {
		failure(w, 408, "请求已取消")
		return false
	}
	return true
}

func (s *Server) downloadRuby24(w http.ResponseWriter, r *http.Request) {
	if !s.allowRuby24(w, r) {
		return
	}
	task, err := s.launch("download", func(ctx context.Context, j *Job) (string, error) {
		return "", s.dl.CacheRuby24(ctx, func(done, total int64) {
			s.mu.Lock()
			j.Done, j.Total = done, total
			s.mu.Unlock()
		})
	})
	if err != nil {
		failure(w, 429, err.Error())
		return
	}
	jsonOut(w, 202, task)
}

func (s *Server) verifyRuby24(w http.ResponseWriter, r *http.Request) {
	if !s.allowRuby24(w, r) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	out, err := s.dl.ScanRuby24(ctx)
	switch {
	case errors.Is(err, downloads.ErrBusy):
		failure(w, 409, "缓存组或文件正在处理中，稍后再核对")
	case err != nil:
		failure(w, 408, "缓存组核对未完成，结果未确认")
	default:
		jsonOut(w, 200, out)
	}
}
