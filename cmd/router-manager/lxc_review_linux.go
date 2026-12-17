package main

import (
	"context"
	"errors"
	"io"
	"net/http"
	"sync"
	"time"

	"fnos-router/internal/lxcreview"
	"fnos-router/internal/offlinerequest"
)

// Only this restricted client crosses the manager boundary. In particular
// the manager has no API to choose an ID, image, mapping, path, command,
// device, network, ticket lifetime, or local confirmation.
type reviewClient interface {
	Check() string
	Submit(context.Context, []byte) (lxcreview.Receipt, error)
}
type reviewGate struct {
	mu     sync.Mutex
	last   time.Time
	client reviewClient
	active *reviewAttempt
	recent []*reviewAttempt
}

func (s *Server) reviewAllowed() bool {
	c := s.cfg
	return c.fpk && c.Gateway && c.Prefix == "/app/fnos-router" && c.Runtime == "lxc" &&
		!c.Demo && !c.Live && s.review.client != nil
}

func (s *Server) lxcReview(w http.ResponseWriter, r *http.Request) {
	if !s.reviewAllowed() {
		failure(w, 409, "仅飞牛应用可向本机管理员提交单次离线核对")
		return
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Header.Values("Content-Encoding")) > 0 ||
		(r.Method != http.MethodPost && r.ContentLength != 0) {
		failure(w, 400, "不接受目标或附加参数")
		return
	}
	g := &s.review
	if r.Method == http.MethodGet {
		reason := "busy"
		if g.mu.TryLock() {
			if g.active == nil {
				reason = g.client.Check()
				if reason != lxcreview.Candidate && reason != lxcreview.Absent {
					reason = lxcreview.Untrusted
				}
			}
			g.mu.Unlock()
		}
		jsonOut(w, 200, map[string]any{"available": reason == lxcreview.Candidate, "reason": reason})
		return
	}
	if r.Method != http.MethodPost {
		failure(w, 405, "请使用 GET 或 POST")
		return
	}
	if v := r.Header.Values("Content-Type"); len(v) != 1 || v[0] != "application/json" {
		failure(w, 415, "只接受标准核对消息")
		return
	}
	if r.ContentLength > offlinerequest.MaxBytes {
		failure(w, 413, "核对消息过长")
		return
	}
	// Limit body read separately from the bounded interactive review.
	rc := http.NewResponseController(w)
	if err := rc.SetReadDeadline(time.Now().Add(4 * time.Second)); err != nil && !errors.Is(err, http.ErrNotSupported) {
		failure(w, 503, "核对通道不可用")
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, offlinerequest.MaxBytes))
	_ = rc.SetReadDeadline(time.Time{})
	action, ticket, parseErr := lxcreview.ParseBinding(raw)
	if err != nil || parseErr != nil || r.Context().Err() != nil {
		failure(w, 400, "请核对本机票号和离线动作")
		return
	}
	s.dispatchReview(w, r, raw, action, ticket)
}
