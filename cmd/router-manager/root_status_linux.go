package main

import (
	"context"
	"net/http"
	"time"

	"fnos-router/internal/lxcreview"
	"fnos-router/internal/lxcroot"
)

// Only these fixed observations cross the root-to-web boundary. A positive
// observation is not permission to mount, install, start, attach or forward.
type rootEvidence struct {
	LXCInstalled bool `json:"lxcInstalled"`
	OVSInstalled bool `json:"ovsInstalled"`
	StorageReady bool `json:"storageReady"`
}

type rootStatus struct {
	Scope    string        `json:"scope"`
	State    string        `json:"state"`
	Evidence *rootEvidence `json:"evidence,omitempty"`
}

func (s *Server) observeRoot(r *http.Request) *rootStatus {
	c := s.cfg
	if !c.fpk || !c.Gateway || c.Prefix != "/app/fnos-router" || c.Runtime != "lxc" || c.Demo || c.Live || s.rootProbe == nil {
		return nil
	}
	st := &rootStatus{Scope: "local-preflight-only", State: "unavailable"}
	if r.Method != http.MethodGet || r.ContentLength != 0 || r.URL.ForceQuery || r.URL.RawQuery != "" ||
		len(r.Header.Values("Content-Encoding")) != 0 || r.Context().Err() != nil || !s.rootCheck.TryLock() {
		return st
	}
	defer s.rootCheck.Unlock()
	ctx, cancel := context.WithTimeout(r.Context(), 1500*time.Millisecond)
	defer cancel()
	got, err := s.rootProbe(ctx)
	if err == nil && ctx.Err() == nil {
		st.State, st.Evidence = "observed", &got
	}
	return st
}

// This marker selects a display feature in the already verified or dropped
// package launch. It never grants privilege or replaces peer verification.
func (s *Server) bindRootProbe(account lxcreview.Account, profile string) {
	if !s.cfg.fpk || profile != "manual-admin" || account != lxcreview.ReviewAccount {
		s.rootProbe = nil
		return
	}
	s.rootProbe = func(ctx context.Context) (rootEvidence, error) {
		r, err := (lxcroot.Client{}).Check(ctx)
		return rootEvidence{r.LXCInstalled, r.OVSInstalled, r.StorageReady}, err
	}
}
