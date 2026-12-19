package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"time"

	"fnos-router/internal/lxcreview"
	"fnos-router/internal/offlinerequest"
)

// This opaque per-attempt correlation ID is neither an instance ID nor
// authority. It's never put in a URL, forwarded to root, or used as a ticket.
const operationHeader = "X-Fnos-Operation"

func operationID(r *http.Request) string {
	v := r.Header.Values(operationHeader)
	if len(v) != 1 || len(v[0]) != 32 {
		return ""
	}
	var b [16]byte
	if _, err := hex.Decode(b[:], []byte(v[0])); err != nil || b == [16]byte{} || hex.EncodeToString(b[:]) != v[0] {
		return ""
	}
	return v[0]
}

type reviewAttempt struct {
	id         string // empty for the legacy synchronous endpoint
	ticketHash [32]byte
	action     offlinerequest.Action
	start      time.Time
	done       chan struct{}
	phase      string
	receipt    lxcreview.Receipt
	freshUntil time.Time
}

type reviewView struct {
	Operation string                `json:"operation"`
	Action    offlinerequest.Action `json:"action"`
	Phase     string                `json:"phase"`
	Source    string                `json:"source,omitempty"`
	State     string                `json:"state,omitempty"`
	Observed  int64                 `json:"observedAtMs,omitempty"`
	Checked   int64                 `json:"checkedAtMs,omitempty"`
}

// One bounded ledger per manager; no target, raw ticket, terminal transcript
// or root approval survives a restart. The root's single-use marker remains
// authoritative. Retain deduplication longer than either a ticket or a wait.
const reviewRetention = lxcreview.MaxWait + offlinerequest.MaxAge

func (g *reviewGate) prune(now time.Time) {
	keep := g.recent[:0]
	for _, op := range g.recent {
		if op == g.active || now.Sub(op.start) < reviewRetention {
			keep = append(keep, op)
		}
	}
	clear(g.recent[len(keep):])
	g.recent = keep
}

// admit serializes both routes, but never holds a lock across human input.
// An identical transport replay acknowledges the first admission only.
// Reusing just the ticket (including with a different action) is rejected.
func (s *Server) admit(r *http.Request, id string, ticket [32]byte, action offlinerequest.Action) (*reviewAttempt, int, string) {
	g := &s.review
	g.mu.Lock()
	defer g.mu.Unlock()
	now := time.Now()
	g.prune(now)
	for _, op := range g.recent {
		if id != "" && op.id == id {
			if op.ticketHash == ticket && op.action == action {
				return nil, 202, ""
			}
			return nil, 409, "请求编号已使用，请先核实本机状态"
		}
		if op.ticketHash == ticket {
			return nil, 429, "票号已提交，不要重复操作"
		}
	}
	if g.active != nil || len(g.recent) >= 256 || (!g.last.IsZero() && now.Sub(g.last) < time.Second) {
		return nil, 429, "核对正在进行或提交过快，请先核实上一次结果"
	}
	if r.Context().Err() != nil || s.jobContext.Err() != nil {
		return nil, 503, "管理器或请求已中断"
	}
	g.last = now
	if g.client.Check() != lxcreview.Candidate {
		return nil, 409, "没有可核实的本机窗口，请先由管理员发起核对"
	}
	if r.Context().Err() != nil || s.jobContext.Err() != nil {
		return nil, 503, "管理器或请求已中断"
	}
	op := &reviewAttempt{id: id, ticketHash: ticket, action: action, start: now, phase: "pending", done: make(chan struct{})}
	g.active = op
	g.recent = append(g.recent, op)
	return op, 0, ""
}

// Only an already admitted, single-use request may outlive the short HTTP
// exchange. The native operator still has to approve it at the terminal.
// This is not a retry queue. There is only one Submit, and shutdown cancels it.
func (g *reviewGate) perform(ctx context.Context, op *reviewAttempt, raw []byte) (lxcreview.Receipt, error) {
	ctx, cancel := context.WithDeadline(ctx, op.start.Add(lxcreview.MaxWait))
	defer cancel()
	var result lxcreview.Receipt
	err := ctx.Err()
	if err == nil {
		result, err = g.client.Submit(ctx, raw)
	}
	clear(raw)
	g.mu.Lock()
	defer g.mu.Unlock()
	defer close(op.done)
	now := time.Now()
	g.active = nil
	switch {
	case errors.Is(err, offlinerequest.ErrUnavailable):
		// Native client proves that no proposal was written.
		op.phase = "not-submitted"
		return lxcreview.Receipt{}, offlinerequest.ErrUnavailable
	case err != nil || ctx.Err() != nil || op.phase != "pending" || !op.withinWait(now) || !result.Valid(op.action, op.start, now):
		op.phase = "unknown"
		return lxcreview.Receipt{}, lxcreview.ErrUnknown
	default:
		op.phase = "observed"
		if op.id != "" {
			op.receipt = result
			// Use a monotonic deadline as well as the wall times embedded
			// in the receipt. Neither a clock correction nor suspend can
			// make a stale observation current again.
			op.freshUntil = now.Add(30*time.Second - now.Sub(time.UnixMilli(result.ObservedAtMS)))
		}
		return result, nil
	}
}

// Called after jobContext cancellation. Admission checks it with the same
// lock. Synchronous responses drain with the HTTP server itself.
func (g *reviewGate) draining() <-chan struct{} {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.active != nil && g.active.id != "" {
		return g.active.done
	}
	return nil
}

func (op *reviewAttempt) withinWait(now time.Time) bool {
	elapsed := now.Round(0).Sub(op.start.Round(0))
	return elapsed >= 0 && elapsed < lxcreview.MaxWait && now.Sub(op.start) < lxcreview.MaxWait
}

func (g *reviewGate) view(id string) (reviewView, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := time.Now()
	g.prune(now)
	for _, op := range g.recent {
		if id == "" || op.id != id {
			continue
		}
		v := reviewView{Operation: op.id, Action: op.action, Phase: op.phase}
		if op.phase == "pending" && !op.withinWait(now) {
			op.phase, v.Phase = "unknown", "unknown"
		}
		if op.phase == "observed" {
			if !now.Before(op.freshUntil) || !op.receipt.Valid(op.action, op.start, now) {
				op.phase, v.Phase = "unknown", "unknown"
				op.receipt = lxcreview.Receipt{}
			} else {
				v.Source, v.State, v.Observed, v.Checked = "local-terminal", op.receipt.State, op.receipt.ObservedAtMS, now.UnixMilli()
			}
		}
		return v, true
	}
	return reviewView{}, false
}

// Correlated reads never open the privileged endpoint or replay the action.
func (s *Server) lxcResult(w http.ResponseWriter, r *http.Request) {
	if !s.reviewAllowed() {
		failure(w, 409, "当前管理器未启用本机核对")
		return
	}
	id := operationID(r)
	if r.Method != http.MethodGet || r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Header.Values("Content-Encoding")) != 0 ||
		r.ContentLength != 0 || id == "" {
		failure(w, 400, "仅接受本次核对的查询编号")
		return
	}
	view, ok := s.review.view(id)
	if !ok {
		failure(w, 404, lxcreview.ErrUnknown.Error())
		return
	}
	jsonOut(w, 200, view)
}

func (s *Server) dispatchReview(w http.ResponseWriter, r *http.Request, raw []byte, action offlinerequest.Action, ticket [32]byte) {
	id := operationID(r)
	typed := r.PathValue("action") != ""
	if typed && (r.PathValue("action") != string(action) || id == "" || sha256.Sum256([]byte(id)) == ticket) ||
		!typed && (action == offlinerequest.Prepared || len(r.Header.Values(operationHeader)) != 0) {
		failure(w, 400, "请核实动作和独立请求编号")
		return
	}
	op, code, msg := s.admit(r, id, ticket, action)
	if code != 0 && code != 202 {
		failure(w, code, msg)
		return
	}
	if typed {
		if op != nil {
			go s.review.perform(s.jobContext, op, raw)
		}
		// Identical admission and replay responses: only the separate
		// authenticated GET may report a verified observation.
		jsonOut(w, 202, reviewView{Operation: id, Action: action, Phase: "accepted"})
		return
	}
	result, err := s.review.perform(r.Context(), op, raw)
	if errors.Is(err, offlinerequest.ErrUnavailable) {
		failure(w, 409, "未能向本机管理员提交，请核实窗口和身份")
		return
	}
	if err != nil {
		failure(w, 502, lxcreview.ErrUnknown.Error())
		return
	}
	jsonOut(w, 200, struct {
		Source string `json:"source"`
		lxcreview.Receipt
	}{"local-terminal", result})
}
