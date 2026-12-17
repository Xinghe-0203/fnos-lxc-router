package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"fnos-router/internal/lxcreview"
	"fnos-router/internal/offlinerequest"
)

const operationIDFixture = "1234567890abcdef1234567890abcdef"

func offlineHTTP(s *Server, method, endpoint, id, body string, change func(*http.Request)) *httptest.ResponseRecorder {
	return reviewRequest(s, method, body, func(r *http.Request) {
		r.URL.Path = "/app/fnos-router/api/v1/lxc/offline/" + endpoint
		if id != "" {
			r.Header.Set(operationHeader, id)
		}
		if change != nil {
			change(r)
		}
	})
}

func offlineView(t *testing.T, s *Server, id string, a offlinerequest.Action, phase string) reviewView {
	t.Helper()
	r := offlineHTTP(s, "GET", "result", id, "", nil)
	var v reviewView
	if r.Code != 200 || r.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(r.Body.Bytes(), &v) != nil ||
		v.Operation != id || v.Action != a || v.Phase != phase || strings.Contains(r.Body.String(), fixtureTicket) ||
		strings.Contains(r.Body.String(), "private") {
		t.Fatalf("expected %s %s, got HTTP %d %s", a, phase, r.Code, r.Body.String())
	}
	if phase != "observed" && (v.Observed != 0 || v.Checked != 0 || v.State != "" || v.Source != "") {
		t.Fatal("disclosed an unverified observation")
	}
	return v
}

func finishOffline(t *testing.T, s *Server) {
	t.Helper()
	if done := s.review.draining(); done != nil {
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("offline request did not settle")
		}
	}
}

// Real authenticated HTTP handlers with an in-memory terminal substitute.
// The substitute records only canonical proposals and independently models
// state, rather than deriving the reported state from the requested action.
// No Linux container, socket, real fnOS session or network is used.
func TestOfflineManagerLifecycle(t *testing.T) {
	observed := "uncreated"
	var actions []offlinerequest.Action
	var tickets []string
	f := &fixtureReview{reason: lxcreview.Candidate}
	f.send = func(ctx context.Context, raw []byte) (lxcreview.Receipt, error) {
		if _, ok := ctx.Deadline(); !ok {
			return lxcreview.Receipt{}, errors.New("unbounded")
		}
		a, e := lxcreview.Parse(raw)
		if e != nil || len(actions) >= len(tickets) {
			return lxcreview.Receipt{}, errors.New("invalid proposal")
		}
		expected, _ := offlinerequest.Proposal(tickets[len(actions)], a)
		if string(raw) != string(expected) {
			return lxcreview.Receipt{}, errors.New("operation ID or other argument crossed boundary")
		}
		actions = append(actions, a)
		switch {
		case a == "create" && observed == "uncreated":
			observed = "stopped"
		case a == "start" && observed == "stopped":
			observed = "running"
		case a == "stop" && observed == "running":
			observed = "stopped"
		case a == "status" && observed != "uncreated":
		default:
			return lxcreview.Receipt{}, errors.New("invalid transition")
		}
		return lxcreview.Receipt{Action: a, State: observed, ObservedAtMS: time.Now().UnixMilli()}, nil
	}
	s := reviewServer(t, f)
	for i, a := range []offlinerequest.Action{"create", "status", "start", "status", "stop", "status"} {
		// Backdate just the admission throttle, not the outcome clock.
		s.review.mu.Lock()
		s.review.last = time.Now().Add(-2 * time.Second)
		s.review.mu.Unlock()
		id := fmt.Sprintf("%032x", 100+i)
		ticket := fmt.Sprintf("%032x", 1+i)
		tickets = append(tickets, ticket)
		raw, _ := offlinerequest.Proposal(ticket, a)
		post := offlineHTTP(s, "POST", string(a), id, string(raw), nil)
		var ack reviewView
		if post.Code != 202 || json.Unmarshal(post.Body.Bytes(), &ack) != nil || ack != (reviewView{Operation: id, Action: a, Phase: "accepted"}) ||
			strings.Contains(post.Body.String(), ticket) {
			t.Fatalf("admission leaked or claimed success: %d %s", post.Code, post.Body.String())
		}
		finishOffline(t, s)
		result := offlineView(t, s, id, a, "observed")
		if result.Source != "local-terminal" || result.Checked < result.Observed || result.Observed <= 0 || result.State != observed ||
			result.State != []string{"stopped", "stopped", "running", "running", "stopped", "stopped"}[i] {
			t.Fatal("did not return independent terminal readback")
		}
		again := offlineHTTP(s, "POST", string(a), id, string(raw), nil)
		if again.Code != 202 || again.Body.String() != post.Body.String() || len(actions) != i+1 {
			t.Fatal("completed retry was not idempotent")
		}
		instances := reviewRequest(s, "GET", "", func(r *http.Request) { r.URL.Path = "/app/fnos-router/api/v1/instances" })
		if !strings.Contains(instances.Body.String(), `"instanceControl":"unavailable"`) ||
			!strings.Contains(instances.Body.String(), `"instances":[]`) || strings.Contains(instances.Body.String(), "local-terminal") {
			t.Fatal("overwrote independent guest or KVM state")
		}
	}
	if fmt.Sprint(actions) != "[create status start status stop status]" || f.checks != 6 {
		t.Fatalf("unexpected commands or checks: %v / %d", actions, f.checks)
	}
}

func TestOfflineManagerAdmissionBoundaries(t *testing.T) {
	f := &fixtureReview{reason: lxcreview.Candidate}
	s := reviewServer(t, f)
	raw, _ := offlinerequest.Proposal(fixtureTicket, "start")
	body := string(raw)
	id := operationIDFixture
	for _, tc := range []struct {
		method, endpoint, id, body string
		change                     func(*http.Request)
		code                       int
	}{
		{"POST", "start", id, body, func(r *http.Request) { r.Header.Del("X-Trim-Isadmin") }, 403},
		{"POST", "start", id, body, func(r *http.Request) { r.Header.Del("Authorization") }, 401},
		{"POST", "start", id, body, func(r *http.Request) { r.Header.Add(operationHeader, id) }, 400},
		{"POST", "start", id, body, func(r *http.Request) { r.URL.ForceQuery = true }, 400},
		{"POST", "start", id, body, func(r *http.Request) { r.Header.Add("Content-Encoding", "gzip") }, 400},
		{"POST", "start", id, body, func(r *http.Request) { r.Header.Add("Content-Type", "application/json") }, 415},
		{"POST", "start", id, body, func(r *http.Request) {
			ctx, cancel := context.WithCancel(r.Context())
			cancel()
			*r = *r.WithContext(ctx)
		}, 400},
		{"POST", "start", "", body, nil, 400},
		{"POST", "start", strings.ToUpper(id), body, nil, 400},
		{"POST", "start", strings.Repeat("0", 32), body, nil, 400},
		{"POST", "start", fixtureTicket, body, nil, 400},
		{"POST", "stop", id, body, nil, 400},
		{"POST", "connect", id, body, nil, 400},
		{"POST", "attach", id, body, nil, 400},
		{"POST", "withdraw", id, body, nil, 400},
		{"POST", "force", id, body, nil, 400},
		{"POST", "start", id, body[:len(body)-1] + `,"id":"other"}`, nil, 400},
		{"POST", "start", id, body[:len(body)-1] + `,"approved":true}`, nil, 400},
		{"GET", "result", id, "", func(r *http.Request) { r.Header.Del("Authorization") }, 401},
		{"GET", "result", id, "", func(r *http.Request) { r.Header.Del("X-Trim-Isadmin") }, 403},
		{"GET", "result", id, "", func(r *http.Request) { r.URL.RawQuery = "id=" + id }, 400},
		{"GET", "result", id, "", func(r *http.Request) { r.Header.Add(operationHeader, id) }, 400},
		{"GET", "result", id, body, nil, 400},
		{"GET", "result", "", "", nil, 400},
		{"GET", "result", id, "", nil, 404},
	} {
		rec := offlineHTTP(s, tc.method, tc.endpoint, tc.id, tc.body, tc.change)
		if rec.Code != tc.code || rec.Header().Get("Cache-Control") != "no-store" || strings.Contains(rec.Body.String(), fixtureTicket) {
			t.Fatalf("%s %s: got %d, want %d", tc.method, tc.endpoint, rec.Code, tc.code)
		}
	}
	if f.checks != 0 {
		t.Fatal("unauthorized or read-only request consulted host")
	}
	for _, reason := range []string{lxcreview.Absent, lxcreview.Untrusted, "busy"} {
		backend := &fixtureReview{reason: reason}
		sr := reviewServer(t, backend)
		if rec := offlineHTTP(sr, "POST", "start", id, body, nil); rec.Code != 409 || backend.checks != 1 ||
			offlineHTTP(sr, "GET", "result", id, "", nil).Code != 404 {
			t.Fatal("accepted an unprovisioned window")
		}
	}
	// LXC now has its own root-helper control paths, but the old offline
	// proposal body is not a valid instance configuration and must not reach
	// the single-use review broker.
	for _, path := range []string{"instances", "instances/other/start", "instances/other/stop", "instances/other/connect", "instances/other/disconnect"} {
		rec := reviewRequest(s, "POST", body, func(r *http.Request) { r.URL.Path = "/app/fnos-router/api/v1/" + path })
		if rec.Code != 400 && rec.Code != 409 {
			t.Fatalf("unexpected control response %s: %d", path, rec.Code)
		}
	}
	if f.checks != 0 {
		t.Fatal("offline review broker was consulted by instance routes")
	}
	s.restrictReview(lxcreview.DisplayOnly)
	if offlineHTTP(s, "POST", "start", id, body, nil).Code != 409 || offlineHTTP(s, "GET", "result", id, "", nil).Code != 409 {
		t.Fatal("display-only account able to consult broker")
	}
}

func TestOfflineManagerDuplicateAndReload(t *testing.T) {
	var calls atomic.Int32
	release := make(chan struct{})
	f := &fixtureReview{reason: lxcreview.Candidate, send: func(ctx context.Context, _ []byte) (lxcreview.Receipt, error) {
		calls.Add(1)
		select {
		case <-release:
		case <-ctx.Done():
			return lxcreview.Receipt{}, ctx.Err()
		}
		return lxcreview.Receipt{Action: "start", State: "running", ObservedAtMS: time.Now().UnixMilli()}, nil
	}}
	s := reviewServer(t, f)
	raw, _ := offlinerequest.Proposal(fixtureTicket, "start")
	id := operationIDFixture
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if offlineHTTP(s, "POST", "start", id, string(raw), func(r *http.Request) { *r = *r.WithContext(ctx) }).Code != 202 {
		t.Fatal("admission failed")
	}
	cancel() // HTTP stream lost after admission; GET can only report pending.
	offlineView(t, s, id, "start", "pending")
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if rec := offlineHTTP(s, "POST", "start", id, string(raw), nil); rec.Code != 202 {
				t.Errorf("replay: %d", rec.Code)
			}
			if rec := offlineHTTP(s, "GET", "result", id, "", nil); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"phase":"pending"`) {
				t.Error("read not pending")
			}
		}()
	}
	wg.Wait()
	other, _ := offlinerequest.Proposal("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "start")
	stop, _ := offlinerequest.Proposal(fixtureTicket, "stop")
	alternate := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	if offlineHTTP(s, "POST", "start", id, string(other), nil).Code != 409 ||
		offlineHTTP(s, "POST", "stop", id, string(stop), nil).Code != 409 ||
		offlineHTTP(s, "POST", "start", alternate, string(raw), nil).Code != 429 ||
		offlineHTTP(s, "GET", "result", alternate, "", nil).Code != 404 ||
		reviewRequest(s, "POST", string(raw), nil).Code != 429 {
		t.Fatal("an unrelated or conflicting proposal reached the terminal")
	}
	close(release)
	finishOffline(t, s)
	offlineView(t, s, id, "start", "observed")
	s.review.mu.Lock()
	s.review.last = time.Now().Add(-2 * time.Second)
	s.review.mu.Unlock()
	if reviewRequest(s, "POST", string(stop), nil).Code != 429 || offlineHTTP(s, "POST", "stop", alternate, string(stop), nil).Code != 429 ||
		calls.Load() != 1 || f.checks != 1 {
		t.Fatal("replayed consumed ticket via alternate action or route")
	}
	s.review.mu.Lock()
	s.review.recent[0].start = time.Now().Add(-31 * time.Second)
	s.review.recent[0].receipt.ObservedAtMS = time.Now().Add(-30 * time.Second).UnixMilli()
	s.review.mu.Unlock()
	offlineView(t, s, id, "start", "unknown")
	s.review.mu.Lock()
	s.review.recent[0].start = time.Now().Add(-reviewRetention)
	s.review.mu.Unlock()
	if offlineHTTP(s, "GET", "result", id, "", nil).Code != 404 || len(s.review.recent) != 0 {
		t.Fatal("retained expired evidence")
	}
}

func TestOfflineManagerAmbiguousOrCanceled(t *testing.T) {
	for _, phase := range []string{"lost", "old", "future", "wrong-action", "wrong-state", "absent", "shutdown"} {
		t.Run(phase, func(t *testing.T) {
			started := make(chan struct{})
			f := &fixtureReview{reason: lxcreview.Candidate, send: func(ctx context.Context, _ []byte) (lxcreview.Receipt, error) {
				close(started)
				v := lxcreview.Receipt{Action: "start", State: "running", ObservedAtMS: time.Now().UnixMilli()}
				switch phase {
				case "lost":
					return v, errors.New("private terminal transcript")
				case "old":
					v.ObservedAtMS -= 30000
				case "future":
					v.ObservedAtMS += 60000
				case "wrong-action":
					v.Action = "status"
				case "wrong-state":
					v.State = "stopped"
				case "absent":
					return v, offlinerequest.ErrUnavailable
				case "shutdown":
					<-ctx.Done()
				}
				return v, nil
			}}
			s := reviewServer(t, f)
			raw, _ := offlinerequest.Proposal(fixtureTicket, "start")
			id := operationIDFixture
			if rec := offlineHTTP(s, "POST", "start", id, string(raw), nil); rec.Code != 202 {
				t.Fatal("missing acknowledgement")
			}
			select {
			case <-started:
			case <-time.After(2 * time.Second):
				t.Fatal("request did not start")
			}
			if phase == "shutdown" {
				ctx, cancel := context.WithTimeout(context.Background(), time.Second)
				defer cancel()
				if waitJobs(ctx, s.stopJobs()) != nil {
					t.Fatal("shutdown did not drain")
				}
			}
			finishOffline(t, s)
			expect := "unknown"
			if phase == "absent" {
				expect = "not-submitted"
			}
			offlineView(t, s, id, "start", expect)
		})
	}
}

func TestOfflineManagerMonotonicExpiryAndRestart(t *testing.T) {
	f := &fixtureReview{reason: lxcreview.Candidate, send: func(_ context.Context, _ []byte) (lxcreview.Receipt, error) {
		return lxcreview.Receipt{Action: "start", State: "running", ObservedAtMS: time.Now().UnixMilli()}, nil
	}}
	s := reviewServer(t, f)
	raw, _ := offlinerequest.Proposal(fixtureTicket, "start")
	id := operationIDFixture
	if offlineHTTP(s, "POST", "start", id, string(raw), nil).Code != 202 {
		t.Fatal("failed admission")
	}
	finishOffline(t, s)
	offlineView(t, s, id, "start", "observed")
	s.review.mu.Lock()
	// Simulate a stale monotonic lifetime even though wall time looks fresh.
	s.review.recent[0].freshUntil = time.Now()
	s.review.mu.Unlock()
	offlineView(t, s, id, "start", "unknown")
	reset, err := NewServer(s.cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer reset.cancelJobs()
	reset.review.client = f
	if offlineHTTP(reset, "GET", "result", id, "", nil).Code != 404 || f.checks != 1 {
		t.Fatal("process restart resurrected a pending operation or touched the host")
	}
}

func TestOfflineManagerDrainsSingleInFlightHandoff(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	finish := func() { once.Do(func() { close(release) }) }
	defer finish()
	f := &fixtureReview{reason: lxcreview.Candidate, send: func(ctx context.Context, _ []byte) (lxcreview.Receipt, error) {
		close(started)
		<-ctx.Done()
		<-release
		return lxcreview.Receipt{Action: "stop", State: "stopped", ObservedAtMS: time.Now().UnixMilli()}, nil
	}}
	s := reviewServer(t, f)
	raw, _ := offlinerequest.Proposal(fixtureTicket, "stop")
	id := operationIDFixture
	if offlineHTTP(s, "POST", "stop", id, string(raw), nil).Code != 202 {
		t.Fatal("failed admission")
	}
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("missing submission")
	}
	pending := s.stopJobs()
	if len(pending) != 1 {
		t.Fatal("shutdown omitted the offline operation")
	}
	select {
	case <-pending[0]:
		t.Fatal("drained before completion")
	default:
	}
	finish()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if waitJobs(ctx, pending) != nil {
		t.Fatal("did not drain")
	}
	offlineView(t, s, id, "stop", "unknown")
	s.review.mu.Lock()
	s.review.last = time.Now().Add(-2 * time.Second)
	s.review.mu.Unlock()
	next, _ := offlinerequest.Proposal("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "start")
	if offlineHTTP(s, "POST", "start", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", string(next), nil).Code != 503 || f.checks != 1 {
		t.Fatal("new offline request admitted or consulted host after shutdown")
	}
}

func TestPreparedDiskAsyncOnly(t *testing.T) {
	proposal, _ := offlinerequest.Proposal(fixtureTicket, offlinerequest.Prepared)
	for _, state := range []string{"disk-verified", "stopped", "running", "prepared-only", "unknown"} {
		t.Run(state, func(t *testing.T) {
			var calls atomic.Int32
			f := &fixtureReview{reason: lxcreview.Candidate, send: func(ctx context.Context, b []byte) (lxcreview.Receipt, error) {
				if string(b) != string(proposal) || calls.Add(1) != 1 {
					return lxcreview.Receipt{}, errors.New("duplicate or changed proposal")
				}
				return lxcreview.Receipt{Action: offlinerequest.Prepared, State: state, ObservedAtMS: time.Now().UnixMilli()}, nil
			}}
			s := reviewServer(t, f)
			for _, r := range []*httptest.ResponseRecorder{
				reviewRequest(s, "POST", string(proposal), nil),
				offlineHTTP(s, "POST", "prepared", "", string(proposal), nil),
				offlineHTTP(s, "POST", "create", operationIDFixture, string(proposal), nil),
				offlineHTTP(s, "POST", "prepared", operationIDFixture, string(proposal[:len(proposal)-1])+`,"path":"disk"}`, nil),
				offlineHTTP(s, "POST", "prepared", operationIDFixture, string(proposal), func(r *http.Request) { r.Header.Del("Authorization") }),
				offlineHTTP(s, "POST", "prepared", operationIDFixture, string(proposal), func(r *http.Request) { r.Header.Del("X-Trim-Isadmin") }),
			} {
				if r.Code < 400 || f.checks != 0 {
					t.Fatal("invalid disk request entered review")
				}
			}
			for i := 0; i < 2; i++ {
				r := offlineHTTP(s, "POST", "prepared", operationIDFixture, string(proposal), nil)
				var ack reviewView
				if r.Code != 202 || json.Unmarshal(r.Body.Bytes(), &ack) != nil ||
					ack != (reviewView{Operation: operationIDFixture, Action: offlinerequest.Prepared, Phase: "accepted"}) {
					t.Fatal("premature receipt")
				}
				finishOffline(t, s)
			}
			phase := "unknown"
			if state == "disk-verified" {
				phase = "observed"
			}
			v := offlineView(t, s, operationIDFixture, offlinerequest.Prepared, phase)
			if phase == "observed" && (v.State != state || v.Source != "local-terminal") || calls.Load() != 1 {
				t.Fatal("invalid observation")
			}
		})
	}
}
