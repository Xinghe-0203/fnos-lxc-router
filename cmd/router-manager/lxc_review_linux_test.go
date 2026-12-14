package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"fnos-router/internal/lxcreview"
	"fnos-router/internal/offlinerequest"
)

type fixtureReview struct {
	reason string
	checks int
	send   func(context.Context, []byte) (lxcreview.Receipt, error)
}

func (f *fixtureReview) Check() string { f.checks++; return f.reason }
func (f *fixtureReview) Submit(ctx context.Context, b []byte) (lxcreview.Receipt, error) {
	return f.send(ctx, b)
}

const reviewPath = "/app/fnos-router/api/v1/lxc/review"
const fixtureTicket = "0123456789abcdef0123456789abcdef"

func reviewRequest(s *Server, method, body string, change func(*http.Request)) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, reviewPath, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Trim-Isadmin", "true")
	req.Header.Set("Authorization", "Bearer "+testKey)
	if change != nil {
		change(req)
	}
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	return rec
}
func reviewServer(t *testing.T, f *fixtureReview) *Server {
	t.Helper()
	s, err := NewServer(Config{Root: t.TempDir(), Runtime: "lxc", Key: testKey, Gateway: true, Prefix: "/app/fnos-router", fpk: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.cancelJobs)
	s.review.client = f
	s.panelRead = func() guestObservation { return noPanelEvidence("not-configured") }
	return s
}

func TestReviewNativeOnly(t *testing.T) {
	for _, c := range []Config{{Runtime: "kvm", Live: true}, {Runtime: "kvm", Demo: true}, {Runtime: "lxc", Demo: true}, {Runtime: "lxc"}} {
		c.Root, c.Key = t.TempDir(), testKey
		s, err := NewServer(c)
		if err != nil {
			t.Fatal(err)
		}
		defer s.cancelJobs()
		for _, method := range []string{"GET", "POST"} {
			if rec := runRequest(t, s, method, "/api/v1/lxc/review", "", testKey); rec.Code != 409 {
				t.Fatal("review outside FPK")
			}
		}
	}
	f := &fixtureReview{reason: lxcreview.Absent}
	s := reviewServer(t, f)
	check := reviewRequest(s, "GET", "", nil)
	if check.Code != 200 || !strings.Contains(check.Body.String(), `"available":false`) {
		t.Fatal("missing review must be off")
	}
	raw, _ := offlinerequest.Proposal(fixtureTicket, offlinerequest.Start)
	if rec := reviewRequest(s, "POST", string(raw), nil); rec.Code != 409 {
		t.Fatal("submitted without trusted rendezvous")
	}
	f.reason = lxcreview.Candidate
	if rec := reviewRequest(s, "GET", "", func(r *http.Request) { r.URL.Path = "/app/fnos-router/api/v1/instances" }); rec.Code != 200 ||
		!strings.Contains(rec.Body.String(), `"reviewProtocol":"local-once/v1"`) || !strings.Contains(rec.Body.String(), `"instanceControl":"unavailable"`) {
		t.Fatal("single review is not direct control")
	}
}

func TestReviewGateBeforeCommunication(t *testing.T) {
	f := &fixtureReview{reason: lxcreview.Candidate}
	s := reviewServer(t, f)
	raw, _ := offlinerequest.Proposal(fixtureTicket, offlinerequest.Start)
	valid := string(raw)
	for _, tc := range []struct {
		method, body string
		change       func(*http.Request)
		code         int
	}{
		{"GET", "", func(r *http.Request) { r.Header.Del("Authorization") }, 401},
		{"POST", valid, func(r *http.Request) { r.Header.Del("X-Trim-Isadmin") }, 403},
		{"POST", valid, func(r *http.Request) { r.Header.Add("X-Trim-Isadmin", "true") }, 403},
		{"POST", valid, func(r *http.Request) { r.Header.Add("Authorization", "Bearer "+testKey) }, 401},
		{"POST", valid, func(r *http.Request) { r.URL.RawQuery = "id=other" }, 400},
		{"POST", valid, func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") }, 415},
		{"POST", valid, func(r *http.Request) { r.Header.Set("Content-Encoding", "gzip") }, 400},
		{"GET", "x", nil, 400},
		{"POST", strings.Repeat("x", 129), nil, 413},
		{"POST", strings.Repeat("x", 129), func(r *http.Request) { r.ContentLength = -1 }, 400},
		{"POST", valid + "\n", nil, 400},
		{"POST", strings.Replace(valid, "start", "force", 1), nil, 400},
		{"POST", valid[:len(valid)-1] + `,"id":"other"}`, nil, 400},
		{"POST", valid[:len(valid)-1] + `,"action":"start"}`, nil, 400},
	} {
		rec := reviewRequest(s, tc.method, tc.body, tc.change)
		if rec.Code != tc.code || rec.Header().Get("Cache-Control") != "no-store" || strings.Contains(rec.Body.String(), fixtureTicket) {
			t.Fatalf("wrong rejection: %d, want %d", rec.Code, tc.code)
		}
	}
	if f.checks != 0 {
		t.Fatal("consulted protected endpoint before request validation")
	}
}

func TestReviewReceiptsOnlyAfterBoundReadback(t *testing.T) {
	for _, tc := range []struct {
		a     offlinerequest.Action
		state string
		alter string
		code  int
	}{
		{"status", "running", "", 200}, {"status", "stopped", "", 200}, {"start", "running", "", 200}, {"stop", "stopped", "", 200}, {"create", "stopped", "", 200},
		{"create", "running", "", 502}, {"start", "stopped", "", 502}, {"stop", "running", "", 502},
		{"status", "unknown", "", 502}, {"status", "running", "lost", 502}, {"stop", "stopped", "wrong-action", 502}, {"start", "running", "old", 502},
	} {
		raw, _ := offlinerequest.Proposal(fixtureTicket, tc.a)
		calls := 0
		f := &fixtureReview{reason: lxcreview.Candidate, send: func(ctx context.Context, p []byte) (lxcreview.Receipt, error) {
			calls++
			if !bytes.Equal(raw, p) {
				t.Fatal("request modified")
			}
			if _, ok := ctx.Deadline(); !ok {
				t.Fatal("unbounded review")
			}
			r := lxcreview.Receipt{Action: tc.a, State: tc.state, ObservedAtMS: time.Now().UnixMilli()}
			switch tc.alter {
			case "lost":
				return r, errors.New("private fixture error")
			case "wrong-action":
				r.Action = "status"
			case "old":
				r.ObservedAtMS -= 30000
			}
			return r, nil
		}}
		s := reviewServer(t, f)
		rec := reviewRequest(s, "POST", string(raw), nil)
		if rec.Code != tc.code || calls != 1 || strings.Contains(rec.Body.String(), "private") || strings.Contains(rec.Body.String(), fixtureTicket) {
			t.Fatalf("incorrect %s %s %s response %d", tc.a, tc.state, tc.alter, rec.Code)
		}
		if tc.code == 200 {
			var got struct {
				Source string
				lxcreview.Receipt
			}
			if json.Unmarshal(rec.Body.Bytes(), &got) != nil || got.Source != "local-terminal" || got.Action != tc.a || got.State != tc.state {
				t.Fatal("receipt mismatch")
			}
		} else if !strings.Contains(rec.Body.String(), "未确认") {
			t.Fatal("missing unknown outcome warning")
		}
		if again := reviewRequest(s, "POST", string(raw), nil); again.Code != 429 || calls != 1 {
			t.Fatal("rapid repeat forwarded")
		}
	}
}

func TestReviewConcurrentSubmitAndCancellation(t *testing.T) {
	begun := make(chan struct{})
	f := &fixtureReview{reason: lxcreview.Candidate, send: func(ctx context.Context, _ []byte) (lxcreview.Receipt, error) {
		close(begun)
		<-ctx.Done()
		return lxcreview.Receipt{}, ctx.Err()
	}}
	s := reviewServer(t, f)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	raw, _ := offlinerequest.Proposal(fixtureTicket, offlinerequest.Status)
	done := make(chan int, 1)
	go func() {
		done <- reviewRequest(s, "POST", string(raw), func(r *http.Request) { *r = *r.WithContext(ctx) }).Code
	}()
	select {
	case <-begun:
	case <-ctx.Done():
		t.Fatal("review did not start")
	}
	if rec := reviewRequest(s, "GET", "", nil); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"reason":"busy"`) {
		t.Fatal("expected busy")
	}
	if rec := reviewRequest(s, "POST", string(raw), nil); rec.Code != 429 {
		t.Fatal("concurrent submission")
	}
	cancel()
	if <-done != 502 {
		t.Fatal("lost request was not marked unknown")
	}
}

func TestReviewRequiresNonRootPackageAccount(t *testing.T) {
	if !packageAccount(123, 123, 321, 321) {
		t.Fatal("expected dedicated package account")
	}
	for _, ids := range [][4]int{{0, 0, 0, 0}, {0, 1, 2, 2}, {1, 1, 0, 0}, {1, 1, 2, 0}, {13, 12, 45, 45}, {13, 13, 44, 45}} {
		if packageAccount(ids[0], ids[1], ids[2], ids[3]) {
			t.Fatal("root or switched process accepted")
		}
	}
}
