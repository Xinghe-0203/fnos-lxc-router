package incuslocal

import (
	"bufio"
	"context"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestFixedSocketTransport(t *testing.T) {
	if !trustedCredentials(&syscall.Ucred{Pid: 1}) || trustedCredentials(nil) ||
		trustedCredentials(&syscall.Ucred{Uid: 1000, Pid: 42}) || trustedCredentials(&syscall.Ucred{}) {
		t.Fatal("credential checks are not fail-closed")
	}
	tr := New().transport.(*http.Transport)
	if tr.Proxy != nil || tr.DialContext == nil || !tr.DisableKeepAlives || !tr.DisableCompression || tr.MaxResponseHeaderBytes != 32768 {
		t.Fatal("unsafe transport configuration")
	}
	for _, tc := range []struct {
		mode         fs.FileMode
		uid          uint32
		socket, want bool
	}{
		{fs.ModeSocket | 0660, 0, true, true}, {fs.ModeSocket | 0600, 0, true, true}, {fs.ModeSocket | 0666, 0, true, false},
		{fs.ModeSocket | 0600, 1000, true, false}, {fs.ModeSymlink | 0777, 0, true, false}, {0600, 0, true, false},
		{fs.ModeDir | 0755, 0, false, true}, {fs.ModeDir | 0775, 0, false, false}, {fs.ModeDir | 0755, 1000, false, false},
		{fs.ModeSymlink | 0755, 0, false, false}, {fs.ModeDir | 0755, 0, true, false}, {0644, 0, false, false},
	} {
		if got := trustedNode(tc.mode, tc.uid, tc.socket); got != tc.want {
			t.Fatalf("trustedNode(%s, %d,%t)=%t", tc.mode, tc.uid, tc.socket, got)
		}
	}
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	if trustedPeer(left) {
		t.Fatal("non-Unix peer accepted")
	}
}

func TestReadFailuresNeverAuthorizeCreation(t *testing.T) {
	for _, tc := range []struct {
		name         string
		makeResponse func() *http.Response
	}{
		{"compressed", func() *http.Response { resp := missing(); resp.Header.Set("Content-Encoding", "gzip"); return resp }},
		{"decompressed", func() *http.Response { resp := missing(); resp.Uncompressed = true; return resp }},
		{"redirect", func() *http.Response {
			resp := missing()
			resp.StatusCode = 307
			resp.Header.Set("Location", "https://invalid.example")
			return resp
		}},
		{"oversized-header-length", func() *http.Response { resp := missing(); resp.ContentLength = maxBody + 1; return resp }},
		{"oversized-body", func() *http.Response {
			resp := missing()
			resp.Body = io.NopCloser(strings.NewReader(strings.Repeat(" ", maxBody+1)))
			return resp
		}},
		{"plain-404", func() *http.Response {
			resp := missing()
			resp.Body = io.NopCloser(strings.NewReader("Not Found"))
			return resp
		}},
		{"wrong-error-code", func() *http.Response { return response(404, object{"type": "error", "error_code": 403}) }},
		{"not-json-object", func() *http.Response {
			return response(200, object{"type": "sync", "status_code": 200, "metadata": []string{}})
		}},
		{"invalid-json-type", func() *http.Response {
			return response(200, object{"type": "async", "status_code": 100, "metadata": object{}})
		}},
		{"denied", func() *http.Response {
			return response(403, object{"type": "error", "error_code": 403, "error": "internal details"})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, d := setup(t, false)
			c.transport = roundTrip(func(req *http.Request) (*http.Response, error) {
				if strings.Contains(req.URL.Path, "/volumes/") {
					return tc.makeResponse(), nil
				}
				return d.serve(req)
			})
			_, err := c.CreateOffline(t.Context(), reservation())
			if err == nil || errors.Is(err, ErrUncertain) || len(d.changes) != 0 || strings.Contains(err.Error(), "internal") {
				t.Fatalf("unsafe success, false uncertainty, or leaked response: %v", err)
			}
		})
	}
}

func TestUncertainOperationsAreQuarantined(t *testing.T) {
	for _, fault := range []string{
		"lost-submit", "lost-wait", "lost-readback", "redirect", "bad-location", "foreign-operation", "bad-operation-path",
		"wrong-class", "wrong-target", "wrong-wait-id", "wait-error", "failed-operation", "invalid-wait-code", "never-finished",
		"changed-owner", "not-stopped", "server-error", "cancel-after-submit",
	} {
		t.Run(fault, func(t *testing.T) {
			c, d := setup(t, false)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			d.hook = func(path string, m object) {
				switch path {
				case "/1.0/instances":
					switch fault {
					case "wrong-class":
						m["class"] = "websocket"
					case "wrong-target":
						m["resources"] = object{"instances": []string{"/1.0/instances/another?project=default"}}
					case "foreign-operation":
						m["id"] = "../../instances"
					}
				case opPath + "/wait":
					switch fault {
					case "wrong-wait-id":
						m["id"] = testUUID
					case "wait-error":
						m["status_code"] = 200
						m["err"] = "internal: do not echo"
					case "failed-operation":
						m["status_code"] = 400
						m["err"] = "internal: do not echo"
					case "invalid-wait-code":
						m["status_code"] = 555
					case "never-finished":
						m["status_code"] = 103
					}
				case "/1.0/instances/" + reservation().Name():
					if fault == "changed-owner" {
						m["config"].(map[string]string)[ownerKey] = "changed"
					}
				}
			}
			c.transport = roundTrip(func(req *http.Request) (*http.Response, error) {
				if err := req.Context().Err(); err != nil {
					return nil, err
				}
				if fault == "lost-wait" && req.URL.Path == opPath+"/wait" || fault == "lost-readback" && d.exists && req.URL.Path == "/1.0" {
					return nil, errors.New("internal: do not echo")
				}
				resp, err := d.serve(req)
				if req.Method == "POST" {
					switch fault {
					case "lost-submit":
						return nil, errors.New("internal: do not echo")
					case "server-error":
						return response(500, object{"type": "error", "error_code": 500, "error": "internal: do not echo"}), nil
					case "redirect":
						resp.StatusCode = 307
					case "bad-location":
						resp.Header.Set("Location", "https://invalid.example")
					case "bad-operation-path":
						bad := response(202, object{"type": "async", "status_code": 100, "operation": opPath + "?project=default", "metadata": d.operation()})
						bad.Header.Set("Location", opPath+"?project=default")
						return bad, nil
					case "not-stopped":
						d.running = true
					case "cancel-after-submit":
						cancel()
					}
				}
				return resp, err
			})
			_, err := c.CreateOffline(ctx, reservation())
			if !errors.Is(err, ErrUncertain) || strings.Contains(err.Error(), "internal") || !slices.Equal(d.changes, []string{"create"}) {
				t.Fatalf("unsafe result or duplicate submission: %v mutations=%v", err, d.changes)
			}
			if fault == "cancel-after-submit" && !errors.Is(err, context.Canceled) {
				t.Fatalf("lost cancellation: %v", err)
			}
			if fault == "never-finished" && d.waits != 20 {
				t.Fatalf("wait loop was not bounded: %d", d.waits)
			}
			// Remove the fault and prove a read-back cannot authorize a retry.
			c.transport = roundTrip(d.serve)
			d.hook = nil
			if _, err := c.Inspect(t.Context(), reservation()); err != nil {
				t.Fatal("read-only reconciliation blocked", err)
			}
			before := d.requests
			if _, err := c.CreateOffline(t.Context(), reservation()); !errors.Is(err, ErrUncertain) {
				t.Fatal("create was retried", err)
			}
			if _, err := c.StartOffline(t.Context(), bound()); !errors.Is(err, ErrUncertain) {
				t.Fatal("start after ambiguity", err)
			}
			if _, err := c.Stop(t.Context(), bound()); !errors.Is(err, ErrUncertain) {
				t.Fatal("stop after ambiguity", err)
			}
			if d.requests != before {
				t.Fatal("quarantine contacted provider")
			}
		})
	}
}

func TestRefusalAndCollisionDuringMutation(t *testing.T) {
	for code, want := range map[int]error{400: ErrRejected, 403: ErrRejected, 409: ErrConflict, 404: ErrNotFound} {
		c, d := setup(t, false)
		submits := 0
		c.transport = roundTrip(func(req *http.Request) (*http.Response, error) {
			if req.Method == "POST" {
				submits++
				return response(code, object{"type": "error", "error_code": code, "error": "private provider details"}), nil
			}
			return d.serve(req)
		})
		_, err := c.CreateOffline(t.Context(), reservation())
		if !errors.Is(err, want) || errors.Is(err, ErrUncertain) || submits != 1 || strings.Contains(err.Error(), "private") {
			t.Fatalf("status %d: %v submits=%d", code, err, submits)
		}
	}
}

func TestNoAutomaticRollbackOnUnknownStart(t *testing.T) {
	c, d := setup(t, true)
	c.transport = roundTrip(func(req *http.Request) (*http.Response, error) {
		resp, err := d.serve(req)
		if req.Method == "PUT" {
			return nil, io.ErrUnexpectedEOF
		}
		return resp, err
	})
	if _, err := c.StartOffline(t.Context(), bound()); !errors.Is(err, ErrUncertain) || !slices.Equal(d.changes, []string{"start"}) {
		t.Fatalf("uncertain start compensated or repeated: %v, %v", err, d.changes)
	}
}

func TestConcurrentInvocationsAreRejected(t *testing.T) {
	c, d := setup(t, true)
	blocked, release := make(chan struct{}), make(chan struct{})
	c.transport = roundTrip(func(req *http.Request) (*http.Response, error) {
		if req.URL.Path == "/1.0" && d.requests == 0 {
			close(blocked)
			<-release
		}
		return d.serve(req)
	})
	done := make(chan error, 1)
	go func() { _, err := c.StartOffline(t.Context(), bound()); done <- err }()
	<-blocked
	_, err := c.StartOffline(t.Context(), bound())
	close(release)
	if !errors.Is(err, ErrBusy) || <-done != nil || !slices.Equal(d.changes, []string{"start"}) {
		t.Fatalf("overlapping actions: %v %v", err, d.changes)
	}
}

func TestActualHTTPTransportDoesNotReplayDisconnectedMutation(t *testing.T) {
	// Exercise the stdlib transport over an in-memory pipe, not a local or
	// remote socket. The peer receives the complete PUT and closes abruptly.
	c := New()
	tr := c.transport.(*http.Transport)
	var connects atomic.Int32
	received := make(chan error, 2)
	tr.DialContext = func(context.Context, string, string) (net.Conn, error) {
		connects.Add(1)
		client, peer := net.Pipe()
		go func() {
			defer peer.Close()
			peer.SetDeadline(time.Now().Add(3 * time.Second))
			req, err := http.ReadRequest(bufio.NewReader(peer))
			if err == nil {
				_, err = io.Copy(io.Discard, req.Body)
				req.Body.Close()
				if req.Method != "PUT" {
					err = errors.New("not a PUT")
				}
			}
			received <- err
		}()
		return client, nil
	}
	err := c.change(t.Context(), bound(), "start")
	if !errors.Is(err, ErrUncertain) || connects.Load() != 1 || <-received != nil {
		t.Fatalf("unexpected resend or response: %v (%d connections)", err, connects.Load())
	}
}
