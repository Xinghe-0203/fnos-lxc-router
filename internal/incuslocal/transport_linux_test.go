package incuslocal

import (
	"bufio"
	"context"
	"errors"
	"fmt"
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
		{"nil-response", func() *http.Response { return nil }},
		{"nil-body", func() *http.Response { return &http.Response{StatusCode: 404} }},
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
		"changed-owner", "not-stopped", "server-error", "cancel-after-submit", "eof-submit", "cut-submit", "submit-timeout",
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
					case "eof-submit":
						return nil, io.EOF
					case "cut-submit":
						resp.Body.Close()
						resp.Body = cutBody{}
					case "submit-timeout":
						return nil, context.DeadlineExceeded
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

// Incus 6.0.4 commits HTTP 200 before waiting, then renders SmartError
// when the wait window expires. This is not the operation's final state.
func legacyWaitExpired() *http.Response {
	return response(200, object{"type": "error", "status": "", "status_code": 0, "operation": "",
		"error_code": 500, "error": "context deadline exceeded", "metadata": nil})
}

func checkOperationRead(t *testing.T, req *http.Request) {
	t.Helper()
	want := "http://unix.socket" + opPath + "?project=fnos-router"
	if req.Method != http.MethodGet || req.URL.String() != want || req.GetBody != nil || req.Body != http.NoBody {
		t.Fatalf("unsafe operation lookup %s %s", req.Method, req.URL)
	}
}

func TestLegacyWaitDeadlineVerifiesSameOperation(t *testing.T) {
	for _, action := range []string{"create", "start", "stop"} {
		t.Run(action, func(t *testing.T) {
			c, d := setup(t, action != "create")
			d.running = action == "stop"
			reads, waits := 0, 0
			c.transport = roundTrip(func(req *http.Request) (*http.Response, error) {
				switch req.URL.Path {
				case opPath + "/wait":
					if req.Method != "GET" || req.URL.RawQuery != "project=fnos-router&timeout=6" {
						t.Fatal("wrong wait endpoint")
					}
					waits++
					return legacyWaitExpired(), nil
				case opPath:
					checkOperationRead(t, req)
					reads++
					m := d.operation()
					// First independent look-up is still running. A second
					// bounded wait may expire before the final read-back.
					if reads == 2 {
						m["status_code"] = 200
					}
					return response(200, object{"type": "sync", "status_code": 200, "metadata": m}), nil
				}
				return d.serve(req)
			})
			var st Status
			var err error
			want := "stopped"
			switch action {
			case "create":
				st, err = c.CreateOffline(t.Context(), reservation())
			case "start":
				st, err = c.StartOffline(t.Context(), bound())
				want = "running"
			case "stop":
				st, err = c.Stop(t.Context(), bound())
			}
			if err != nil || st.State != want || st.UUID != testUUID || reads != 2 || waits != 2 || !slices.Equal(d.changes, []string{action}) {
				t.Fatalf("%s: %v status=%+v reads=%d waits=%d mutations=%v", action, err, st, reads, waits, d.changes)
			}
		})
	}
}

func TestWaitLookupCannotClearAmbiguity(t *testing.T) {
	for _, fault := range []string{"missing", "denied", "disconnected", "wrong-id", "wrong-project", "wrong-class", "failed", "pending", "changed-owner", "wrong-state", "cancel"} {
		t.Run(fault, func(t *testing.T) {
			c, d := setup(t, true)
			d.running = true
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			reads := 0
			c.transport = roundTrip(func(req *http.Request) (*http.Response, error) {
				switch req.URL.Path {
				case opPath + "/wait":
					if fault == "cancel" {
						cancel()
					}
					return legacyWaitExpired(), nil
				case opPath:
					checkOperationRead(t, req)
					reads++
					m := d.operation()
					m["status_code"] = 200
					switch fault {
					case "missing":
						return missing(), nil
					case "denied":
						return response(403, object{"type": "error", "error_code": 403, "error": "private"}), nil
					case "disconnected":
						return nil, io.ErrUnexpectedEOF
					case "wrong-id":
						m["id"] = testUUID
					case "wrong-project":
						m["resources"] = object{"instances": []string{"/1.0/instances/" + bound().Name() + "?project=default"}}
					case "wrong-class":
						m["class"] = "websocket"
					case "failed":
						m["status_code"] = 400
						m["err"] = "private"
					case "pending":
						m["status_code"] = 105
					case "changed-owner":
						d.hook = func(path string, v object) {
							if path == "/1.0/instances/"+bound().Name() {
								v["config"].(map[string]string)[ownerKey] = "foreign"
							}
						}
					case "wrong-state":
						d.running = true
					}
					return response(200, object{"type": "sync", "status_code": 200, "metadata": m}), nil
				}
				return d.serve(req)
			})
			wantReads := 1
			if fault == "pending" {
				wantReads = 20
			}
			if fault == "cancel" {
				wantReads = 0
			}
			_, err := c.Stop(ctx, bound())
			if !errors.Is(err, ErrUncertain) || reads != wantReads || strings.Contains(err.Error(), "private") || !slices.Equal(d.changes, []string{"stop"}) {
				t.Fatalf("err=%v reads=%d mutations=%v", err, reads, d.changes)
			}
			c.transport = roundTrip(d.serve)
			before := d.requests
			if _, err := c.Stop(t.Context(), bound()); !errors.Is(err, ErrUncertain) || d.requests != before {
				t.Fatal("retried quarantined stop")
			}
		})
	}
}

func TestOnlyCanonicalWaitDeadlineEnablesLookup(t *testing.T) {
	for _, fault := range []string{"other-text", "actual-500", "denied", "non-null", "foreign-location", "wrong-code", "redirect", "submit", "location", "status"} {
		t.Run(fault, func(t *testing.T) {
			c, d := setup(t, true)
			d.running = true
			c.transport = roundTrip(func(req *http.Request) (*http.Response, error) {
				if req.URL.Path == opPath {
					t.Fatal("unrecognized error triggered operation lookup")
				}
				if req.Method == "PUT" && fault == "submit" {
					if _, err := d.serve(req); err != nil {
						t.Fatal(err)
					}
					return legacyWaitExpired(), nil
				}
				if req.URL.Path == opPath+"/wait" {
					e := object{"type": "error", "status_code": 0, "error_code": 500, "error": "context deadline exceeded", "metadata": nil}
					code := 200
					switch fault {
					case "other-text":
						e["error"] = "private response"
					case "actual-500":
						code = 500
					case "denied":
						e["error_code"] = 403
					case "non-null":
						e["metadata"] = d.operation()
					case "foreign-location":
						e["operation"] = opPath
					case "wrong-code":
						e["status_code"] = 200
					case "redirect":
						code = 307
					case "status":
						e["status"] = "Success"
					case "location":
						x := legacyWaitExpired()
						x.Header.Set("Location", opPath)
						return x, nil
					}
					return response(code, e), nil
				}
				return d.serve(req)
			})
			_, err := c.Stop(t.Context(), bound())
			if !errors.Is(err, ErrUncertain) || !slices.Equal(d.changes, []string{"stop"}) || strings.Contains(err.Error(), "private") {
				t.Fatalf("err=%v mutations=%v", err, d.changes)
			}
		})
	}
}

type cutBody struct{}

func (cutBody) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }
func (cutBody) Close() error             { return nil }

func TestInterruptedGETHasOneReadOnlyRecovery(t *testing.T) {
	for _, where := range []string{"wait-eof", "wait-body", "wait-reset", "wait-deadline", "confirmation", "inspection", "repeated", "denied-body", "cancelled"} {
		t.Run(where, func(t *testing.T) {
			c, d := setup(t, true)
			d.running = true
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			outer, _ := ctx.Deadline()
			var window time.Time
			waits, reads, observations := 0, 0, 0
			c.transport = roundTrip(func(req *http.Request) (*http.Response, error) {
				deadline, ok := req.Context().Deadline()
				if !ok || deadline.After(outer) {
					t.Fatal("deadline escaped caller scope")
				}
				switch req.URL.Path {
				case opPath + "/wait":
					window = deadline
					waits++
					switch where {
					case "wait-eof":
						return nil, io.EOF
					case "wait-reset":
						return nil, syscall.ECONNRESET
					case "wait-deadline":
						return nil, context.DeadlineExceeded
					case "cancelled":
						cancel()
						return nil, io.EOF
					case "wait-body", "denied-body":
						s := 200
						if where == "denied-body" {
							s = 403
						}
						return &http.Response{StatusCode: s, Header: http.Header{}, Body: cutBody{}}, nil
					}
				case opPath:
					checkOperationRead(t, req)
					if !deadline.Equal(window) {
						t.Fatal("operation status lookup extended the wait deadline")
					}
					reads++
					m := d.operation()
					m["status_code"] = 200
					return response(200, object{"type": "sync", "status_code": 200, "metadata": m}), nil
				case "/1.0/instances/" + bound().Name():
					if where == "inspection" || ((where == "confirmation" || where == "repeated") && len(d.changes) == 1) {
						observations++
						if observations == 1 {
							window = deadline
						} else if !deadline.Equal(window) {
							t.Fatal("re-reading extended the observation deadline")
						}
						if observations == 1 || where == "repeated" {
							return nil, io.EOF
						}
					}
				}
				return d.serve(req)
			})
			if where == "inspection" {
				st, err := c.Inspect(ctx, bound())
				if err != nil || st.State != "running" || observations != 2 || len(d.changes) != 0 {
					t.Fatalf("inspection error=%v observations=%d", err, observations)
				}
				return
			}
			st, err := c.Stop(ctx, bound())
			if !slices.Equal(d.changes, []string{"stop"}) {
				t.Fatalf("unsafe mutation count: %v", d.changes)
			}
			switch where {
			case "denied-body", "cancelled":
				if !errors.Is(err, ErrUncertain) || waits != 1 || reads != 0 {
					t.Fatalf("unexpected read after refusal/cancellation: %v", err)
				}
				if where == "cancelled" && !errors.Is(err, context.Canceled) {
					t.Fatal("lost cancellation")
				}
			case "repeated":
				if !errors.Is(err, ErrUncertain) || observations != 2 {
					t.Fatalf("unbounded or false recovery: %v reads=%d", err, observations)
				}
			case "confirmation":
				if err != nil || st.State != "stopped" || observations != 2 || reads != 0 {
					t.Fatalf("unexpected confirmation: %+v %v", st, err)
				}
			default:
				if err != nil || st.State != "stopped" || reads != 1 || waits != 1 {
					t.Fatalf("unexpected wait recovery: %+v %v reads=%d waits=%d", st, err, reads, waits)
				}
			}
		})
	}
}

// Reproduce the v6.0.4 wire format with an in-memory HTTP peer. The wait
// responds with flushed 200 headers before the timeout error body arrives.
// The only subsequent request allowed here is the verified operation's GET.
func TestLegacyWaitAfterFlushedHTTPHeaders(t *testing.T) {
	c := New()
	transport := c.transport.(*http.Transport)
	report := make(chan error, 2)
	var calls atomic.Int32
	transport.DialContext = func(context.Context, string, string) (net.Conn, error) {
		n := calls.Add(1)
		if n > 2 {
			return nil, errors.New("unexpected additional read")
		}
		client, peer := net.Pipe()
		go func() {
			defer peer.Close()
			peer.SetDeadline(time.Now().Add(3 * time.Second))
			req, err := http.ReadRequest(bufio.NewReader(peer))
			if err != nil {
				report <- err
				return
			}
			defer req.Body.Close()
			target := opPath + "/wait?project=fnos-router&timeout=6"
			body := `{"type":"error","status":"","status_code":0,"operation":"","error_code":500,"error":"context deadline exceeded","metadata":null}` + "\n\n"
			if n == 2 {
				target = opPath + "?project=fnos-router"
				body = fmt.Sprintf(`{"type":"sync","status_code":200,"metadata":{"class":"task","id":"%s","status_code":200,"resources":{"instances":["/1.0/instances/%s?project=fnos-router"]}}}`, opUUID, bound().Name())
			}
			if req.Method != "GET" || req.RequestURI != target || req.Host != "unix.socket" {
				report <- fmt.Errorf("wrong request %s %s", req.Method, req.RequestURI)
				return
			}
			_, err = io.WriteString(peer, "HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n")
			if err == nil {
				_, err = fmt.Fprintf(peer, "%x\r\n%s\r\n0\r\n\r\n", len(body), body)
			}
			report <- err
		}()
		return client, nil
	}
	var result operation
	if err := c.read(t.Context(), "/operations/"+opUUID+"/wait", &result); err != nil || result.ID != opUUID || !result.matches(bound()) || result.Code != 200 || calls.Load() != 2 {
		t.Fatalf("failed status confirmation: %v, reads=%d", err, calls.Load())
	}
	for range 2 {
		if err := <-report; err != nil {
			t.Fatal(err)
		}
	}
}
