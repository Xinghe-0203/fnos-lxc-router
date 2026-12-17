package incuslocal

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"strings"
	"syscall"
	"time"
)

const (
	socketPath    = "/var/lib/incus/unix.socket"
	maxBody       = 1 << 20
	requestBudget = 12 * time.Second
)

// A reason to attempt one more GET, never a successful operation result.
// Provider text and raw transport errors are not surfaced to the caller.
var errReadInterrupted = errors.New("只读查询未完成")

func trustedNode(mode fs.FileMode, uid uint32, socket bool) bool {
	if socket {
		return uid == 0 && mode.Type() == fs.ModeSocket && mode.Perm()&0002 == 0
	}
	return uid == 0 && mode.IsDir() && mode.Perm()&0022 == 0
}

func trustedCredentials(peer *syscall.Ucred) bool {
	return peer != nil && peer.Uid == 0 && peer.Pid > 0
}

func trustedPeer(conn net.Conn) bool {
	sock, ok := conn.(*net.UnixConn)
	if !ok {
		return false
	}
	raw, err := sock.SyscallConn()
	if err != nil {
		return false
	}
	var trusted bool
	err = raw.Control(func(fd uintptr) {
		peer, err := syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
		trusted = err == nil && trustedCredentials(peer)
	})
	return err == nil && trusted
}

func dialLocal(ctx context.Context, _, _ string) (net.Conn, error) {
	for _, path := range []string{"/var", "/var/lib", "/var/lib/incus", socketPath} {
		info, err := os.Lstat(path)
		if err != nil {
			return nil, ErrUnavailable
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || !trustedNode(info.Mode(), stat.Uid, path == socketPath) {
			return nil, ErrUnavailable
		}
	}
	d := net.Dialer{Timeout: 3 * time.Second}
	conn, err := d.DialContext(ctx, "unix", socketPath)
	if err != nil {
		return nil, ErrUnavailable
	}
	if !trustedPeer(conn) {
		conn.Close()
		return nil, ErrUnavailable
	}
	return conn, nil
}

type envelope struct {
	Type      string          `json:"type"`
	Status    string          `json:"status"`
	Code      int             `json:"status_code"`
	ErrorCode int             `json:"error_code"`
	Error     string          `json:"error"`
	Operation string          `json:"operation"`
	Metadata  json.RawMessage `json:"metadata"`
	location  string
}

func operationWait(path string) bool {
	id, ok := strings.CutPrefix(path, "/operations/")
	if !ok {
		return false
	}
	id, ok = strings.CutSuffix(id, "/wait")
	return ok && uuidV4.MatchString(id)
}

func transferError(ctx context.Context, canRead bool, err error) error {
	if ctx.Err() != nil {
		return errors.Join(ErrUnavailable, ctx.Err())
	}
	if canRead && (errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, context.DeadlineExceeded)) {
		return errors.Join(ErrUnavailable, errReadInterrupted)
	}
	return ErrUnavailable
}

// RoundTrip directly, with no redirect following, proxy, compression, reused
// connection or replayable body. Paths are constructed from validated fields;
// a provider-supplied operation URL is never dialed or used as a request path.
func (c *Client) exchange(ctx context.Context, method, path string, input any) (envelope, error) {
	return c.exchangeLocal(ctx, Project, method, path, input)
}

// Only the existing offline project may submit operations. The detached
// lab is a separate read-only scope and cannot send bodies or wait on jobs.
func (c *Client) exchangeLocal(ctx context.Context, project, method, path string, input any) (envelope, error) {
	if project != Project && (project != labProject || method != http.MethodGet || input != nil || !labReadPath(path)) {
		return envelope{}, ErrPolicy
	}
	if err := ctx.Err(); err != nil {
		return envelope{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, requestBudget)
	defer cancel()
	var data []byte
	if input != nil {
		var err error
		data, err = json.Marshal(input)
		if err != nil {
			return envelope{}, ErrRecord
		}
	}

	target := "http://unix.socket/1.0" + path + "?project=" + project
	wait := method == http.MethodGet && operationWait(path)
	if wait {
		target += "&timeout=6"
	}
	req, err := http.NewRequestWithContext(ctx, method, target, bytes.NewReader(data))
	if err != nil {
		return envelope{}, ErrRecord
	}
	req.GetBody = nil
	if input != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")

	resp, err := c.transport.RoundTrip(req)
	if err != nil {
		if resp != nil && resp.Body != nil {
			resp.Body.Close()
		}
		return envelope{}, transferError(ctx, method == http.MethodGet && resp == nil, err)
	}
	if resp == nil || resp.Body == nil {
		return envelope{}, ErrUnavailable
	}
	defer resp.Body.Close()
	if resp.ContentLength > maxBody || resp.Header.Get("Content-Encoding") != "" || resp.Uncompressed {
		return envelope{}, ErrUnavailable
	}
	data, err = io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	var env envelope
	if len(data) > maxBody {
		return envelope{}, ErrUnavailable
	}
	if err != nil {
		return envelope{}, transferError(ctx, method == http.MethodGet && resp.StatusCode == http.StatusOK &&
			len(resp.Header.Values("Location")) == 0, err)
	}
	if project == labProject && (len(resp.Header.Values("Location")) > 0 || !unambiguousLabJSON(data)) {
		return envelope{}, ErrUnavailable
	}
	if json.Unmarshal(data, &env) != nil {
		return envelope{}, errors.Join(ErrUnavailable, ctx.Err())
	}
	// Incus 6.0.4 flushes HTTP 200 before op.Wait and renders SmartError
	// on deadline. Only this exact wait envelope warrants a fresh status
	// lookup; neither the error text nor an elapsed timeout means success.
	if wait && resp.StatusCode == http.StatusOK && len(resp.Header.Values("Location")) == 0 &&
		env.Type == "error" && env.Code == 0 && env.Status == "" && env.Operation == "" &&
		env.ErrorCode == http.StatusInternalServerError && env.Error == context.DeadlineExceeded.Error() &&
		string(env.Metadata) == "null" {
		return envelope{}, errors.Join(ErrUnavailable, errReadInterrupted)
	}
	if env.Type == "error" && env.ErrorCode == resp.StatusCode {
		switch resp.StatusCode {
		case http.StatusNotFound:
			return envelope{}, ErrNotFound
		case http.StatusConflict:
			return envelope{}, ErrConflict
		case http.StatusBadRequest, http.StatusForbidden, http.StatusUnauthorized:
			return envelope{}, ErrRejected
		}
	}
	if env.ErrorCode != 0 || env.Error != "" || len(env.Metadata) == 0 || env.Metadata[0] != '{' {
		return envelope{}, ErrUnavailable
	}
	if method == http.MethodGet {
		if resp.StatusCode != http.StatusOK || env.Type != "sync" || env.Code != 200 || env.Operation != "" {
			return envelope{}, ErrUnavailable
		}
	} else {
		if resp.StatusCode != http.StatusAccepted || env.Type != "async" || env.Code != 100 ||
			len(resp.Header.Values("Location")) != 1 {
			return envelope{}, ErrUnavailable
		}
		env.location = resp.Header.Get("Location")
	}
	return env, nil
}

func (c *Client) read(ctx context.Context, path string, dst any) error {
	// Both attempts share the original deadline. Only a fixed local GET can
	// recover. An interrupted wait reads the same verified operation directly
	// rather than opening another wait window or repeating its mutation.
	ctx, cancel := context.WithTimeout(ctx, requestBudget)
	defer cancel()
	env, err := c.exchange(ctx, http.MethodGet, path, nil)
	if errors.Is(err, errReadInterrupted) && ctx.Err() == nil {
		if operationWait(path) {
			path = strings.TrimSuffix(path, "/wait")
		}
		env, err = c.exchange(ctx, http.MethodGet, path, nil)
	}
	if ctx.Err() != nil {
		return errors.Join(ErrUnavailable, ctx.Err())
	}
	if err != nil {
		return err
	}
	if json.Unmarshal(env.Metadata, dst) != nil {
		return ErrUnavailable
	}
	return nil
}

type operation struct {
	ID        string              `json:"id"`
	Class     string              `json:"class"`
	Code      int                 `json:"status_code"`
	Resources map[string][]string `json:"resources"`
	Err       string              `json:"err"`
}

func (op operation) matches(r Record) bool {
	targets := op.Resources["instances"]
	return uuidV4.MatchString(op.ID) && op.Class == "task" && len(op.Resources) == 1 && len(targets) == 1 &&
		targets[0] == "/1.0/instances/"+r.Name()+"?project="+Project
}

// mutate submits a single action. Only fixed read-only operation endpoints
// are polled. Incus can still finish after the caller loses contact.
func (c *Client) mutate(ctx context.Context, method, path string, input any, r Record) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	env, err := c.exchange(ctx, method, path, input)
	if err != nil {
		if errors.Is(err, ErrConflict) || errors.Is(err, ErrRejected) || errors.Is(err, ErrNotFound) {
			return err
		}
		return errors.Join(ErrUncertain, err)
	}
	var op operation
	if json.Unmarshal(env.Metadata, &op) != nil || !op.matches(r) ||
		env.Operation != "/1.0/operations/"+op.ID || env.location != env.Operation {
		return ErrUncertain
	}
	for range 20 {
		var result operation
		err = c.read(ctx, "/operations/"+op.ID+"/wait", &result)
		if err != nil || result.ID != op.ID || !result.matches(r) {
			return errors.Join(ErrUncertain, err)
		}
		switch result.Code {
		case 100, 103, 105: // Created, running or pending. Never re-submit.
			if result.Err != "" {
				return ErrUncertain
			}
		case 200:
			if result.Err == "" {
				return nil
			}
			return ErrUncertain
		case 400, 401:
			return errors.Join(ErrUncertain, ErrRejected)
		default:
			return ErrUncertain
		}
	}
	return ErrUncertain
}
