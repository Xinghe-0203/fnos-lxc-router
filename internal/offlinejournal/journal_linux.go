// Package offlinejournal makes the experimental Incus helper fail closed on
// a crash or uncertain write. It is not a web API and never stores credentials
// in a location writable by an FPK user.
package offlinejournal

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"syscall"

	"fnos-router/internal/incuslocal"
)

const limit = 2048

var (
	ErrPending = errors.New("有未完成或结果不确定的操作，请先检查并由管理员复核，不会重试")
	ErrStore   = errors.New("无法安全读写离线执行器的私有操作记录")
	idPattern  = regexp.MustCompile("^[0-9a-f]{32}$")
)

type Backend interface {
	// CheckCreate must never send a mutating request.
	CheckCreate(context.Context, incuslocal.Record) error
	CreateOffline(context.Context, incuslocal.Record) (incuslocal.Status, error)
	Inspect(context.Context, incuslocal.Record) (incuslocal.Status, error)
	StartOffline(context.Context, incuslocal.Record) (incuslocal.Status, error)
	Stop(context.Context, incuslocal.Record) (incuslocal.Status, error)
}

type state struct {
	Record incuslocal.Record `json:"record"`
}

type intent struct {
	Action string `json:"action"`
	Nonce  string `json:"nonce,omitempty"`
}

type Store struct {
	root string
}

func Open(root string) (*Store, error) {
	return openRoot(root, true)
}

func openRoot(root string, create bool) (*Store, error) {
	if filepath.Clean(root) != root || !filepath.IsAbs(root) || root == "/" {
		return nil, ErrStore
	}
	parent := filepath.Dir(root)
	resolved, err := filepath.EvalSymlinks(parent)
	if err != nil || resolved != parent {
		return nil, ErrStore
	}
	pinfo, err := os.Stat(parent)
	if err != nil || !pinfo.IsDir() || !owned(pinfo) || pinfo.Mode().Perm()&0022 != 0 {
		return nil, ErrStore
	}
	if create {
		if err := os.Mkdir(root, 0700); err != nil && !errors.Is(err, os.ErrExist) {
			return nil, ErrStore
		}
	}
	info, err := os.Lstat(root)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 || !owned(info) {
		return nil, ErrStore
	}
	if create {
		if err := syncDirectory(parent); err != nil {
			return nil, err
		}
	}
	return &Store{root: root}, nil
}

func owned(info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st != nil && st.Uid == uint32(os.Geteuid())
}

func privateFile(f *os.File) bool {
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || !owned(info) {
		return false
	}
	return info.Sys().(*syscall.Stat_t).Nlink == 1
}

func (s *Store) lock() (*os.File, error) {
	return s.acquire(os.O_CREATE|os.O_RDWR, syscall.LOCK_EX)
}

func (s *Store) acquire(flags, how int) (*os.File, error) {
	f, err := os.OpenFile(filepath.Join(s.root, ".lock"), flags|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return nil, ErrStore
	}
	if !privateFile(f) {
		f.Close()
		return nil, ErrStore
	}
	if err := syscall.Flock(int(f.Fd()), how|syscall.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, incuslocal.ErrBusy
		}
		return nil, ErrStore
	}
	return f, nil
}

func (s *Store) recordPath(id string) (string, error) {
	if !idPattern.MatchString(id) {
		return "", incuslocal.ErrRecord
	}
	return filepath.Join(s.root, id+".json"), nil
}

func (s *Store) read(id string) (state, error) {
	path, err := s.recordPath(id)
	if err != nil {
		return state{}, err
	}
	var v state
	if err := readObject(path, &v); err != nil || v.Record.Validate() != nil || v.Record.ID != id {
		return state{}, ErrStore
	}
	return v, nil
}

func readObject(path string, target any) error {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return os.ErrNotExist
		}
		return ErrStore
	}
	defer f.Close()
	if !privateFile(f) {
		return ErrStore
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || len(b) > limit {
		return ErrStore
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(target) != nil || d.Decode(new(any)) != io.EOF {
		return ErrStore
	}
	return nil
}

func readIntent(path string) (string, error) {
	i, err := loadIntent(path)
	return i.Action, err
}

func loadIntent(path string) (intent, error) {
	var v intent
	if err := readObject(path, &v); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return intent{}, nil
		}
		return intent{}, err
	}
	// Existing journals predate per-operation nonces.
	if v.Nonce != "" && !idPattern.MatchString(v.Nonce) {
		return intent{}, ErrStore
	}
	switch v.Action {
	case "create", "start", "stop":
		return v, nil
	default:
		return intent{}, ErrStore
	}
}

func syncDirectory(path string) error {
	d, err := os.Open(path)
	if err != nil {
		return ErrStore
	}
	defer d.Close()
	if d.Sync() != nil {
		return ErrStore
	}
	return nil
}

func (s *Store) write(final string, v any, first bool) error {
	f, err := os.CreateTemp(s.root, ".pending-*")
	if err != nil {
		return ErrStore
	}
	defer os.Remove(f.Name())
	err = json.NewEncoder(f).Encode(v)
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil || closeErr != nil {
		return ErrStore
	}
	if first {
		if os.Link(f.Name(), final) != nil || os.Remove(f.Name()) != nil {
			return ErrStore
		}
	} else if os.Rename(f.Name(), final) != nil {
		return ErrStore
	}
	return syncDirectory(s.root)
}

// Reserve stores a durable, private identity. Only the opaque ID is returned.
func (s *Store) Reserve(fingerprint, pool string) (string, error) {
	l, err := s.lock()
	if err != nil {
		return "", err
	}
	defer l.Close()
	if err := s.allowMutation(); err != nil {
		return "", err
	}
	r, err := incuslocal.Reserve(fingerprint, pool)
	if err != nil {
		return "", err
	}
	path, err := s.recordPath(r.ID)
	if err != nil {
		return "", err
	}
	if err := s.write(path, state{Record: r}, true); err != nil {
		return "", err
	}
	return r.ID, nil
}

// LocalStatus describes the private journal only. It is never proof of a
// guest's current state, health, or ownership in the daemon.
type LocalStatus struct {
	Source  string `json:"source"`
	Runtime string `json:"runtime"`
	ID      string `json:"id"`
	Binding string `json:"binding"`
	Pending string `json:"pending,omitempty"`
}

func (v state) binding() string {
	if v.Record.UUID == "" {
		return "reserved"
	}
	return "bound"
}

// ReadStatus neither opens the Incus socket nor creates a missing ledger
// or lock file. Read both files in the same snapshot as the writer's lock.
func ReadStatus(root, id string) (LocalStatus, error) {
	s, err := openRoot(root, false)
	if err != nil {
		return LocalStatus{}, err
	}
	l, err := s.acquire(os.O_RDONLY, syscall.LOCK_SH)
	if err != nil {
		return LocalStatus{}, err
	}
	defer l.Close()
	v, err := s.read(id)
	if err != nil {
		return LocalStatus{}, err
	}
	path, _ := s.recordPath(id)
	pending, err := readIntent(path + ".pending")
	if err != nil {
		return LocalStatus{}, err
	}
	return LocalStatus{Source: "local-journal", Runtime: "not-checked", ID: id, Binding: v.binding(), Pending: pending}, nil
}

type Result struct {
	Status     incuslocal.Status `json:"status"`
	Binding    string            `json:"binding,omitempty"`
	Pending    string            `json:"pending,omitempty"`
	Review     string            `json:"review,omitempty"`
	Reconciled string            `json:"reconciled,omitempty"`
}

// An unbound reservation may be inspected after interrupted creation, but a
// valid observed UUID must never be adopted as a side effect of that read.
func matches(r incuslocal.Record, st incuslocal.Status) bool {
	if st.ID != r.ID || st.Name != r.Name() || st.UUID == "" || (r.UUID != "" && r.UUID != st.UUID) {
		return false
	}
	r.UUID = st.UUID
	return r.Validate() == nil
}

// Run never replays an operation written as pending. A read-only Inspect can
// help a human investigate but cannot adopt, clear, or overwrite a record.
func (s *Store) Run(ctx context.Context, id, action string, backend Backend) (Result, error) {
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	if backend == nil {
		return Result{}, incuslocal.ErrUnavailable
	}
	if action != "inspect" && action != "create" && action != "start" && action != "stop" {
		return Result{}, incuslocal.ErrRecord
	}
	l, err := s.lock()
	if err != nil {
		return Result{}, err
	}
	defer l.Close()
	if action != "inspect" {
		if err := s.allowMutation(); err != nil {
			return Result{}, err
		}
	}
	v, err := s.read(id)
	if err != nil {
		return Result{}, err
	}
	path, _ := s.recordPath(id)
	pendingPath := path + ".pending"
	pending, err := loadIntent(pendingPath)
	if err != nil {
		return Result{}, err
	}
	if action == "inspect" {
		st, err := backend.Inspect(ctx, v.Record)
		if err != nil {
			return Result{}, err
		}
		if !matches(v.Record, st) {
			return Result{}, incuslocal.ErrOwnership
		}
		if st.State != "running" && st.State != "stopped" {
			return Result{}, incuslocal.ErrState
		}
		out := Result{Status: st, Binding: v.binding(), Pending: pending.Action}
		if pending.Action != "" && st.State == pending.target() && (pending.Action == "create" || v.Record.UUID != "") {
			out.Review = pending.review(v.Record, st.UUID)
		}
		return out, nil
	}
	if pending.Action != "" {
		return Result{}, ErrPending
	}
	if (action == "create") != (v.Record.UUID == "") {
		return Result{}, incuslocal.ErrRecord
	}
	// A missing image or name collision is not an uncertain write. Check
	// creation and stale starts under the lock before recording intent.
	// The backend still rechecks before mutation. Don't gate stop on Inspect:
	// it may reject a running guest that needs a safe shutdown.
	if action == "create" {
		if err := backend.CheckCreate(ctx, v.Record); err != nil {
			return Result{}, err
		}
	}
	if action == "start" {
		before, err := backend.Inspect(ctx, v.Record)
		if err != nil {
			return Result{}, err
		}
		if !matches(v.Record, before) {
			return Result{}, incuslocal.ErrOwnership
		}
		if before.State != "stopped" {
			return Result{}, incuslocal.ErrState
		}
	}
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	if err := s.write(pendingPath, newIntent(action), true); err != nil {
		return Result{}, err
	}
	var st incuslocal.Status
	switch action {
	case "create":
		st, err = backend.CreateOffline(ctx, v.Record)
	case "start":
		st, err = backend.StartOffline(ctx, v.Record)
	case "stop":
		st, err = backend.Stop(ctx, v.Record)
	}
	if err != nil {
		return Result{}, errors.Join(ErrPending, err)
	}
	if !matches(v.Record, st) ||
		(action == "start" && st.State != "running") ||
		(action != "start" && st.State != "stopped") {
		return Result{}, ErrPending
	}
	v.Record.UUID = st.UUID
	// The completed identity must be durable before the pending marker can
	// disappear. A crash before marker removal keeps the record quarantined.
	if err := s.write(path, v, false); err != nil {
		return Result{}, errors.Join(ErrPending, err)
	}
	if os.Remove(pendingPath) != nil || syncDirectory(s.root) != nil {
		return Result{}, ErrStore
	}
	return Result{Status: st}, nil
}
