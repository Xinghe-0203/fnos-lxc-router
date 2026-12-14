package offlinejournal

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"syscall"

	"fnos-router/internal/incuslocal"
)

var ErrReview = errors.New("待复核记录、实例或确认码不匹配；请核对原操作和当前状态")

// Probe must verify the trusted local project is idle, then independently
// read back the pinned instance. No mutation capability is needed here.
type Probe func(context.Context, incuslocal.Record) (incuslocal.Status, error)

func newIntent(action string) intent {
	var nonce [16]byte
	rand.Read(nonce[:])
	return intent{Action: action, Nonce: hex.EncodeToString(nonce[:])}
}

func (i intent) target() string {
	if i.Action == "start" {
		return "running"
	}
	return "stopped"
}

// Bind the operator's explicit approval to one observed identity and intent.
// A review of a legacy marker (empty nonce) cannot authorize a new operation.
func (i intent) review(r incuslocal.Record, uuid string) string {
	mac := hmac.New(sha256.New, []byte(r.Secret))
	mac.Write([]byte("review-v1\x00" + r.Marker() + "\x00" + i.Action + "\x00" + i.Nonce + "\x00" + uuid))
	return hex.EncodeToString(mac.Sum(nil)[:16])
}

// Reconcile records only a positively verified postcondition. Never infer
// success from absence, adopt by name, or replay any request to Incus.
func Reconcile(ctx context.Context, root, id, action, uuid, review string, probe Probe) (Result, error) {
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	if probe == nil || !idPattern.MatchString(review) {
		return Result{}, ErrReview
	}
	s, err := openRoot(root, false)
	if err != nil {
		return Result{}, err
	}
	lock, err := s.acquire(os.O_RDWR, syscall.LOCK_EX)
	if err != nil {
		return Result{}, err
	}
	defer lock.Close()
	if err := s.allowMutation(); err != nil {
		return Result{}, err
	}
	v, err := s.read(id)
	if err != nil {
		return Result{}, err
	}
	path, _ := s.recordPath(id)
	pendingPath := path + ".pending"
	i, err := loadIntent(pendingPath)
	if err != nil {
		return Result{}, err
	}
	r := v.Record
	if i.Action == "" || i.Action != action || uuid == "" ||
		(r.UUID == "" && action != "create") || (r.UUID != "" && r.UUID != uuid) ||
		!hmac.Equal([]byte(i.review(r, uuid)), []byte(review)) {
		return Result{}, ErrReview
	}
	// Pin even the first UUID before reading Incus. The provider must also
	// verify the local image, root device, owner marker and effective policy.
	r.UUID = uuid
	if r.Validate() != nil {
		return Result{}, ErrReview
	}
	st, err := probe(ctx, r)
	if err != nil {
		return Result{}, err
	}
	if !matches(r, st) {
		return Result{}, incuslocal.ErrOwnership
	}
	if st.State != i.target() {
		return Result{}, incuslocal.ErrState
	}
	// Refuse external changes during the read, even under the helper lock.
	current, err := s.read(id)
	if err != nil || current != v {
		return Result{}, ErrReview
	}
	now, err := loadIntent(pendingPath)
	if err != nil || now != i {
		return Result{}, ErrReview
	}
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	// Persist the verified binding first. A crash before the atomic rename
	// remains quarantined. Keep the last resolved marker as a local receipt.
	if err := s.write(path, state{Record: r}, false); err != nil {
		return Result{}, err
	}
	if os.Rename(pendingPath, path+".reconciled") != nil || syncDirectory(s.root) != nil {
		return Result{}, ErrStore
	}
	return Result{Status: st, Binding: "bound", Reconciled: action}, nil
}
