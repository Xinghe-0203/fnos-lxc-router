package offlinejournal

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"fnos-router/internal/offlinediag"
)

// Match the private journal writer's encoding. A partial or ambiguous
// record must not become a plausible observation via JSON's last-key wins.
func exactCell(path string, v any) error {
	var raw json.RawMessage
	if err := readObject(path, &raw); err != nil {
		return err
	}
	if json.Unmarshal(raw, v) != nil {
		return ErrStore
	}
	canonical, err := json.Marshal(v)
	if err != nil || !bytes.Equal(raw, canonical) {
		return ErrStore
	}
	return nil
}

type sample struct {
	state
	intent
	hold string
}

func (s *Store) sample(id string) (sample, error) {
	path, err := s.recordPath(id)
	if err != nil {
		return sample{}, err
	}
	var v sample
	if exactCell(path, &v.state) != nil || v.Record.Validate() != nil || v.Record.ID != id {
		return sample{}, ErrStore
	}
	if err := exactCell(path+".pending", &v.intent); errors.Is(err, os.ErrNotExist) {
		v.Action = "not-seen"
	} else if err != nil || (v.Action != "create" && v.Action != "start" && v.Action != "stop") ||
		(v.Nonce != "" && !idPattern.MatchString(v.Nonce)) || (v.Action != "create" && v.Record.UUID == "") {
		return sample{}, ErrStore
	}
	// Never call holdID here: its writer-side durability check syncs the
	// directory. Any marker other than a known release suppresses live reads.
	if err := exactCell(filepath.Join(s.root, holdFile), &v.hold); err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return sample{}, ErrStore
		}
	} else if v.hold != "released-v1" {
		id, ok := strings.CutPrefix(v.hold, "held-v1:")
		if !ok || !idPattern.MatchString(id) {
			return sample{}, ErrStore
		}
	}
	return v, nil
}

// Diagnostic needs an existing ledger, a shared read lock, and only the
// read-only InspectSettled callback. The very first read dates the entire
// observation, not the time a possibly slow provider finally responded.
func Diagnostic(ctx context.Context, root, id string, probe Probe) offlinediag.Snapshot {
	unknown := offlinediag.Unknown()
	unknown.ObservedAtMS = time.Now().UnixMilli()
	if ctx.Err() != nil || !idPattern.MatchString(id) {
		return unknown
	}
	s, err := openRoot(root, false)
	if err != nil {
		return unknown
	}
	lock, err := s.acquire(os.O_RDONLY, syscall.LOCK_SH)
	if err != nil {
		return unknown
	}
	defer lock.Close()
	before, err := s.sample(id)
	if err != nil {
		return unknown
	}
	out := unknown
	out.Journal = offlinediag.Journal{Binding: before.binding(), Pending: before.Action}
	if probe == nil || before.Record.UUID == "" || before.Action != "not-seen" ||
		(before.hold != "" && before.hold != "released-v1") {
		return out
	}
	// Bound the period in which a diagnostic reader can block an operator.
	check, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	st, err := probe(check, before.Record)
	after, readErr := s.sample(id)
	if readErr != nil || before != after || ctx.Err() != nil {
		return unknown
	}
	if err == nil && check.Err() == nil && matches(before.Record, st) &&
		(st.Arch == "x86_64" || st.Arch == "aarch64") && (st.State == "stopped" || st.State == "running") {
		out.Incus.State = st.State
	}
	return out
}
