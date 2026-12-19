// Package offlinediag validates anonymous diagnostic snapshots and the
// separate local panel envelope. Neither format is signed or authorizes
// actions; a panel reader must independently authenticate its source.
package offlinediag

import (
	"bytes"
	"encoding/json"
	"errors"
	"time"
)

const (
	schema   = "router-offline-diagnostic/v1"
	MaxBytes = 256
	MaxAge   = 30 * time.Second
)

var ErrInvalid = errors.New("离线诊断数据无效或已过期")

type Snapshot struct {
	Schema       string  `json:"schema"`
	ObservedAtMS int64   `json:"observedAtMs"`
	Journal      Journal `json:"journal"`
	Incus        Incus   `json:"incus"`
}

type Journal struct {
	Binding string `json:"binding"`
	Pending string `json:"pending"`
}

type Incus struct {
	State string `json:"state"`
}

// Unknown has no timestamp. Failed decoding never refreshes old evidence.
func Unknown() Snapshot {
	return Snapshot{Schema: schema, Journal: Journal{"unknown", "unknown"}, Incus: Incus{"unknown"}}
}

func (s Snapshot) valid(now time.Time) bool {
	t := now.UnixMilli()
	if s.Schema != schema || s.ObservedAtMS <= 0 || s.ObservedAtMS > t || t-s.ObservedAtMS > MaxAge.Milliseconds() {
		return false
	}
	state, pending := s.Incus.State, s.Journal.Pending
	switch s.Journal.Binding {
	case "unknown":
		return pending == "unknown" && state == "unknown"
	case "reserved":
		return (pending == "not-seen" || pending == "create") && state == "unknown"
	case "bound":
		switch pending {
		case "not-seen":
			return state == "unknown" || state == "running" || state == "stopped"
		case "create", "start", "stop":
			return state == "unknown"
		}
	}
	return false
}

// Encode returns exactly one redacted JSON line. A string copied from a
// provider is not a substitute for one of the enumerated values.
func Encode(s Snapshot, now time.Time) ([]byte, error) {
	if !s.valid(now) {
		return nil, ErrInvalid
	}
	b, err := json.Marshal(s)
	if err != nil || len(b)+1 > MaxBytes {
		return nil, ErrInvalid
	}
	return append(b, '\n'), nil
}

// Parse accepts the compact v1 line only. Comparing its canonical form
// also rejects unknown, missing, duplicated and case-folded fields.
func Parse(b []byte, now time.Time) (Snapshot, error) {
	var s Snapshot
	if len(b) > MaxBytes || json.Unmarshal(b, &s) != nil {
		return Unknown(), ErrInvalid
	}
	line, err := Encode(s, now)
	if err != nil || !bytes.Equal(bytes.TrimSuffix(b, []byte{'\n'}), line[:len(line)-1]) {
		return Unknown(), ErrInvalid
	}
	return s, nil
}
