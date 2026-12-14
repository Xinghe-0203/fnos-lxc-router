package offlinediag

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strings"
	"time"
)

// A local handoff, not a signature. The caller must authenticate both files
// independently of these bytes. Never accept an upload as a trusted source.
const PanelMaxBytes = 448

var panelSubject = regexp.MustCompile("^[0-9a-f]{64}$")

type panelRecord struct {
	Schema      string   `json:"schema"`
	Subject     string   `json:"subject"`
	Observation Snapshot `json:"observation"`
}

func EncodePanel(subject string, s Snapshot, now time.Time) ([]byte, error) {
	if !panelSubject.MatchString(subject) || strings.Trim(subject, "0") == "" ||
		!s.valid(now) || s.Journal.Binding != "bound" || s.Journal.Pending != "not-seen" ||
		(s.Incus.State != "running" && s.Incus.State != "stopped") ||
		now.UnixMilli()-s.ObservedAtMS >= MaxAge.Milliseconds() {
		return nil, ErrInvalid
	}
	b, err := json.Marshal(panelRecord{Schema: "router-panel-observation/v1", Subject: subject, Observation: s})
	if err != nil || len(b)+1 > PanelMaxBytes {
		return nil, ErrInvalid
	}
	return append(b, '\n'), nil
}

// Require the independently provisioned pin and the exact canonical line.
// Never return the local subject or partially parsed data to the browser.
func ParsePanel(pin, line []byte, now time.Time) (Snapshot, error) {
	var r panelRecord
	if len(pin) != 65 || len(line) > PanelMaxBytes || json.Unmarshal(line, &r) != nil || string(pin) != r.Subject+"\n" {
		return Unknown(), ErrInvalid
	}
	canonical, err := EncodePanel(r.Subject, r.Observation, now)
	if err != nil || !bytes.Equal(canonical, line) {
		return Unknown(), ErrInvalid
	}
	return r.Observation, nil
}
