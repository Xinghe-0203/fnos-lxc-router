package offlinediag

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestSnapshotFreshAndStrict(t *testing.T) {
	now := time.UnixMilli(1800000000123)
	s := Unknown()
	s.ObservedAtMS = now.UnixMilli()
	s.Journal = Journal{"bound", "not-seen"}
	s.Incus.State = "stopped"
	line, err := Encode(s, now)
	if err != nil || len(line) > MaxBytes {
		t.Fatal("invalid output")
	}
	for _, b := range [][]byte{line, bytes.TrimSpace(line)} {
		if got, err := Parse(b, now.Add(MaxAge)); err != nil || got != s {
			t.Fatal("fresh evidence lost")
		}
	}
	reject := func(b []byte, at time.Time) {
		t.Helper()
		got, err := Parse(b, at)
		if !errors.Is(err, ErrInvalid) || got != Unknown() {
			t.Fatal("untrusted input produced an observation")
		}
	}
	reject(line, now.Add(-time.Millisecond))
	reject(line, now.Add(MaxAge+time.Millisecond))
	reject(bytes.Repeat([]byte("x"), MaxBytes+1), now)
	reject(nil, now)
	reject(append(line, '{'), now)
	for _, edit := range [][2]string{
		{"diagnostic/v1", "diagnostic/v2"},
		{`"schema":`, `"review":"private","schema":`},
		{`"state":`, `"state":"running","state":`},
		{`"state":`, `"State":`},
		{`"state":"stopped"`, `"state":null`},
		{`"state":"stopped"`, `"state":"unrecognized"`},
		{`"state":"stopped"`, ""},
		{`"pending":"not-seen"`, `"pending":"stop"`},
		{`"binding":"bound"`, `"binding":"reserved"`},
		{`"binding":"bound"`, `"binding":"unknown"`},
		{`"observedAtMs":1800000000123,`, ""},
	} {
		raw := strings.Replace(string(line), edit[0], edit[1], 1)
		if raw == string(line) {
			t.Fatal("bad test fixture")
		}
		reject([]byte(raw), now)
	}
	s.Incus.State = "raw provider message"
	if b, err := Encode(s, now); !errors.Is(err, ErrInvalid) || len(b) != 0 {
		t.Fatal("non-enum leaked")
	}
}
