package offlinediag

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestPanelHandoffCanonicalAndStrictlyFresh(t *testing.T) {
	now := time.UnixMilli(1800000000123)
	s := Unknown()
	s.ObservedAtMS = now.UnixMilli()
	s.Incus.State = "running"
	s.Journal = Journal{Binding: "bound", Pending: "not-seen"}
	subject := strings.Repeat("a", 64)
	pin := []byte(subject + "\n")
	line, err := EncodePanel(subject, s, now)
	if err != nil || len(line) > PanelMaxBytes {
		t.Fatal("bad fixture")
	}
	if got, err := ParsePanel(pin, line, now.Add(MaxAge-time.Millisecond)); err != nil || got != s {
		t.Fatal("fresh handoff rejected")
	}
	reject := func(p, b []byte, at time.Time) {
		t.Helper()
		if got, err := ParsePanel(p, b, at); err == nil || got != Unknown() {
			t.Fatal("unverified observation returned")
		}
	}
	reject(pin, line, now.Add(-time.Millisecond))
	reject(pin, line, now.Add(MaxAge))
	reject(pin[:64], line, now)
	reject([]byte(strings.Repeat("b", 64)+"\n"), line, now)
	reject(pin, line[:len(line)-1], now)
	reject(pin, bytes.Repeat([]byte("x"), PanelMaxBytes+1), now)
	anonymous, _ := Encode(s, now)
	reject(pin, anonymous, now)
	for _, edit := range [][2]string{
		{"observation/v1", "observation/v2"}, {`"subject"`, `"Subject"`},
		{`"subject"`, `"extra":true,"subject"`}, {`"state":`, `"state":"stopped","state":`},
		{`"running"`, `"unknown"`}, {`"bound"`, `"reserved"`}, {`"not-seen"`, `"start"`},
	} {
		b := bytes.Replace(line, []byte(edit[0]), []byte(edit[1]), 1)
		if bytes.Equal(line, b) {
			t.Fatal("unused edit")
		}
		reject(pin, b, now)
	}
	for _, invalid := range []string{"", strings.Repeat("0", 64), strings.ToUpper(subject), subject + "\n"} {
		if b, err := EncodePanel(invalid, s, now); err == nil || len(b) != 0 {
			t.Fatal("published invalid subject")
		}
	}
}
