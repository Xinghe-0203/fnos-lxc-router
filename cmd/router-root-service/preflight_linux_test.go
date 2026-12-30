package main

import (
	"errors"
	"strings"
	"testing"
)

func TestARPProbeResult(t *testing.T) {
	const ip = "192.0.2.3"
	const reply = "ARPING 192.0.2.3 from 0.0.0.0 lan-ovs\nUnicast reply from 192.0.2.3 [02:00:00:00:00:03] 1.234ms"
	failed := errors.New("exit status 1")
	for _, tc := range []struct {
		out           string
		runErr, cache error
		want          string
		block         bool
	}{
		{reply, failed, nil, "responded", true},
		{reply, failed, errCachedARP, "responded", true},
		{"Received 0 response(s)", nil, nil, "no-reply", false},
		{"Received 0 response(s)", nil, errCachedARP, "cached", true},
		{"arping: applet not found", failed, nil, "passive", false},
		{"arping: applet not found", failed, errCachedARP, "cached", true},
		{"Unicast reply from 192.0.2.30 [02:00:00:00:00:03]", failed, nil, "failed", true},
		{"arping: network is down", failed, nil, "failed", true},
	} {
		got, err := arpProbeResult("lan-ovs", ip, tc.out, tc.runErr, tc.cache)
		if got != tc.want || (err != nil) != tc.block {
			t.Errorf("%q: got %q, %v, want %q, block=%v", tc.out, got, err, tc.want, tc.block)
		}
		if got == "responded" && (err == nil || !strings.Contains(err.Error(), "02:00:00:00:00:03") || strings.Contains(err.Error(), "1.234ms")) {
			t.Errorf("expected a validated MAC without raw output: %v", err)
		}
	}
}

func TestRunningARPChecksAllResponders(t *testing.T) {
	const own = "02:00:00:00:00:aa"
	const reply = "Unicast reply from 192.0.2.3 [02:00:00:00:00:AA] 0.05ms\n"
	const other = "Unicast reply from 192.0.2.3 [02:00:00:00:00:BB] 2.5ms\n"
	for out, want := range map[string]string{
		reply + reply: "",
		reply + other: "02:00:00:00:00:bb",
		other + reply: "02:00:00:00:00:bb",
		reply + strings.Replace(other, "192.0.2.3", "192.0.2.30", 1): "",
	} {
		if got := otherARPResponder(out, "192.0.2.3", own); got != want {
			t.Fatalf("response=%q, want=%q", got, want)
		}
	}
}
