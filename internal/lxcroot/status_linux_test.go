package lxcroot

import (
	"context"
	"io"
	"net"
	"syscall"
	"testing"
)

func TestStrictStatus(t *testing.T) {
	for i := range 8 {
		s := Status{i&1 != 0, i&2 != 0, i&4 != 0}
		got, err := parse(s.Packet())
		if err != nil || got != s {
			t.Fatalf("flags %d: %v %v", i, got, err)
		}
	}
	for _, bad := range []string{"", Hello, Request, "status/v2:111", "status/v1:11", "status/v1:111\n", "status/v1:10x", "status/v1:0000", "status/v1:101\x00", "status/v1:011/start"} {
		if _, err := parse([]byte(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if _, err := (Client{}).Check(nil); err == nil {
		t.Fatal("nil context")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := (Client{}).Check(ctx); err == nil {
		t.Fatal("cancelled context")
	}
}

type scripted struct {
	in     []string
	flags  int
	writes []string
	short  bool
}

func (s *scripted) ReadMsgUnix(b, _ []byte) (int, int, int, *net.UnixAddr, error) {
	if len(s.in) == 0 {
		return 0, 0, 0, nil, io.EOF
	}
	v := s.in[0]
	s.in = s.in[1:]
	return copy(b, v), 0, s.flags, nil, nil
}

func (s *scripted) Write(b []byte) (int, error) {
	s.writes = append(s.writes, string(b))
	if s.short {
		return 0, nil
	}
	return len(b), nil
}

func TestHandshakeAndRechecks(t *testing.T) {
	wire := "status/v1:101"
	s := &scripted{in: []string{Hello, wire}}
	got, err := exchange(s, func() bool { return true })
	if err != nil || got != (Status{true, false, true}) || len(s.writes) != 1 || s.writes[0] != "status/v1" {
		t.Fatalf("exchange: %+v %v %q", got, err, s.writes)
	}
	for i, s := range []scripted{
		{}, {in: []string{wire}}, {in: []string{"ready/v1 "}}, {in: []string{Hello}},
		{in: []string{Hello, wire}, short: true},
		{in: []string{Hello, wire}, flags: syscall.MSG_TRUNC},
		{in: []string{Hello, wire}, flags: syscall.MSG_CTRUNC},
		{in: []string{Hello, wire + "\n"}},
	} {
		if _, err := exchange(&s, func() bool { return true }); err == nil {
			t.Fatalf("accepted malformed exchange %d", i)
		}
	}
	for when := 1; when <= 3; when++ {
		s := &scripted{in: []string{Hello, wire}}
		step := 0
		_, err := exchange(s, func() bool { step++; return step != when })
		if err == nil || when < 3 && len(s.writes) > 0 {
			t.Errorf("identity changed at step %d: %v", when, err)
		}
	}
}

func TestOwnerAndMode(t *testing.T) {
	const mode = syscall.S_IFSOCK | 0660
	good := syscall.Stat_t{Mode: mode, Gid: 2012, Nlink: 1, Ino: 3}
	if !expected(good, 2012, mode) {
		t.Fatal("valid metadata rejected")
	}
	for _, change := range []func(*syscall.Stat_t){
		func(s *syscall.Stat_t) { s.Mode = syscall.S_IFREG | 0660 },
		func(s *syscall.Stat_t) { s.Mode |= 0002 },
		func(s *syscall.Stat_t) { s.Mode |= 02000 },
		func(s *syscall.Stat_t) { s.Uid = 2012 },
		func(s *syscall.Stat_t) { s.Gid = 0 },
		func(s *syscall.Stat_t) { s.Nlink = 2 },
		func(s *syscall.Stat_t) { s.Ino = 0 },
	} {
		bad := good
		change(&bad)
		if expected(bad, 2012, mode) {
			t.Fatalf("accepted %+v", bad)
		}
	}
}

func TestOperationLogLabels(t *testing.T) {
	for _, tc := range []struct{ op, action, want string }{
		{"import", "/tmp/private", "import"}, {"action", "start", "start"}, {"action", "unknown", ""},
		{"snapshot-delete", "private.tar.gz", "snapshot-delete"}, {"list", "", ""}, {"unrecognized", "", ""},
	} {
		if got := operationName(Command{Op: tc.op, Action: tc.action}); got != tc.want {
			t.Fatalf("unexpected label: %q", got)
		}
	}
	ctx := context.Background()
	if operationResult(ctx, Result{Error: "guest output"}, io.EOF) != "service-error" ||
		operationResult(ctx, Result{Error: "guest output", StartFailure: "network-preflight"}, io.EOF) != "network-preflight" ||
		operationResult(ctx, Result{Error: "guest output", StartFailure: "private"}, io.EOF) != "service-error" ||
		operationResult(ctx, Result{}, errUnavailable) != "service-unavailable" ||
		operationResult(ctx, Result{OK: true, Install: &InstallResult{}}, nil) != "install-unconfirmed" ||
		operationResult(ctx, Result{OK: true, Diagnose: &Diagnose{Problems: []string{"private"}}}, nil) != "diagnostic-findings" ||
		operationResult(ctx, Result{OK: true}, nil) != "ok" {
		t.Fatal("incorrect log classification")
	}
}
