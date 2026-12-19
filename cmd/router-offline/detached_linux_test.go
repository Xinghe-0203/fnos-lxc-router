package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"fnos-router/internal/incuslocal"
)

type shortLabWriter struct{}

func (shortLabWriter) Write(p []byte) (int, error) { return len(p) - 1, nil }

func TestCheckDetachedCommand(t *testing.T) {
	args := []string{"check-detached", strings.Repeat("a", 64), "c0362aa3-ea55-4a96-b169-2b70b0b65dd4", strings.Repeat("b", 64), "private-pool"}
	for _, bad := range [][]string{args[:4], append(args, "--start")} {
		if err := execute(bad); err == nil || err.Error() != help {
			t.Fatal("accepted wrong arity")
		}
	}
	if os.Getuid() != 0 || os.Geteuid() != 0 {
		if err := execute(args); err == nil || !strings.Contains(err.Error(), "本地管理员") {
			t.Fatal("missing local-only gate")
		}
	}
	var buf bytes.Buffer
	calls := 0
	read := func(ctx context.Context, p incuslocal.DetachedPin) error {
		calls++
		if p.ServerSHA256 != args[1] || p.InstanceUUID != args[2] || p.ImageSHA256 != args[3] || p.Pool != args[4] {
			t.Fatal("wrong pin binding")
		}
		return nil
	}
	if err := writeDetached(t.Context(), &buf, args[1:], read); err != nil || calls != 1 ||
		buf.String() != `{"scope":"incus-detached-config-only","guest":"stopped","nic":"detached","ovsTopology":"unverified","authorized":false}`+"\n" {
		t.Fatal("expected a single redacted, non-authorizing status")
	}
	buf.Reset()
	deny := func(context.Context, incuslocal.DetachedPin) error { return incuslocal.ErrPolicy }
	if err := writeDetached(t.Context(), &buf, args[1:], deny); !errors.Is(err, incuslocal.ErrPolicy) || buf.Len() != 0 {
		t.Fatal("failed check emitted success")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := writeDetached(ctx, &buf, args[1:], read); !errors.Is(err, context.Canceled) || buf.Len() != 0 {
		t.Fatal("stale output")
	}
	if writeDetached(t.Context(), shortLabWriter{}, args[1:], read) == nil {
		t.Fatal("ignored short write")
	}
}
