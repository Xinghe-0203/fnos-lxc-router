package main

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"fnos-router/internal/lxcnic"
)

func TestPrepareNoMutation(t *testing.T) {
	id, hash := strings.Repeat("a2", 16), strings.Repeat("c4", 32)
	args := []string{"prepare", id, "4", hash}
	for _, v := range []struct {
		err      error
		code     int
		fragment string
	}{
		{lxcnic.ErrPending, 3, "未决"}, {lxcnic.ErrChanged, 3, "不符"},
		{lxcnic.ErrBusy, 3, "正被使用"}, {lxcnic.ErrNoLabProvider, 3, "禁止接入"},
		{errors.New("sensitive path"), 2, "无法核实"}, {nil, 2, "无法核实"},
	} {
		calls := 0
		var buf bytes.Buffer
		code := run(t.Context(), args, &buf, func(ctx context.Context, r lxcnic.Receipt) error {
			calls++
			deadline, ok := ctx.Deadline()
			if !ok || time.Until(deadline) > 5*time.Second || r.Phase != lxcnic.Staged || r.ID != id ||
				r.Revision != 4 || r.Digest[0] != 196 || r.Digest[31] != 196 {
				t.Fatal("unbound preflight")
			}
			return v.err
		})
		if code != v.code || calls != 1 || !strings.Contains(buf.String(), v.fragment) ||
			strings.Contains(buf.String(), "sensitive") || strings.Contains(buf.String(), hash) || strings.Contains(buf.String(), id) {
			t.Fatal("incorrect result or exposed private data", code, buf.String())
		}
	}
	for _, bad := range [][]string{
		nil, {"--fnos-lxc-isolated-controller-v1"}, {"attach", id, "4", hash}, {"withdraw", id, "4", hash},
		{"prepare", id, "4", hash, "--apply"}, {"prepare", id, "04", hash}, {"prepare", id, "3", hash},
		{"prepare", id, "2", hash}, {"prepare", strings.ToUpper(id), "4", hash}, {"prepare", id, "4", strings.ToUpper(hash)},
		{"prepare", id, "4", strings.Repeat("0", 64)}, {"prepare", strings.Repeat("0", 32), "4", hash},
		{"prepare", id, "4", hash[:63]}, {"prepare", id, "4", hash, "--key", "ignored"},
	} {
		if run(t.Context(), bad, &bytes.Buffer{}, func(context.Context, lxcnic.Receipt) error {
			t.Fatal("unexpected access")
			return nil
		}) != 2 {
			t.Fatal("accepted unsupported action or key")
		}
	}
}
