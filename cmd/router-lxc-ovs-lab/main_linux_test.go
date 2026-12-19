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
		}, nil)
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
		}, nil) != 2 {
			t.Fatal("accepted unsupported action or key")
		}
	}
}

func TestInspectHoldNoMutation(t *testing.T) {
	id, hash := strings.Repeat("a2", 16), strings.Repeat("c4", 32)
	launch, archive := strings.Repeat("da", 32), strings.Repeat("bc", 32)
	simple := []string{"inspect", id, "4", hash}
	full := []string{"inspect", id, "4", hash, launch, archive}
	for _, v := range []struct {
		args   []string
		status lxcnic.OVSHold
		err    error
		code   int
		want   string
	}{
		{simple, lxcnic.OVSIntentOnly, lxcnic.ErrPending, 3, "只核实到接入意图"},
		{simple, lxcnic.OVSControllerCopy, lxcnic.ErrPending, 3, "缺少监督方副本"},
		{simple, lxcnic.OVSSupervisorCopy, lxcnic.ErrPending, 3, "缺少协调方副本"},
		{simple, lxcnic.OVSMatchingCopies, lxcnic.ErrPending, 3, "未见撤回尝试标记"},
		{simple, lxcnic.OVSWithdrawalMarker, lxcnic.ErrPending, 3, "未核实撤回结果"},
		{full, lxcnic.OVSOrdinaryReadback, lxcnic.ErrPending, 3, "正常撤回"},
		{full, lxcnic.OVSLossReadback, lxcnic.ErrPending, 3, "协调进程异常退出"},
		{full, lxcnic.OVSWithdrawalMarker, lxcnic.ErrPending, 2, "无法核实"},
		{simple, lxcnic.OVSLossReadback, lxcnic.ErrPending, 2, "无法核实"},
		{simple, 0, lxcnic.ErrPending, 2, "无法核实"},
		{simple, 0, errors.New("private data"), 2, "无法核实"},
		{full, lxcnic.OVSLossReadback, nil, 2, "无法核实"},
	} {
		calls := 0
		var out bytes.Buffer
		code := run(t.Context(), v.args, &out, nil, func(ctx context.Context, r lxcnic.Receipt, ref lxcnic.OVSArchiveRef) (lxcnic.OVSHold, error) {
			calls++
			deadline, ok := ctx.Deadline()
			if !ok || time.Until(deadline) > 5*time.Second || r.ID != id || r.Digest[0] != 196 || r.Phase != lxcnic.Staged || r.Revision != 4 ||
				(len(v.args) == 4 && ref != (lxcnic.OVSArchiveRef{})) || (len(v.args) == 6 && (ref.Launch[0] != 218 || ref.SHA256[0] != 188)) {
				t.Fatal("wrong input")
			}
			return v.status, v.err
		})
		line := out.String()
		if code != v.code || calls != 1 || !strings.Contains(line, v.want) || !strings.Contains(line, "保持隔离") ||
			code == 3 && (!strings.Contains(line, "仍未结案") || !strings.Contains(line, "当前端口状态未知")) {
			t.Fatal(code, line)
		}
		for _, s := range []string{id, hash, launch, archive, "private data"} {
			if strings.Contains(line, s) {
				t.Fatal("leaked private material")
			}
		}
	}
	for _, args := range [][]string{
		full[:5], append(full, "--apply"), {"inspect", id, "4", hash, "../file", archive},
		{"inspect", id, "4", hash, launch, strings.Repeat("0", 64)},
		{"inspect", id, "4", hash, strings.ToUpper(launch), archive},
		{"prepare", id, "4", hash, launch, archive},
	} {
		if run(t.Context(), args, &bytes.Buffer{}, func(context.Context, lxcnic.Receipt) error { t.Fatal("unexpected prepare"); return nil },
			func(context.Context, lxcnic.Receipt, lxcnic.OVSArchiveRef) (lxcnic.OVSHold, error) {
				t.Fatal("unexpected inspect")
				return 0, nil
			}) != 2 {
			t.Fatal("bad usage")
		}
	}
}

func TestPrivatePairCommandNeverApprovesAttachment(t *testing.T) {
	for _, tc := range []struct {
		err      error
		code     int
		fragment string
	}{
		{nil, 3, "未接 OVS，未转发流量"},
		{lxcnic.ErrReview, 2, "未能完整核验"},
		{lxcnic.ErrPending, 2, "未能完整核验"},
		{errors.New("private host detail"), 2, "未能完整核验"},
	} {
		var out bytes.Buffer
		calls := 0
		code := pairCommand(t.Context(), &out, func(context.Context) error { calls++; return tc.err })
		if code != tc.code || calls != 1 || !strings.Contains(out.String(), tc.fragment) ||
			strings.Contains(out.String(), "private host detail") || strings.Contains(out.String(), "可以接网") {
			t.Fatal(code, out.String())
		}
	}
	c, cancel := context.WithCancel(t.Context())
	cancel()
	if pairCommand(c, &bytes.Buffer{}, func(context.Context) error { t.Fatal("cancelled dispatch"); return nil }) != 2 {
		t.Fatal("cancelled command")
	}
	for _, args := range [][]string{{"private-pair", "eth0"}, {"private-pair", "--apply"}, {"private-pair", "id", "4", "digest"}, {lxcnic.PrivatePairChild, "--apply"}} {
		if run(t.Context(), args, &bytes.Buffer{}, nil, nil) != 2 {
			t.Fatal("accepted a target or extra option")
		}
	}
}

func TestPrivateMoveIsExplicitOnlyAndNeverApprovesAttachment(t *testing.T) {
	for _, tc := range []struct {
		err  error
		code int
		text string
	}{
		{nil, 3, "未接入宿主或来宾，未接 OVS，未转发流量"},
		{lxcnic.ErrReview, 2, "私有单端迁移未能完整核验"},
		{lxcnic.ErrPending, 2, "私有单端迁移未能完整核验"},
		{errors.New("operator data"), 2, "私有单端迁移未能完整核验"},
	} {
		var b bytes.Buffer
		calls := 0
		code := moveCommand(t.Context(), &b, func(context.Context) error { calls++; return tc.err })
		if code != tc.code || calls != 1 || !strings.Contains(b.String(), tc.text) || strings.Contains(b.String(), "operator data") {
			t.Fatal(code, b.String())
		}
	}
	c, cancel := context.WithCancel(t.Context())
	cancel()
	if moveCommand(c, &bytes.Buffer{}, func(context.Context) error { t.Fatal("cancelled dispatch"); return nil }) != 2 {
		t.Fatal("cancel")
	}
	for _, args := range [][]string{{"private-move", "73"}, {"private-move", "eth0"}, {"private-move", "--apply"}, {"private-move", "id", "4", "digest"},
		{lxcnic.PrivateMoveDestination, "--target"}, {lxcnic.PrivateMoveSource, "--target"}} {
		if run(t.Context(), args, &bytes.Buffer{}, nil, nil) != 2 {
			t.Fatal("target was accepted")
		}
	}
}

func TestIsolatedPatchCommandBoundaries(t *testing.T) {
	var out bytes.Buffer
	var checks, cycles int
	check := func(context.Context) ([32]byte, error) { checks++; return [32]byte{33}, nil }
	cycle := func(_ context.Context, token [32]byte) error {
		cycles++
		if token != [32]byte{33} {
			t.Fatal("wrong token")
		}
		return nil
	}
	token := "21" + strings.Repeat("00", 31)
	for _, args := range [][]string{{}, {"patch-check", "extra"}, {"patch-cycle"}, {"patch-cycle", "/run/openvswitch/db.sock"},
		{"patch-cycle", token, "bridge"}, {"patch-cycle", strings.Repeat("00", 32)}, {"patch-cycle", strings.Repeat("AB", 32)},
		{lxcnic.PatchController}, {"other", token}} {
		if code := patchCommand(context.Background(), args, &out, check, cycle); code != 2 || checks != 0 || cycles != 0 {
			t.Fatalf("accepted %v", args)
		}
	}
	out.Reset()
	if code := patchCommand(context.Background(), []string{"patch-check"}, &out, check, cycle); code != 3 || checks != 1 || cycles != 0 || !strings.Contains(out.String(), token) {
		t.Fatal("bad preflight")
	}
	out.Reset()
	if code := patchCommand(context.Background(), []string{"patch-cycle", token}, &out, check, cycle); code != 3 || checks != 1 || cycles != 1 || !strings.Contains(out.String(), "未验证转发") {
		t.Fatal("bad scope")
	}
	for _, e := range []error{lxcnic.ErrPatchRemoved, lxcnic.ErrPending, lxcnic.ErrChanged} {
		out.Reset()
		code := patchCommand(context.Background(), []string{"patch-cycle", token}, &out, check, func(context.Context, [32]byte) error { return e })
		if code != 2 || !strings.Contains(out.String(), "不得") || strings.Contains(out.String(), "已核对专用双桥") {
			t.Fatal("failed exercise mislabeled")
		}
	}
}
