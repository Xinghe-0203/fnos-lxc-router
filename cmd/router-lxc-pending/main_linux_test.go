package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"fnos-router/internal/lxclocal"
)

const sample = "123456789abcdef0123456789abcdef0"

type fakeInspector struct {
	calls int
	fail  error
}

func (f *fakeInspector) DiagnosePending(ctx context.Context, id string) (lxclocal.PendingReport, error) {
	f.calls++
	deadline, ok := ctx.Deadline()
	if !ok || time.Until(deadline) > 20*time.Second || id != sample {
		panic("unbounded or wrong diagnostic request")
	}
	return lxclocal.PendingReport{}, f.fail
}

func TestStrictRootOnlyArguments(t *testing.T) {
	for _, tc := range []struct {
		args      []string
		uid, euid int
	}{
		{nil, 0, 0}, {[]string{"inspect"}, 0, 0}, {[]string{"inspect", sample}, 1, 0},
		{[]string{"inspect", sample}, 0, 1}, {[]string{"inspect", sample}, 1, 1},
		{[]string{"inspect", "/a/private/path"}, 0, 0}, {[]string{"inspect", strings.ToUpper(sample)}, 0, 0},
		{[]string{"inspect", strings.Repeat("0", 32)}, 0, 0}, {[]string{"retry", sample}, 0, 0},
		{[]string{"inspect", sample, "--force"}, 0, 0}, {[]string{"clear", sample}, 0, 0},
	} {
		f := &fakeInspector{}
		var out, diag bytes.Buffer
		if run(t.Context(), tc.args, tc.uid, tc.euid, f, &out, &diag) != 2 || f.calls != 0 || out.Len() != 0 ||
			strings.Contains(diag.String(), sample) || strings.Contains(diag.String(), "/a/private/path") {
			t.Fatal("unsafe diagnostic arguments")
		}
	}
}
func TestFailedLookupAndInvalidReportNeverExposeData(t *testing.T) {
	for _, fail := range []error{errors.New("PRIVATE_HOST_VALUE"), nil} {
		f := &fakeInspector{fail: fail}
		var out, diag bytes.Buffer
		if run(t.Context(), []string{"inspect", sample}, 0, 0, f, &out, &diag) != 2 || f.calls != 1 || out.Len() != 0 ||
			strings.Contains(diag.String(), "PRIVATE_HOST_VALUE") || strings.Contains(diag.String(), sample) {
			t.Fatal("leaked or fabricated a diagnostic")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	f := &fakeInspector{}
	if run(ctx, []string{"inspect", sample}, 0, 0, f, io.Discard, io.Discard) != 2 || f.calls != 0 {
		t.Fatal("canceled lookup dispatched")
	}
}

type shortOutput struct{}

func (shortOutput) Write(p []byte) (int, error) { return len(p) - 1, nil }
func TestEvenACompleteDiagnosticExitsBlocked(t *testing.T) {
	var out, diag bytes.Buffer
	const fixture = `{"blocked":true,"settled":false,"retryAllowed":false}`
	if publish(&out, &diag, []byte(fixture)) != 3 || out.String() != fixture+"\n" || diag.Len() == 0 {
		t.Fatal("accepted as completion")
	}
	if publish(shortOutput{}, io.Discard, []byte(fixture)) != 2 {
		t.Fatal("short output accepted")
	}
}
