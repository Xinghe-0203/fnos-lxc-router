package lxcroot

import (
	"context"
	"errors"
	"slices"
	"testing"
)

func TestGracefulStop(t *testing.T) {
	for _, tc := range []struct {
		before, after       string
		failure, ok, invoke bool
	}{
		{"running", "stopped", false, true, true}, {"running", "running", false, false, true},
		{"running", "unknown", false, false, true}, {"running", "stopped", true, false, true},
		{"stopped", "stopped", false, true, false}, {"unknown", "stopped", false, false, false},
		{"stopping", "stopped", false, false, false},
	} {
		called := false
		err := GracefulStop(context.Background(), "/fixtures", "id", func() string {
			if called {
				return tc.after
			}
			return tc.before
		}, func(ctx context.Context, args ...string) error {
			if called || !slices.Equal(args, []string{"-P", "/fixtures", "-n", "id", "--nokill", "-t", "30"}) {
				t.Fatalf("unsafe stop %v", args)
			}
			if _, ok := ctx.Deadline(); !ok {
				t.Fatal("unbounded stop")
			}
			called = true
			if tc.failure {
				return errors.New("timeout")
			}
			return nil
		})
		if (err == nil) != tc.ok || called != tc.invoke {
			t.Fatalf("%+v err=%v", tc, err)
		}
	}
}
