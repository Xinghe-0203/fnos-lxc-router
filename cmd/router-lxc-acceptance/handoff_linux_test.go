package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"fnos-router/internal/lxclocal"
)

// This synthetic two-line fixture is independently checked against the
// reviewer's producer in TestHandoffFirstCycle. It is not lab evidence.
func TestReviewPrivateInputCompatibility(t *testing.T) {
	b, err := os.ReadFile("testdata/operator-created.synthetic.txt")
	if err != nil {
		t.Fatal(err)
	}
	name := filepath.Join(t.TempDir(), "private")
	if err := os.WriteFile(name, b, 0600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	in, err := operatorInput(f, uint32(os.Getuid()))
	if err != nil {
		t.Fatal(err)
	}
	e, _ := sample("created", baseMS)
	calls := 0
	row, err := observe(t.Context(), testPins, "created", in, func(_ context.Context, id string) (lxclocal.Evidence, error) {
		calls++
		if id != e.ID {
			t.Fatal("operator ID changed")
		}
		return e, nil
	}, func() time.Time { return time.UnixMilli(baseMS) })
	if err != nil || calls != 1 || row.Native == nil || row.Native.Receipt != digest(b[33:]) {
		t.Fatal("private input lost receipt or bypassed independent readback", err)
	}
}
