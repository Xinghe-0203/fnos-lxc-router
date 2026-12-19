package main

import (
	"context"
	"os"
	"os/exec"
	"testing"
	"time"
)

// The stock, unenrolled worker exits nonzero without logging a receipt,
// credentials or internal errors, even if invoked as a standalone command.
func TestStockWorker(t *testing.T) {
	if os.Getenv("FNOS_ENTRY_TEST") == "1" {
		main()
		return
	}
	c, stop := context.WithTimeout(t.Context(), 5*time.Second)
	defer stop()
	cmd := exec.CommandContext(c, "/proc/self/exe", "-test.run=^TestStockWorker$")
	cmd.Env = []string{"FNOS_ENTRY_TEST=1"}
	b, err := cmd.CombinedOutput()
	e, ok := err.(*exec.ExitError)
	if !ok || e.ExitCode() != 3 || len(b) != 0 {
		t.Fatal("standalone launch", string(b), err)
	}
}
