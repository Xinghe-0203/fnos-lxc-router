// The only non-test launcher for a separately approved, isolated no-forward
// attach and withdrawal. Not a manager/FPK helper or a CLI activation switch.
package main

import (
	"context"
	"os"

	"fnos-router/internal/lxcnic"
)

func main() {
	if lxcnic.RunNativeOVSWorker(context.Background(), os.Args[1:]) != nil {
		// This includes a fully recorded experiment: it is still pending,
		// not permission to forward, clear a marker or retry.
		os.Exit(3)
	}
}
