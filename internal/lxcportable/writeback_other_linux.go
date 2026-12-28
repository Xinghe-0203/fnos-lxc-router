//go:build !amd64

package lxcportable

import "os"

// The writeback hint is optional. All architectures require the final fsync.
func startWriteback(*os.File) error { return nil }
