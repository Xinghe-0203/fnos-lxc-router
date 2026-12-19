package lxcportable_test

import (
	"fnos-router/internal/lxclocal"
	"fnos-router/internal/lxcportable"
)

// API-only checks: no live helper, mount, network or local daemon is used.
var (
	_ lxcportable.Source      = (*lxclocal.Client)(nil)
	_ lxcportable.Destination = (*lxclocal.Client)(nil)
)
