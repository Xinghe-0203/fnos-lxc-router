package lxclocal_test

import (
	"testing"

	"fnos-router/internal/lxclocal"
	"fnos-router/internal/lxcportable"
)

func TestIStoreNativeController(t *testing.T) {
	lxclocal.RunIStoreNativeLab(t, lxcportable.LabBridge)
}
