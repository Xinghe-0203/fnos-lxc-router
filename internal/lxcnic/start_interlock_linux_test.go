package lxcnic

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDiskOnlyStartCannotConsumeActivationIntent(t *testing.T) {
	m, l, d, i := pendingFixture(t)
	d.close()
	dir := filepath.Join(filepath.Dir(m.store.dir), DirectoryName)
	check(t, os.Rename(m.store.dir, dir))
	m.store.dir = dir
	calls := l.calls
	// A staged profile is data, not an attachment. The existing ordinary
	// start remains disk-only and no observer or native lease is invoked.
	check(t, WithDiskOnlyStart(dir, func(stable func() bool) error {
		if !stable() {
			t.Fatal("clean staged catalog rejected")
		}
		if other, err := m.store.lock(); other != nil || err != ErrBusy {
			t.Fatal("lost NIC lock", err)
		}
		return nil
	}))
	d, err := m.store.lock()
	check(t, err)
	check(t, d.holdActivation(t.Context(), i))
	h, err := sealActivation(i)
	check(t, err)
	d.close()
	if err := WithDiskOnlyStart(dir, func(func() bool) error { t.Fatal("admitted an unresolved attempt"); return nil }); err != ErrPending {
		t.Fatal("hold treated as settled", err)
	}
	checkActivationReport(t, m.store, h.Digest)
	if l.calls != calls {
		t.Fatal("unexpected native lease")
	}
}

func TestDiskOnlyStartRechecksInPlaceCatalogDamage(t *testing.T) {
	m, _, d, i := pendingFixture(t)
	d.close()
	dir := filepath.Join(filepath.Dir(m.store.dir), DirectoryName)
	check(t, os.Rename(m.store.dir, dir))
	check(t, WithDiskOnlyStart(dir, func(stable func() bool) error {
		if !stable() {
			t.Fatal("initial catalog rejected")
		}
		check(t, os.Truncate(filepath.Join(dir, i.Approved.ID+".json"), 1))
		if stable() {
			t.Fatal("in-place corruption escaped the catalog recheck")
		}
		return nil
	}))
}
