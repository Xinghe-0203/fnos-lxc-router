package lxcportable

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

// Exercise the exact scanner with test ownership only. The exported method
// must never accept this private directory as a production shifted guest.
func TestCapacityMatchesCanonicalExport(t *testing.T) {
	x := fixture(t)
	exported, _ := x.export(t)
	s := Store{MaxTarBytes: exported.TarBytes} // deliberately no spool
	scan := func(ctx context.Context, src stopped) (Manifest, error) {
		return s.scanStopped(ctx, src, sampleID, io.Discard, x.local, privateRoot, nil)
	}
	got, err := scan(t.Context(), x.src)
	must(t, err)
	if got != exported {
		t.Fatal("capacity scan did not measure the canonical export")
	}
	if n, err := s.MeasureStopped(t.Context(), x.src, sampleID); err == nil || n != 0 {
		t.Fatal("non-production root accepted")
	}
	if n, err := s.MeasureStopped(t.Context(), nil, sampleID); !errors.Is(err, ErrOwner) || n != 0 {
		t.Fatal("missing owner accepted")
	}
	for _, v := range []stopped{
		{root: x.src.root, omit: true}, {root: x.src.root, duplicate: true},
		{root: x.src.root, afterFailure: true}, {root: x.src.root, wrongOwner: true},
		{root: x.src.root, liveRevision: true}, {root: x.src.root, busy: true},
	} {
		if m, err := scan(t.Context(), v); err == nil || m != (Manifest{}) {
			t.Fatal("invalid lease yielded a measurement")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if m, err := scan(ctx, x.src); !errors.Is(err, context.Canceled) || m != (Manifest{}) {
		t.Fatal("ignored cancellation")
	}
	s.MaxTarBytes -= 512
	if m, err := scan(t.Context(), x.src); !errors.Is(err, ErrLimit) || m != (Manifest{}) {
		t.Fatal("size limit ignored", err)
	}
	s.MaxTarBytes = maxBytes
	must(t, os.Link(filepath.Join(x.src.root, "etc/.selected"), filepath.Join(x.src.root, "linked")))
	linked, _ := x.export(t)
	if m, err := scan(t.Context(), x.src); err != nil || m != linked || m.Hardlinks != 1 || m.DataBytes != exported.DataBytes || m.Entries != exported.Entries+1 {
		t.Fatal("linked entries not measured canonically", m, err)
	}
	must(t, os.Link(filepath.Join(x.src.root, "linked"), filepath.Join(filepath.Dir(x.src.root), "outside")))
	if m, err := scan(t.Context(), x.src); !errors.Is(err, ErrTree) || m != (Manifest{}) {
		t.Fatal("outside hard link silently ignored", err)
	}
	noFiles(t, x.store.Dir)
}
