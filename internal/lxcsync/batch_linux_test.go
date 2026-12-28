package lxcsync

import (
	"context"
	"errors"
	"os"
	"testing"
)

func testFile(t *testing.T, dir string) *os.File {
	t.Helper()
	f, err := os.CreateTemp(dir, "sync-")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("private"); err != nil {
		f.Close()
		t.Fatal(err)
	}
	return f
}

func closed(t *testing.T, files ...*os.File) {
	t.Helper()
	for _, file := range files {
		if _, err := file.Stat(); !errors.Is(err, os.ErrClosed) {
			t.Fatalf("descriptor not closed: %v", err)
		}
	}
}

func TestBatchBoundAndFinalPartialGroup(t *testing.T) {
	dir := t.TempDir()
	var b Batch
	defer b.Discard()
	var all []*os.File
	for i := range 2*batchSize + 1 {
		f := testFile(t, dir)
		all = append(all, f)
		if err := b.Queue(t.Context(), f); err != nil || len(b.files) != i%batchSize+1 {
			t.Fatal(i, err, len(b.files))
		}
		if i > 0 && i%batchSize == 0 {
			closed(t, all[i-batchSize:i]...)
		}
	}
	if err := b.Flush(t.Context()); err != nil || len(b.files) != 0 {
		t.Fatal(err)
	}
	closed(t, all...)
}

func TestBatchBackPressureReportsEarlierSyncFailure(t *testing.T) {
	var b Batch
	defer b.Discard()
	dir := t.TempDir()
	var files []*os.File
	for range batchSize {
		f := testFile(t, dir)
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
		if err := b.Queue(t.Context(), f); err != nil {
			t.Fatal(err)
		}
		files = append(files, f)
	}
	last := testFile(t, dir)
	if err := b.Queue(t.Context(), last); err == nil || len(b.files) != 0 {
		t.Fatal(err, len(b.files))
	}
	closed(t, append(files, last)...)
}

func TestBatchSyncErrorBlocksPublication(t *testing.T) {
	dir := t.TempDir()
	var b Batch
	defer b.Discard()
	pipe, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	// An open pipe closes normally but rejects fsync on Linux.
	all := []*os.File{testFile(t, dir), pipe, testFile(t, dir)}
	for _, f := range all {
		if err := b.Queue(t.Context(), f); err != nil {
			t.Fatal(err)
		}
	}
	if b.Flush(t.Context()) == nil || b.Flush(t.Context()) == nil {
		t.Fatal("sync failure must remain visible")
	}
	closed(t, all...)
	later := testFile(t, dir)
	if b.Queue(t.Context(), later) == nil {
		t.Fatal("accepted more files after sync failure")
	}
	closed(t, later)
}

func TestBatchCancelAndDiscard(t *testing.T) {
	dir := t.TempDir()
	for _, discard := range []bool{false, true} {
		var b Batch
		ctx, cancel := context.WithCancel(t.Context())
		f := testFile(t, dir)
		if err := b.Queue(ctx, f); err != nil {
			cancel()
			t.Fatal(err)
		}
		if discard {
			b.Discard()
		}
		cancel()
		if !errors.Is(b.Flush(ctx), context.Canceled) || !errors.Is(b.Flush(t.Context()), context.Canceled) {
			t.Fatal("lost cancellation")
		}
		closed(t, f)
	}
}
