// Package lxcsync synchronizes a bounded set of descriptors in a private
// staging tree. Nothing in that tree may be published until Flush succeeds.
package lxcsync

import (
	"context"
	"os"
	"sync"
)

// Keep descriptor use independent of the number of entries. Give writeback
// time to run before asking the disk for a barrier, and bound blocking calls.
const (
	batchSize  = 128
	maxWorkers = 32
)

// Batch belongs to a single traversal. Queue takes ownership even on error.
// The caller syncs the staging root separately after all workers have finished.
type Batch struct {
	files []*os.File
	err   error
}

func (b *Batch) Queue(ctx context.Context, file *os.File) error {
	if len(b.files) == batchSize {
		b.Flush(ctx)
	}
	if b.err == nil {
		b.err = ctx.Err()
	}
	if b.err != nil {
		file.Close()
		b.Discard()
		return b.err
	}
	b.files = append(b.files, file)
	return nil
}

// Flush collects all results, even after cancellation or an I/O failure.
// No worker may race cleanup or promotion of the tree.
func (b *Batch) Flush(ctx context.Context) error {
	if b.err == nil {
		b.err = ctx.Err()
	}
	if b.err != nil {
		b.Discard()
		return b.err
	}
	if len(b.files) == 0 {
		return nil
	}
	jobs := make(chan *os.File, len(b.files))
	for _, file := range b.files {
		jobs <- file
	}
	close(jobs)
	var wg sync.WaitGroup
	var first sync.Once
	for range min(len(b.files), maxWorkers) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for file := range jobs {
				err := file.Sync()
				if e := file.Close(); err == nil {
					err = e
				}
				if err != nil {
					first.Do(func() { b.err = err })
				}
			}
		}()
	}
	wg.Wait()
	clear(b.files)
	b.files = b.files[:0]
	if b.err == nil {
		b.err = ctx.Err()
	}
	return b.err
}

// Discard closes any unfinished batch when the enclosing traversal aborts.
func (b *Batch) Discard() {
	if len(b.files) > 0 && b.err == nil {
		b.err = context.Canceled
	}
	for _, file := range b.files {
		file.Close()
	}
	b.files = nil
}
