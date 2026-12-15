package lxcnic

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func readInsertFixture(t *testing.T, path string) insertEnvelope {
	t.Helper()
	data, err := os.ReadFile(path)
	check(t, err)
	var e insertEnvelope
	check(t, json.Unmarshal(data, &e))
	return e
}

func TestInsertionArchivalBeforeRemoval(t *testing.T) {
	f := newCycleLab(t)
	src := f.c
	path := filepath.Join(f.s.dir, activationInsertName)
	var reply []byte
	f.c.attach = func(ctx context.Context, w rollbackWatch, req string) ([]byte, error) {
		b, err := src.attach(ctx, w, req)
		// The exact frame is evidence, not just the normalized JSON.
		reply = append(b, bytes.Repeat([]byte(" "), maxActivationReply-len(b))...)
		return reply, err
	}
	f.c.recovery.pin = func(ctx context.Context, b guardedRows, raw string) (guardedRows, error) {
		if raw != string(reply) {
			t.Fatal("supervisor did not receive the original frame")
		}
		return src.recovery.pin(ctx, b, raw)
	}
	f.c.recovery.remove = func(ctx context.Context, b guardedRows, req string) ([]byte, error) {
		st, err := os.Lstat(path)
		check(t, err)
		e := readInsertFixture(t, path)
		r := e.Record
		if st.Mode() != 0600 || st.Size() > recordLimit(activationInsertName) ||
			recordLimit(activationPendingName) != maxRecord || recordLimit(testID+".json") != maxRecord ||
			r.Schema != insertSchema || r.Hold != b.Watch.Plan.Hold.Digest || r.Watch != digest(b.Watch) ||
			b.ReplySHA256 != sha256.Sum256(reply) || !bytes.Equal(r.Reply, reply) ||
			r.Rows != b.Rows || e.Digest != digest(r) {
			t.Fatal("attachment readback lost before removal")
		}
		return src.recovery.remove(ctx, b, req)
	}
	proof, err := f.c.run(t.Context(), f.s, f.target)
	if err != ErrPending || proof == [32]byte{} || f.after != 1 {
		t.Fatal("incomplete simulated removal", err, f.events)
	}
	checkActivationReport(t, f.s, f.watch.Plan.Hold.Digest)
	// A valid sidecar, even after simulated removal, cannot stand in for a
	// missing journal or allow start. Only move files in this temp fixture.
	dir := filepath.Join(filepath.Dir(f.s.dir), DirectoryName)
	check(t, os.Rename(f.s.dir, dir))
	f.s.dir = dir
	check(t, os.Rename(filepath.Join(dir, activationPendingName), dir+".save"))
	checkActivationReport(t, f.s, [32]byte{})
	if err := WithDiskOnlyStart(dir, func(func() bool) error { t.Fatal("admitted orphan sidecar"); return nil }); err != ErrPending {
		t.Fatal("did not block start", err)
	}
}

func TestInsertionArchiveRequiresBothPins(t *testing.T) {
	for _, fault := range []string{"lost", "truncated", "oversize", "watch-mismatch", "pin-error", "collision", "damage", "rewritten", "stale-hold", "replaced", "released"} {
		t.Run(fault, func(t *testing.T) {
			f := newCycleLab(t)
			path := filepath.Join(f.s.dir, activationInsertName)
			original := f.c
			f.c.attach = func(ctx context.Context, w rollbackWatch, s string) ([]byte, error) {
				data, err := original.attach(ctx, w, s)
				switch fault {
				case "lost":
					return data, ErrPending
				case "truncated":
					return data[:5], nil
				case "oversize":
					return append(data, bytes.Repeat([]byte(" "), maxActivationReply)...), nil
				}
				return data, err
			}
			f.c.recovery.pin = func(ctx context.Context, b guardedRows, raw string) (guardedRows, error) {
				got, err := original.recovery.pin(ctx, b, raw)
				switch fault {
				case "watch-mismatch":
					got.ReplySHA256[1]++
				case "pin-error":
					return got, ErrPending
				case "collision":
					check(t, os.WriteFile(path, []byte("prior"), 0600))
				}
				return got, err
			}
			f.c.read = func(ctx context.Context, q cycleSelection) ([]byte, error) {
				if f.stage == cutInserted {
					switch fault {
					case "damage":
						check(t, os.Truncate(path, 1))
					case "rewritten", "stale-hold":
						e := readInsertFixture(t, path)
						if fault == "stale-hold" {
							e.Record.Hold[0]++
						} else {
							e.Record.Reply = append(e.Record.Reply, ' ')
						}
						e.Digest = digest(e.Record)
						raw, err := json.Marshal(e)
						check(t, err)
						check(t, os.WriteFile(path, raw, 0600))
					case "replaced":
						data, err := os.ReadFile(path)
						check(t, err)
						check(t, os.Rename(path, path+".save"))
						check(t, os.WriteFile(path, data, 0600))
					}
				}
				return original.read(ctx, q)
			}
			f.c.acquire = func(ctx context.Context, target cycleTarget) (cycleLease, error) {
				lease, err := original.acquire(ctx, target)
				release := lease.release
				lease.release = func(ctx context.Context) error {
					if fault == "released" {
						check(t, os.Truncate(path, 1))
					}
					return release(ctx)
				}
				return lease, err
			}
			proof, err := f.c.run(t.Context(), f.s, f.target)
			if err != ErrPending || proof != [32]byte{} || f.before != 1 ||
				(f.after != 0 && fault != "released") || (fault != "released" && !slices.Contains(f.events, "isolate")) {
				t.Fatal("continued on uncertain evidence", err, f.events)
			}
			switch fault {
			case "lost", "truncated", "oversize":
				if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("archived an untrusted receipt")
				}
				checkActivationReport(t, f.s, f.watch.Plan.Hold.Digest)
			case "pin-error", "watch-mismatch":
				// The independent channel may fail, but the valid wire
				// response must be retained, never consumed as authority.
				if readInsertFixture(t, path).Record.Watch != digest(f.watch) {
					t.Fatal("receipt not retained")
				}
				checkActivationReport(t, f.s, f.watch.Plan.Hold.Digest)
			case "collision":
				data, err := os.ReadFile(path)
				if err != nil || string(data) != "prior" {
					t.Fatal("overwrote prior receipt")
				}
				checkActivationReport(t, f.s, [32]byte{})
			case "damage", "stale-hold", "released":
				checkActivationReport(t, f.s, [32]byte{})
			}
		})
	}
}

func TestInsertionReopenRejectsReboundRows(t *testing.T) {
	f := newCycleLab(t)
	proof, err := f.c.run(t.Context(), f.s, f.target)
	if proof == [32]byte{} || err != ErrPending {
		t.Fatal("no simulated round")
	}
	path := filepath.Join(f.s.dir, activationInsertName)
	e := readInsertFixture(t, path)
	// Even a self-consistent claim for alternate UUIDs cannot replace the
	// exact pair returned by the recorded insert transaction.
	e.Record.Rows = f.target.Intent.bind(rowID(701), rowID(702))
	e.Digest = digest(e.Record)
	wire, err := json.Marshal(e)
	check(t, err)
	check(t, os.WriteFile(path, wire, 0600))
	checkActivationReport(t, f.s, [32]byte{})
}
