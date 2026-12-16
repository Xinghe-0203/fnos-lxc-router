package lxcnic

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestVethOwnerBirthLoanKeepsOriginalsOnReceiverFailure(t *testing.T) {
	for _, fault := range []string{"ordinary", "closed-borrower", "canceled", "replaced-marker", "panic"} {
		t.Run(fault, func(t *testing.T) {
			l := newCustodyLab(t)
			ids := l.offer.Generation.custodyIDs()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var loans [8]*os.File
			probe := l.probes.detached
			l.probes.detached = func(f nativeVethFiles, ctx context.Context, p vethCreatePlan) ([32]byte, error) {
				held := l.vault.active.Load()
				owners := held.files.custodySlots()
				for i, slot := range f.custodySlots() {
					switch {
					case *slot == *owners[i], (*slot).Fd() == (*owners[i]).Fd(), !ownsVethPin(*slot, ids[i]):
						t.Fatal("readback received the original or a different object", i)
					case loans[i] != nil && loans[i] != *slot:
						t.Fatal("another loan was issued for the same generation")
					}
					loans[i] = *slot
				}
				if got := custodyCounts(t, ids); got != [8]int{3, 3, 3, 3, 3, 3, 3, 3} {
					t.Fatal("wrong number of source, owner and borrower descriptors", got)
				}
				evidence, err := probe(f, ctx, p)
				check(t, err)
				switch fault {
				case "closed-borrower":
					check(t, loans[len(loans)-1].Close())
				case "canceled":
					cancel()
				case "replaced-marker":
					path := filepath.Join(l.s.dir, vethCreatePendingName)
					raw, err := os.ReadFile(path)
					check(t, err)
					check(t, os.Rename(path, filepath.Join(filepath.Dir(l.s.dir), "old-create-marker")))
					check(t, os.WriteFile(path, raw, 0600))
				case "panic":
					panic("read-only receiver failure")
				}
				return evidence, nil
			}
			signal := l.work.contain
			l.work.contain = func(ctx context.Context, r vethCreateReview) error {
				if got := custodyCounts(t, ids); got != [8]int{2, 2, 2, 2, 2, 2, 2, 2} {
					t.Fatal("borrow persisted during independent containment", got)
				}
				return signal(ctx, r)
			}
			if fault == "panic" {
				func() {
					defer func() {
						if recover() != "read-only receiver failure" {
							t.Fatal("missing receiver failure")
						}
					}()
					_, _ = l.run(ctx)
				}()
			} else {
				proof, err := l.run(ctx)
				if err != ErrPending || (proof != [32]byte{}) != (fault == "ordinary") {
					t.Fatal("loan failure was treated as proof or permission", err)
				}
			}
			for i, f := range loans {
				if _, err := f.Stat(); !errors.Is(err, os.ErrClosed) {
					t.Fatal("borrowed descriptor survived", i, err)
				}
			}
			hold := l.marker(t)
			k := l.vault.active.Load()
			if k == nil || !k.lent.Load() || !k.sealed.Load() || l.vault.retainedPins(hold.Digest) != 8 || l.signals != 1 {
				t.Fatal("original custody, marker or containment was lost")
			}
			l.assertFenced(t)
		})
	}
}

func TestVethOwnerBirthLoanRevokesReaderAndNeverLoansTwice(t *testing.T) {
	l := newCustodyLab(t)
	d, err := l.s.lock()
	check(t, err)
	defer d.close()
	ctx := t.Context()
	// The real creation marker and lock, with only a synthetic ACK and
	// temporary files. No live kernel, NIC or switch commands are invoked.
	r := vethCreateReview{l.plan, [32]byte{42}}
	l.review = r
	f, err := d.holdVethCreate(ctx, r, []byte("test-only creation bytes"))
	check(t, err)
	defer f.file.Close()
	s := l.src
	s.bound = l.offer.Generation
	for i, file := range l.offer.Devices {
		s.ends[i].device = file
	}
	pins, err := copyVethFiles(s, true)
	check(t, err)
	defer pins.discardCopies()
	receipt := vethCreateReceipt{f.digest, [32]byte{23}}
	k := &vethCustody{plan: l.plan, files: pins, receipt: receipt}
	var saved readHeldVethBirth
	calls, uses := 0, 0
	noRead := func(readHeldVethBirth) bool {
		t.Fatal("rejected loan called its consumer")
		return false
	}
	probe := func(f nativeVethFiles, c context.Context, _ vethCreatePlan) ([32]byte, error) {
		calls++
		l.locked(t, c, r)
		if b, err := saved(); err != ErrPending || b != (vethBirth{}) {
			t.Fatal("two readers on the same socket queue")
		}
		if !f.pinsIntact(true) {
			t.Fatal("loan changed object identities")
		}
		return [32]byte{1}, nil
	}
	wrong := receipt
	wrong.Hold[0]++
	if k.withBirth(ctx, f, wrong, probe, noRead) || k.lent.Load() {
		t.Fatal("wrong receipt took the loan")
	}
	k.plan.Until = time.Unix(1, 0).UTC()
	if k.withBirth(ctx, f, receipt, probe, noRead) || k.lent.Load() {
		t.Fatal("expired plan took the loan")
	}
	k.plan.Until = l.plan.Until
	if k.withBirth(ctx, f, receipt, probe, func(read readHeldVethBirth) bool {
		uses++
		saved = read
		if b, err := read(); err != nil || !b.valid(l.plan, receipt) {
			t.Fatal("could not borrow verified descriptors during original lock", err)
		}
		// One good read and the consumer's own assertion are insufficient.
		return true
	}) {
		t.Fatal("consumer assertion substituted for all detached observations")
	}
	if b, err := saved(); err != ErrPending || b != (vethBirth{}) {
		t.Fatal("saved reader usable outside its lease")
	}
	if k.withBirth(ctx, f, receipt, probe, noRead) || calls != 1 || uses != 1 || !pins.pinsIntact(true) || !f.stable() {
		t.Fatal("loan reissued or changed the retained objects/mark")
	}
}
