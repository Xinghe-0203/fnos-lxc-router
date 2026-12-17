package lxcnic

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The test has a real controller subprocess, live temporary descriptor
// custody and both durable journals. The private mailbox simulates both
// separate authorities using test-only keys and no network or socket.
func fixtureCustodyClient(dir string) func(context.Context, VethCustodyQuestion) ([2][64]byte, error) {
	return func(ctx context.Context, q VethCustodyQuestion) ([2][64]byte, error) {
		var out [2][64]byte
		name := filepath.Join(dir, hex.EncodeToString(q.Nonce[:]))
		data, err := q.MarshalBinary()
		if err != nil {
			return out, ErrPending
		}
		if err := fixtureCustodyWrite(name+".question", data); err != nil {
			return out, err
		}
		timer := time.NewTicker(2 * time.Millisecond)
		defer timer.Stop()
		for ctx.Err() == nil {
			if data, err = os.ReadFile(name + ".reply"); err == nil {
				err = json.Unmarshal(data, &out)
				return out, err
			}
			if !os.IsNotExist(err) {
				return out, err
			}
			select {
			case <-ctx.Done():
				return out, ctx.Err()
			case <-timer.C:
			}
		}
		return out, ctx.Err()
	}
}

func fixtureCustodyWrite(path string, data []byte) error {
	f, err := os.OpenFile(path+".staging", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if closeErr := f.Close(); err != nil || closeErr != nil {
		return ErrPending
	}
	return os.Rename(path+".staging", path)
}

func serveFixtureCustody(t *testing.T, dir string, a labAssignment, offer vethTransferOffer, fault string) func() {
	t.Helper()
	check(t, os.Mkdir(dir, 0700))
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(2 * time.Millisecond)
		defer ticker.Stop()
		seen := make(map[[32]byte]bool)
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
			}
			files, err := os.ReadDir(dir)
			if err != nil {
				t.Error(err)
				return
			}
			for _, f := range files {
				name, ok := strings.CutSuffix(f.Name(), ".question")
				if !ok {
					continue
				}
				path := filepath.Join(dir, f.Name())
				data, err := os.ReadFile(path)
				q, decoded := DecodeVethCustodyQuestion(data)
				if err != nil || decoded != nil ||
					q.Round != a.id(fixturePins()) || q.Transfer != offer.Ref.Digest || q.Generation != digest(offer.Generation) ||
					q.Nonce == [32]byte{} || seen[q.Nonce] || name != hex.EncodeToString(q.Nonce[:]) || q.PID <= 1 || q.Until != a.Until ||
					(q.Role != uint8(controllerInsert) && q.Role != uint8(supervisorWithdraw)) {
					t.Error("bad round, attempt or peer at custody boundary")
					return
				}
				if err = os.Remove(path); err != nil {
					t.Error(err)
					return
				}
				seen[q.Nonce] = true
				var signatures [2][64]byte
				if offer.Current(t.Context()) {
					h := q.SignatureInput()
					copy(signatures[0][:], ed25519.Sign(fixtureKey(labOwner), h[:]))
					key := labGuardian
					if fault == "same-actor" {
						key = labOwner
					}
					copy(signatures[1][:], ed25519.Sign(fixtureKey(key), h[:]))
				}
				data, _ = json.Marshal(signatures)
				if err := fixtureCustodyWrite(filepath.Join(dir, name+".reply"), data); err != nil {
					t.Error(err)
					return
				}
			}
		}
	}()
	return func() {
		close(stop)
		<-done
	}
}

func TestVethTransferRunsAuthenticatedOVSWorkersWithoutClearingMarkers(t *testing.T) {
	for _, fault := range []string{"ordinary", "loss", "cancel-loss", "declined", "same-actor", "marker-replaced", "ledger-replaced", "torn-claim", "no-custody-provider"} {
		t.Run(fault, func(t *testing.T) {
			l := newCustodyLab(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			scope := operatorScope{l.s}
			check(t, os.Mkdir((supervisorInputs{catalog: l.s}).privateVault().dir, 0700))
			check(t, os.Mkdir(vethOVSLedger(l.s).dir, 0700))
			l.work.contain = func(_ context.Context, review vethCreateReview) error {
				l.signals++
				if d, err := l.s.lock(); d != nil || err != ErrPending || review != l.review {
					t.Fatal("original marker absent after workers finished", err)
				}
				return nil
			}
			base := filepath.Dir(l.s.dir)
			var offer vethTransferOffer
			var confirmed OVSArchiveRef
			var original []byte
			markPath := filepath.Join(l.s.dir, vethCreatePendingName)
			l.work.offerOVS = func(ctx context.Context, in vethTransferOffer) {
				offer = in
				var err error
				original, err = os.ReadFile(markPath)
				check(t, err)
				if d, err := l.s.lock(); d != nil || err != ErrPending || !offer.Current(ctx) {
					t.Fatal("ordinary pending case leaked, or original owner lost live custody", err)
				}
				if err := WithDiskOnlyStart(l.s.dir, func(func() bool) error {
					t.Fatal("ordinary start saw a usable transfer capability")
					return nil
				}); err != ErrPending {
					t.Fatal("ordinary start was not fenced", err)
				}
				if l.vault.retainedPins(l.marker(t).Digest) != 0 {
					t.Fatal("handed off a sealed descriptor vault")
				}
				a := labAssignment{Prepared: in.Prepared, Launch: [32]byte{79}, Containment: in.Guard,
					Generation: in.Generation, Until: in.Until, Transfer: in.Ref}
				f := cycleLabAt(t, l.s, a.Generation.Owner.Target)
				driverFault := fault
				if fault == "cancel-loss" {
					driverFault = "loss"
				}
				fixture := labFixture{a, driverFault}
				q, err := json.Marshal(fixture)
				check(t, err)
				check(t, os.WriteFile(filepath.Join(base, "independent.test"), q, 0600))
				stop := serveFixtureCustody(t, filepath.Join(base, "fixture-authority"), a, offer, fault)
				defer stop()
				port := fixture.port(f, supervisorWithdraw)
				switch fault {
				case "cancel-loss":
					base := port.answer
					port.answer = func(ctx context.Context, q labQuestion) (labVerdict, [64]byte, error) {
						if q.Action == labContain {
							cancel()
						}
						return base(ctx, q)
					}
				case "no-custody-provider":
					port.custody = nil
				case "torn-claim":
					check(t, os.WriteFile(filepath.Join(vethOVSLedger(l.s).dir, vethOVSClaimFile), []byte("{"), 0600))
				case "marker-replaced", "ledger-replaced":
					path := markPath
					if fault == "ledger-replaced" {
						path = filepath.Join(vethOVSLedger(l.s).dir, vethOVSRecord)
					}
					b, err := os.ReadFile(path)
					check(t, err)
					check(t, os.Rename(path, filepath.Join(base, "old-transfer-file")))
					check(t, os.WriteFile(path, b, 0600))
				}
				full := fault == "ordinary" || fault == "loss" || fault == "cancel-loss"
				h, err := scope.runLab(ctx, a, fixturePins(), port)
				expect := ErrPending
				if fault == "declined" {
					expect = ErrReview
				} else if fault == "no-custody-provider" {
					expect = ErrNoLabProvider
				}
				if err != expect || (h != [32]byte{}) != full {
					t.Fatal("wrong scoped worker outcome", h, err)
				}
				for _, name := range []string{"insert", "withdraw", "private-copy"} {
					_, err := os.Stat(filepath.Join(base, name))
					if (err == nil) != full {
						t.Fatal("wrong synthetic write count", name, err)
					}
				}
				if full {
					confirmed = OVSArchiveRef{a.Launch, h}
					b, err := os.ReadFile(filepath.Join(base, "private-copy"))
					check(t, err)
					var record supervisorReadback
					check(t, json.Unmarshal(b, &record))
					if (record.Evidence.AfterLoss != [32]byte{}) != (fault == "loss" || fault == "cancel-loss") {
						t.Fatal("wrong independent recovery path")
					}
				}
				if (full && fault != "cancel-loss") || fault == "declined" {
					if h, err := scope.runLab(ctx, a, fixturePins(), port); h != [32]byte{} || err != ErrPending {
						t.Fatal("persisted transfer retried a started attempt", err)
					}
				}
			}
			h, err := l.run(ctx)
			if _, readErr := os.Lstat(markPath); readErr != nil {
				t.Fatal("the marker was removed", readErr)
			}
			if err != ErrPending || h != [32]byte{} || offer.Current == nil || offer.Current(t.Context()) || l.signals != 1 {
				t.Fatal("discarded pending hold or left native authority callable", err)
			}
			if _, _, err := l.s.lockOrReport(); err != ErrPending {
				t.Fatal("ordinary reopen used the transfer as permission", err)
			}
			if fault != "marker-replaced" && fault != "ledger-replaced" && fault != "torn-claim" {
				seal, err := readVethOVSTransfer(l.s, offer.Ref)
				check(t, err)
				raw, err := os.ReadFile(markPath)
				check(t, err)
				if !bytes.Equal(raw, original) || seal.Seal.Receipt.Hold != l.marker(t).Digest ||
					l.vault.retainedPins(seal.Seal.Receipt.Hold) != 8 {
					t.Fatal("workers rewrote the birth marker or discarded owner pins")
				}
			}
			if fault == "ordinary" || fault == "loss" || fault == "cancel-loss" {
				checkRetainedOVSHold(t, l.s, offer.Prepared.Receipt, confirmed, fault)
			}
		})
	}
}
