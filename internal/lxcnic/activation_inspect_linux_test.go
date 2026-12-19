package lxcnic

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"testing"
)

// Compare directory entries, modes, inodes, ctimes and bytes across each
// diagnosis, including corrupt copies and real interruption of the test
// subprocesses. The only I/O here is to isolated private fixture files.
func checkHoldObservation(t *testing.T, s storage, r Receipt, ref OVSArchiveRef, want OVSHold) {
	t.Helper()
	type entry struct {
		Object   switchFile
		Mode     os.FileMode
		Contents [32]byte
	}
	snapshot := func() map[string]entry {
		files := map[string]entry{}
		for _, dir := range []string{s.dir, (supervisorInputs{catalog: s}).privateVault().dir, vethOVSLedger(s).dir, filepath.Join(filepath.Dir(s.dir), filepath.Base(nativeArchive))} {
			names, err := os.ReadDir(dir)
			if os.IsNotExist(err) {
				continue
			}
			check(t, err)
			st, err := os.Lstat(dir)
			check(t, err)
			files[dir] = entry{Object: switchIdentity(st), Mode: st.Mode()}
			for _, item := range names {
				name := filepath.Join(dir, item.Name())
				info, err := os.Lstat(name)
				check(t, err)
				var b []byte
				if info.Mode().IsRegular() {
					b, err = os.ReadFile(name)
					check(t, err)
				}
				files[name] = entry{switchIdentity(info), info.Mode(), sha256.Sum256(b)}
			}
		}
		return files
	}
	before := snapshot()
	got, err := (operatorScope{s}).inspectHold(t.Context(), r, ref)
	if got != want || err == nil || (want != 0) != (err == ErrPending) {
		t.Fatalf("unexpected journal observation: got %d, %v; want %d", got, err, want)
	}
	if !maps.Equal(before, snapshot()) {
		t.Fatal("diagnostic changed the journal")
	}
	if d, err := s.lock(); d != nil || err == nil {
		t.Fatal("diagnostic released the hold")
	}
}

func TestInspectOVSHoldJournalOnly(t *testing.T) {
	f := newCycleLab(t)
	i := f.target.Intent
	r := i.Approved
	vault := (supervisorInputs{catalog: f.s}).privateVault()
	check(t, os.Mkdir(vault.dir, 0700))
	d, err := f.s.lock()
	check(t, err)
	check(t, d.holdActivation(t.Context(), i))
	d.close()
	checkHoldObservation(t, f.s, r, OVSArchiveRef{}, OVSIntentOnly)
	_, undo := f.wireOrders()
	tx, err := i.attach()
	check(t, err)
	d, err = vault.lock()
	check(t, err)
	arm := supervisorArm{"fnos-lxc-ovs-supervision/v1", 75, digest(undo.watch)}
	check(t, d.createJSON(".armed", arm, func() bool { return true }))
	d.close()
	// The controller can persist its own copy even if the independent
	// supervisor could not acknowledge. This must not imply port presence.
	local := filepath.Join(f.s.dir, activationInsertName)
	supplied := frame(txReply(tx))
	entry := insertRecord{insertSchema, undo.watch.Plan.Hold.Digest, arm.Watch, undo.current.Rows, supplied}
	raw, err := json.Marshal(insertEnvelope{entry, digest(entry)})
	check(t, err)
	check(t, os.WriteFile(local, raw, 0600))
	checkHoldObservation(t, f.s, r, OVSArchiveRef{}, OVSControllerCopy)
	bad := r
	bad.Digest[0] ^= 1
	checkHoldObservation(t, f.s, bad, OVSArchiveRef{}, 0)
	checkHoldObservation(t, f.s, r, OVSArchiveRef{Launch: [32]byte{12}}, 0)
	for _, store := range []storage{f.s, vault} {
		held, err := store.lockDirectory()
		check(t, err)
		got, err := (operatorScope{f.s}).inspectHold(t.Context(), r, OVSArchiveRef{})
		if got != 0 || err != ErrBusy {
			t.Fatal("diagnosed another writer")
		}
		held.close()
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := (operatorScope{f.s}).inspectHold(ctx, r, OVSArchiveRef{}); got != 0 || err != ErrReview {
		t.Fatal("diagnosed on cancellation")
	}
	ref := OVSArchiveRef{[32]byte{1}, [32]byte{2}}
	checkHoldObservation(t, f.s, r, ref, 0)
	remote := filepath.Join(vault.dir, activationInsertName)
	check(t, os.WriteFile(remote, raw, 0600))
	checkHoldObservation(t, f.s, r, OVSArchiveRef{}, OVSMatchingCopies)
	old, err := openHoldSnapshot(vault, 3, "")
	check(t, err)
	check(t, os.Rename(remote, remote+".prior"))
	check(t, os.WriteFile(remote, raw, 0600))
	if old.stable() {
		t.Fatal("identical bytes at a new inode")
	}
	old.d.close()
	checkHoldObservation(t, f.s, r, OVSArchiveRef{}, 0)
	check(t, os.Rename(remote+".prior", filepath.Join(filepath.Dir(f.s.dir), "prior-receipt")))
	check(t, os.WriteFile(filepath.Join(vault.dir, ".withdrawal-attempted"), []byte("[1]"), 0600))
	checkHoldObservation(t, f.s, r, OVSArchiveRef{}, 0)
}

// Exercise the real transfer journals and the supervisor's actual preflight,
// three independent SELECTs and reply from the synthetic authenticated test.
// A successful readback is still held, never a release or live attestation.
func checkRetainedOVSHold(t *testing.T, s storage, r Receipt, ref OVSArchiveRef, fault string) {
	t.Helper()
	launch := ref.Launch
	base := filepath.Dir(s.dir)
	dir := filepath.Join(base, filepath.Base(nativeArchive))
	check(t, os.Mkdir(dir, 0700))
	path := filepath.Join(dir, hex.EncodeToString(launch[:])+".json")
	raw, err := os.ReadFile(filepath.Join(base, "private-copy"))
	check(t, err)
	check(t, os.WriteFile(path, raw, 0600))
	if ref.SHA256 != sha256.Sum256(raw) {
		t.Fatal("lost independent confirmation")
	}
	want := OVSOrdinaryReadback
	if fault != "ordinary" {
		want = OVSLossReadback
	}
	checkHoldObservation(t, s, r, OVSArchiveRef{}, OVSWithdrawalMarker)
	checkHoldObservation(t, s, r, ref, want)
	if fault != "loss" {
		return
	}
	bad := ref
	bad.SHA256[0] ^= 1
	checkHoldObservation(t, s, r, bad, 0)
	bad = ref
	bad.Launch[0] ^= 1
	checkHoldObservation(t, s, r, bad, 0)
	t.Run("noncanonical-archive-time", func(t *testing.T) {
		// Even an independently supplied matching hash cannot make an
		// unencodable timestamp valid. The reader must not panic.
		broken := bytes.Replace(raw, []byte(`Z"`), []byte(`+24:00"`), 1)
		if bytes.Equal(broken, raw) {
			t.Fatal("missing archive clock")
		}
		check(t, os.WriteFile(path, broken, 0600))
		checkHoldObservation(t, s, r, OVSArchiveRef{launch, sha256.Sum256(broken)}, 0)
	})
	// Rehash each altered record to ensure the independent semantic
	// checks reject it, not just the external file digest.
	for _, change := range []func(*supervisorReadback){
		func(x *supervisorReadback) { x.Bound.Watch.ID[0] ^= 1 },
		func(x *supervisorReadback) { x.Bound.ReplySHA256[0] ^= 1 },
		func(x *supervisorReadback) { x.Preflight.RequestSHA256 = x.Reads[0].RequestSHA256 },
		func(x *supervisorReadback) { x.Preflight.Reply = nil },
		func(x *supervisorReadback) { x.Reads[2].Reply = x.Reads[1].Reply },
		func(x *supervisorReadback) { x.UndoReply = nil },
		func(x *supervisorReadback) { x.Evidence.Ordinary = x.Evidence.AfterLoss },
		func(x *supervisorReadback) { x.Evidence.AfterLoss[0] ^= 1 },
	} {
		var record supervisorReadback
		check(t, json.Unmarshal(raw, &record))
		change(&record)
		data, err := json.Marshal(record)
		check(t, err)
		check(t, os.WriteFile(path, data, 0600))
		checkHoldObservation(t, s, r, OVSArchiveRef{launch, sha256.Sum256(data)}, 0)
	}
	check(t, os.WriteFile(path, raw, 0600))
	checkHoldObservation(t, s, r, ref, want)
	fence := filepath.Join((supervisorInputs{catalog: s}).privateVault().dir, ".withdrawal-attempted")
	data, err := json.Marshal([32]byte{17})
	check(t, err)
	check(t, os.WriteFile(fence, data, 0600))
	checkHoldObservation(t, s, r, ref, 0)
	check(t, os.Truncate(filepath.Join(vethOVSLedger(s).dir, vethOVSClaimFile), 1))
	checkHoldObservation(t, s, r, OVSArchiveRef{}, 0)
}
