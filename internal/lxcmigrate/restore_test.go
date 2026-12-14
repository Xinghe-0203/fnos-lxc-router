package lxcmigrate

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func TestOwnerAndCapabilityChecksBeforeExport(t *testing.T) {
	f := newFixture(t)
	never := func(context.Context, []string, io.Writer) error {
		t.Fatal("invalid capture reached exporter")
		return nil
	}
	for name, mutate := range map[string]func(*Capture){
		"foreignName":      func(c *Capture) { c.Instance.Name = "router" },
		"foreignProject":   func(c *Capture) { c.Instance.Project = "default" },
		"unverified":       func(c *Capture) { c.Instance.PolicyVerified = false },
		"backupNotAllowed": func(c *Capture) { c.BackupAllowed = false },
		"stolenName":       func(c *Capture) { c.Instance.ExpandedConfig[ownerKey] = strings.Repeat("f", 64) },
		"wrongPool":        func(c *Capture) { c.Identity.Pool = "elsewhere" },
		"staleUUID":        func(c *Capture) { c.Identity.UUID = newUUID },
		"missingUUID":      func(c *Capture) { c.Identity.UUID = "" },
		"wrongImage":       func(c *Capture) { c.Identity.Fingerprint = strings.Repeat("b", 64) },
		"zeroMarker":       func(c *Capture) { c.Identity.Marker = strings.Repeat("0", 64) },
		"unknownProfiles":  func(c *Capture) { c.Instance.Profiles = nil },
		"profile":          func(c *Capture) { c.Instance.Profiles = []string{"default"} },
		"unknownSnapshots": func(c *Capture) { c.Instance.ReviewedSnapshots = nil },
		"snapshotAlias":    func(c *Capture) { c.Instance.ReviewedSnapshots = []string{"router/snap0"} },
		"autostart":        func(c *Capture) { c.Instance.ExpandedConfig["boot.autostart"] = "true" },
		"extraConfig":      func(c *Capture) { c.Instance.ExpandedConfig["custom"] = "x" },
		"guestControl":     func(c *Capture) { delete(c.Instance.ExpandedConfig, "security.guestapi") },
		"unsafeImage":      func(c *Capture) { c.Instance.ExpandedConfig["image.requirements.privileged"] = "true" },
		"OCI":              func(c *Capture) { c.Instance.ExpandedConfig["image.type"] = "oci" },
		"unmapped":         func(c *Capture) { delete(c.Instance.ExpandedConfig, "security.idmap.isolated") },
		"memory":           func(c *Capture) { c.Instance.ExpandedConfig["limits.memory"] = "8GiB" },
		"deviceProperty":   func(c *Capture) { c.Instance.ExpandedDevices["data"]["shift"] = "true" },
		"duplicateTUN":     func(c *Capture) { c.Instance.ExpandedDevices["tun2"] = c.Instance.ExpandedDevices["tun"] },
		"running":          func(c *Capture) { c.Instance.Stopped = false },
		"external":         func(c *Capture) { c.Instance.External = []string{"media"} },
		"oldRuntime":       func(c *Capture) { c.Caps.Export = false },
	} {
		t.Run(name, func(t *testing.T) {
			c := capture()
			mutate(&c)
			if _, err := f.store.Export(t.Context(), c, f.key, never, io.Discard); err == nil {
				t.Fatal("unowned export")
			}
		})
	}
	for _, key := range []ed25519.PrivateKey{nil, {}, make([]byte, ed25519.PrivateKeySize)} {
		if _, err := f.store.Export(t.Context(), capture(), key, never, io.Discard); err == nil {
			t.Fatal("invalid key accepted")
		}
	}
	assertEmpty(t, f.store)
}

func TestPreflightRejectsIncompleteReceiver(t *testing.T) {
	v := newFixture(t).verified(t)
	for name, mutate := range map[string]func(*Receiver){
		"sameID":              func(r *Receiver) { r.Candidate.ID = capture().Identity.ID },
		"sameMarker":          func(r *Receiver) { r.Candidate.Marker = capture().Identity.Marker },
		"oldUUID":             func(r *Receiver) { r.Candidate.UUID = oldUUID },
		"wrongImage":          func(r *Receiver) { r.Candidate.Fingerprint = strings.Repeat("a", 64) },
		"oldProject":          func(r *Receiver) { r.Project = "default" },
		"unknownPool":         func(r *Receiver) { r.Pools = nil },
		"archMismatch":        func(r *Receiver) { r.Arch = "aarch64" },
		"untrustedRuntime":    func(r *Receiver) { r.RuntimeVerified = false },
		"projectPolicy":       func(r *Receiver) { r.PolicyVerified = false },
		"tun":                 func(r *Receiver) { r.TUNAllowed = false },
		"nicBlocked":          func(r *Receiver) { r.DisconnectedNICAllowed = false },
		"missingBridge":       func(r *Receiver) { r.OVS = nil },
		"bridgeNotOVS":        func(r *Receiver) { r.OVS[0].Name = "other" },
		"ambiguousBridge":     func(r *Receiver) { r.OVS = append(r.OVS, r.OVS[0]) },
		"bridgeUnknownUUID":   func(r *Receiver) { r.OVS[0].UUID = "" },
		"staleCapabilities":   func(r *Receiver) { r.Caps.ImportCopy = false },
		"noExport":            func(r *Receiver) { r.Caps.Export = false },
		"cannotDisconnect":    func(r *Receiver) { r.Caps.NICDisconnect = false },
		"cannotImportVolumes": func(r *Receiver) { r.Caps.Dependent = false },
		"insufficientStorage": func(r *Receiver) { r.FreeBytes = v.Manifest().NativeBytes + v.Manifest().ExpandedBytes - 1 },
		"unknownInstances":    func(r *Receiver) { r.Instances = nil },
		"unknownVolumes":      func(r *Receiver) { r.Volumes = nil },
		"duplicateInstance":   func(r *Receiver) { r.Instances = []string{r.Candidate.name()} },
		"duplicateRoot":       func(r *Receiver) { r.Volumes = []string{"nas/" + r.Candidate.name()} },
		"duplicateDependent":  func(r *Receiver) { r.Volumes = []string{"nas/config"} },
	} {
		t.Run(name, func(t *testing.T) {
			r := receiver()
			mutate(&r)
			p, err := v.Preflight(r)
			if err == nil || p.Reference != "" {
				t.Fatal("incompatible target passed")
			}
		})
	}
}

func approved(t *testing.T, v *Verified) Approval {
	t.Helper()
	p, err := v.Preflight(receiver())
	if err != nil {
		t.Fatal(err)
	}
	return Approval{Reference: p.Reference, ApproveOffline: true}
}

func probe(context.Context) (Receiver, error) { return receiver(), nil }

func TestApprovalRecheckAndFailureIsolation(t *testing.T) {
	f := newFixture(t)
	never := func(context.Context, []string, io.Reader) (Instance, error) {
		t.Fatal("unauthorized mutation")
		return Instance{}, nil
	}
	v := f.verified(t)
	a := approved(t, v)
	newer := approved(t, v)
	foreign := approved(t, f.verified(t))
	for _, bad := range []Approval{{}, {ApproveOffline: true}, {Reference: newer.Reference}, a, foreign} {
		if _, err := v.Restore(t.Context(), bad, probe, never); !errors.Is(err, ErrApproval) {
			t.Fatal("stale or implicit approval passed")
		}
	}
	if _, err := v.Restore(t.Context(), newer, nil, never); !errors.Is(err, ErrApproval) {
		t.Fatal("missing reprobe")
	}
	for n, change := range map[string]func(*Receiver){
		"replacementBridge": func(r *Receiver) { r.OVS[0].UUID = newUUID },
		"newDestination":    func(r *Receiver) { r.Candidate.ID = strings.Repeat("f", 32) },
		"newMarker":         func(r *Receiver) { r.Candidate.Marker = strings.Repeat("a", 64) },
		"lateConflict":      func(r *Receiver) { r.Volumes = []string{"nas/data"} },
		"disappearedBridge": func(r *Receiver) { r.OVS = nil },
	} {
		t.Run(n, func(t *testing.T) {
			v := f.verified(t)
			a := approved(t, v)
			_, err := v.Restore(t.Context(), a, func(context.Context) (Receiver, error) { r := receiver(); change(&r); return r, nil }, never)
			if err == nil {
				t.Fatal("stale approval passed")
			}
			if _, err := v.Restore(t.Context(), a, probe, never); !errors.Is(err, ErrApproval) {
				t.Fatal("replayed approval")
			}
		})
	}
	t.Run("cancelled", func(t *testing.T) {
		v := f.verified(t)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if _, err := v.Restore(ctx, approved(t, v), probe, never); !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	})
	t.Run("lateDiskCorruption", func(t *testing.T) {
		v := f.verified(t)
		a := approved(t, v)
		if _, err := v.state.f.WriteAt([]byte{0}, 0); err != nil {
			t.Fatal(err)
		}
		if _, err := v.Restore(t.Context(), a, probe, never); !errors.Is(err, errBundle) {
			t.Fatal(err)
		}
	})
}

func TestRestoreAlwaysReconcilesAndNeverRetries(t *testing.T) {
	f := newFixture(t)
	for name, change := range map[string]func(*Instance){
		"running":            func(i *Instance) { i.Stopped = false },
		"identityPreserved":  func(i *Instance) { i.ExpandedConfig["volatile.uuid"] = oldUUID },
		"malformedUUID":      func(i *Instance) { i.ExpandedConfig["volatile.uuid"] = "missing" },
		"sourceMarker":       func(i *Instance) { i.ExpandedConfig[ownerKey] = capture().Identity.Marker },
		"wrongArch":          func(i *Instance) { i.Arch = "aarch64" },
		"missingSnapshot":    func(i *Instance) { i.ReviewedSnapshots = []string{} },
		"missingTUN":         func(i *Instance) { delete(i.ExpandedDevices, "tun") },
		"missingVolume":      func(i *Instance) { delete(i.ExpandedDevices, "config"); i.ManagedVolumes = []string{"nas/data"} },
		"changedMount":       func(i *Instance) { i.ExpandedDevices["data"]["path"] = "/other" },
		"oldIP":              func(i *Instance) { i.ExpandedDevices["eth0"]["ipv4.address"] = "192.0.2.4" },
		"oldMAC":             func(i *Instance) { i.ExpandedDevices["eth0"]["hwaddr"] = "02:12:34:56:78:90" },
		"attachedButDown":    func(i *Instance) { i.ExpandedDevices["eth0"]["attached"] = "true" },
		"implicitAttachment": func(i *Instance) { delete(i.ExpandedDevices["eth0"], "attached") },
		"linkUp":             func(i *Instance) { i.ExpandedDevices["eth0"]["connected"] = "true" },
		"wrongBridge":        func(i *Instance) { i.ExpandedDevices["eth0"]["parent"] = "ovs-1" },
		"wrongPool":          func(i *Instance) { i.ExpandedDevices["root"]["pool"] = "other" },
		"shortRead":          func(*Instance) {},
		"upstreamFailure":    func(*Instance) {},
	} {
		t.Run(name, func(t *testing.T) {
			v := f.verified(t)
			a := approved(t, v)
			calls := 0
			run := func(_ context.Context, _ []string, r io.Reader) (Instance, error) {
				calls++
				if name != "shortRead" {
					if _, err := io.Copy(io.Discard, r); err != nil {
						t.Fatal(err)
					}
				}
				if name == "upstreamFailure" {
					return Instance{}, errors.New("sensitive provider output")
				}
				i := restored()
				change(&i)
				return i, nil
			}
			if id, err := v.Restore(t.Context(), a, probe, run); err != ErrReconcile || id.UUID != "" {
				t.Fatal("unchecked import result", err)
			}
			if _, err := v.Restore(t.Context(), a, probe, run); err != ErrApproval || calls != 1 {
				t.Fatal("retried an uncertain mutation")
			}
			assertEmpty(t, f.store)
		})
	}
}

func TestConcurrentRestoreAndCopiesConsumeExactlyOnce(t *testing.T) {
	v := newFixture(t).verified(t)
	a := approved(t, v)
	var calls, success atomic.Int32
	var wg sync.WaitGroup
	for range 12 {
		copyOfHandle := *v
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := copyOfHandle.Restore(t.Context(), a, probe, func(_ context.Context, _ []string, r io.Reader) (Instance, error) {
				calls.Add(1)
				_, err := io.Copy(io.Discard, r)
				return restored(), err
			})
			if err == nil {
				success.Add(1)
			} else if err != ErrApproval {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if success.Load() != 1 || calls.Load() != 1 {
		t.Fatal("double execution", success.Load(), calls.Load())
	}
}

func TestRootOnlyAArch64CanChangePoolWithoutNetwork(t *testing.T) {
	f := newFixture(t)
	c := capture()
	c.Instance.Arch = "aarch64"
	c.Instance.ExpandedDevices = map[string]map[string]string{"root": c.Instance.ExpandedDevices["root"]}
	c.Instance.ManagedVolumes = nil
	c.Instance.ReviewedSnapshots = []string{}
	c.Caps.Dependent, c.Caps.NICDisconnect = false, false
	raw := gzipData(t, tarData(t, files()[:9]))
	var out bytes.Buffer
	if _, err := f.store.Export(t.Context(), c, f.key, feed(raw), &out); err != nil {
		t.Fatal(err)
	}
	v, err := f.store.Verify(t.Context(), &out, f.pub)
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	r := receiver()
	r.Candidate.Pool = "new_pool"
	r.Pools = []string{"new_pool"}
	r.Arch, r.Bridge = "aarch64", ""
	r.OVS = nil
	r.TUNAllowed, r.DisconnectedNICAllowed = false, false
	r.Caps = c.Caps
	p, err := v.Preflight(r)
	if err != nil {
		t.Fatal(err)
	}
	_, err = v.Restore(t.Context(), Approval{p.Reference, true}, func(context.Context) (Receiver, error) { return r, nil },
		func(_ context.Context, args []string, in io.Reader) (Instance, error) {
			if slices.Contains(args, "--device") || !slices.Contains(args, "new_pool") {
				t.Fatal("fabricated NIC or lost pool remap")
			}
			g, err := io.ReadAll(in)
			if err != nil || !bytes.Equal(g, raw) {
				t.Fatal("modified bytes")
			}
			i := c.Instance
			i.Name = r.Candidate.name()
			i.ExpandedConfig[ownerKey] = r.Candidate.Marker
			i.ExpandedConfig["volatile.uuid"] = newUUID
			i.ExpandedDevices["root"]["pool"] = r.Candidate.Pool
			return i, nil
		})
	if err != nil {
		t.Fatal(err)
	}
}

// A successful staging digest and target probe cannot vouch for a later
// disk read. Simulate a same-length readback fault after the import begins.
func TestRestoreChecksActualImportStream(t *testing.T) {
	f := newFixture(t)
	v := f.verified(t)
	a := approved(t, v)
	stage := v.state.f
	calls := 0
	run := func(_ context.Context, _ []string, in io.Reader) (Instance, error) {
		calls++
		var first [1]byte
		if _, err := io.ReadFull(in, first[:]); err != nil || first[0] != f.native[0] {
			t.Fatal("unexpected first byte", err)
		}
		last := len(f.native) - 1
		if _, err := stage.WriteAt([]byte{f.native[last] ^ 1}, int64(last)); err != nil {
			t.Fatal(err)
		}
		rest, err := io.ReadAll(in)
		if err != nil || len(rest) != last || rest[last-1] == f.native[last] {
			t.Fatal("did not exercise a full-length, changed import stream", err)
		}
		return restored(), nil // Adapter reports success despite changed bytes.
	}
	if id, err := v.Restore(t.Context(), a, probe, run); err != ErrReconcile || id != (Identity{}) {
		t.Fatal("accepted a changed import stream", err)
	}
	if _, err := v.Restore(t.Context(), a, probe, run); err != ErrApproval || calls != 1 {
		t.Fatal("retried an uncertain import")
	}
	assertEmpty(t, f.store)
}
