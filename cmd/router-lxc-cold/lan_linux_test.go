package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"fnos-router/internal/guest"
	"fnos-router/internal/lxcportable"
)

// Simulate only the privileged ownership/commit callback, as for v1.
// Real source authentication, LAN derivation and exact comparisons run here;
// another test drives the production Store.RestoreLAN into a busy receiver.
func (s model) RestoreLAN(ctx context.Context, in io.Reader, key ed25519.PublicKey, approved lxcportable.LANReview, c lxcportable.LANChange, dest lxcportable.Destination, mp lxcportable.Mapping) error {
	got, err := s.Store.ReviewLAN(ctx, in, key, approved.Source, c)
	if err != nil || got != approved {
		return denied
	}
	return dest.WithPreparedMapping(ctx, got.UnsignedRootfsSHA256, mp.UIDBase, mp.GIDBase, func(string) error { return nil })
}

func lanFixture(t *testing.T, custom bool) *fixture {
	t.Helper()
	var p lanPlan
	raw, err := os.ReadFile("../../internal/testdata/service-policy.json")
	must(t, err)
	must(t, json.Unmarshal(raw, &p))
	before, dhcp, err := guest.InitialLAN(p.Source)
	must(t, err)
	p.SourceSHA256 = sum([]byte(before)) // before the synthetic source packet
	after, _, err := guest.InitialLAN(p.Target)
	must(t, err)
	if custom {
		dhcp += "# not the canonical pair\n"
	}
	x := base(t, "restore", [2]string{before, dhcp})
	x.req.Version, x.req.Action, x.req.LAN = 2, "restore-lan", &p
	x.write("request.json", encode(x.req))
	target, _, _ := fixtureTar(t, x.payload, [2]string{after, dhcp})
	x.controller.expectedDigest = sum(target)
	if x.controller.expectedDigest == x.req.Rootfs {
		t.Fatal("fixture disks must differ")
	}
	return x
}

func TestLANPreviewNoWritesOrAuthentication(t *testing.T) {
	x := lanFixture(t, false)
	// A preview is static validation, not evidence of an authentic backup.
	for _, n := range []string{"host.pin", "source.pub", x.req.Artifact + ".incoming"} {
		must(t, os.Rename(x.path(n), x.path(n+".unavailable")))
	}
	before, err := os.Stat(x.dir)
	must(t, err)
	spool, err := os.Stat(x.path("spool"))
	must(t, err)
	v, err := openVault(x.dir)
	must(t, err)
	must(t, run(t.Context(), "preview-lan", v, nil, nil, nil, io.Discard))
	if len(v.files) != 2 || v.files[0].name != ".lock" || v.files[1].name != "request.json" {
		t.Fatal("preview accessed additional inputs")
	}
	v.close()
	after, err := os.Stat(x.dir)
	must(t, err)
	s, err := os.Stat(x.path("spool"))
	must(t, err)
	if !unchanged(before, after) || !unchanged(spool, s) {
		t.Fatal("preview created temporary or persistent files")
	}
	if x.do("review-lan") == nil || x.do("restore-lan") == nil {
		t.Fatal("preview substituted for verification")
	}
	x.absent(ticket + ".review")
	x.absent(ticket + ".receipt")
	x.absent(".pending")
}

func TestLANIndependentUnsignedApproval(t *testing.T) {
	x := lanFixture(t, false)
	must(t, x.do("preview-lan"))
	if x.do("restore-lan") == nil {
		t.Fatal("preview authorized restore")
	}
	must(t, x.do("review-lan"))
	b := x.read(ticket + ".review")
	var p review
	if !decode(b, &p) || p.Request.Version != 2 || p.Request.Action != "restore-lan" || p.Derived == nil || p.Manifest.SHA256 != x.req.Rootfs ||
		p.Artifact != sum(x.wire) || p.Derived.Rootfs != x.controller.expectedDigest || p.Derived.Entries != p.Manifest.Entries ||
		p.Derived.TargetSHA256 != sum([]byte(p.Derived.Network)) || len(p.Derived.Changes) != 3 || p.Expires-p.Created != ttl {
		t.Fatal("missing or incorrect derived review")
	}
	if x.controller.stage != 0 || x.controller.readbacks != 0 || x.do("review-lan") == nil || !bytes.Equal(b, x.read(ticket+".review")) {
		t.Fatal("review wrote a disk or overwrote a record")
	}
	if x.do("restore-lan") == nil {
		t.Fatal("missing separate approval")
	}
	x.absent(".pending")
	x.allow()
	must(t, x.do("restore-lan"))
	out := x.read(ticket + ".receipt")
	var result receipt
	if !decode(out, &result) || result.Result != "prepared-lan-only" || result.Approved != sum(b) || !bytes.Equal(encode(result.Review), b) || !hexValue(result.Prepared, 64) {
		t.Fatal("receipt not pinned to exactly the reviewed plan")
	}
	c := x.controller
	if c.inspect != 0 || c.lock != 0 || c.receiver != 2 || c.stage != 1 || c.populated != 1 || c.readbacks != 1 {
		t.Fatal("unexpected lifecycle or missing readback")
	}
	if x.do("restore-lan") == nil || c.stage != 1 || !bytes.Equal(out, x.read(ticket+".receipt")) || !bytes.Equal(x.wire, x.read(x.req.Artifact+".incoming")) {
		t.Fatal("replay or changed source")
	}
	x.absent(".pending")
	x.absent(ticket + ".cold")
}

func TestLANRejectInvalidProtocolOrArchive(t *testing.T) {
	for _, name := range []string{"v1", "old-action", "missing-lan", "missing-pin", "wrong-pin", "invalid-target", "no-op", "duplicate", "extra", "custom-dhcp", "busy", "corrupt", "bad-mapping"} {
		t.Run(name, func(t *testing.T) {
			x := lanFixture(t, name == "custom-dhcp")
			switch name {
			case "v1":
				x.req.Version = 1
			case "old-action":
				x.req.Action = "restore"
				x.req.Version = 1
			case "missing-lan":
				x.req.LAN = nil
			case "missing-pin":
				x.req.LAN.SourceSHA256 = ""
			case "wrong-pin":
				x.req.LAN.SourceSHA256 = x.req.Rootfs
			case "invalid-target":
				x.req.LAN.Target.Gateway = x.req.LAN.Source.Gateway
			case "no-op":
				x.req.LAN.Target = x.req.LAN.Source
			case "bad-mapping":
				x.req.GID = 0
			case "busy":
				x.controller.occupied = true
			case "corrupt":
				x.wire[len(x.wire)-1] ^= 1
				x.write(x.req.Artifact+".incoming", x.wire)
			}
			b := encode(x.req)
			if name == "duplicate" {
				b = bytes.Replace(b, []byte("\"lan\":{"), []byte("\"lan\":{\"sourceNetworkSHA256\":\"stale\","), 1)
			}
			if name == "extra" {
				b = bytes.Replace(b, []byte("\"target\":{"), []byte("\"target\":{\"bridge\":\"forbidden\","), 1)
			}
			x.write("request.json", b)
			previewOK := name == "custom-dhcp" || name == "busy" || name == "corrupt"
			if (x.do("preview-lan") == nil) != previewOK {
				t.Fatal("preview/body validation boundaries")
			}
			for _, verb := range []string{"verify", "restore", "review-lan", "restore-lan"} {
				if x.do(verb) == nil {
					t.Fatal("accepted invalid input", verb)
				}
			}
			if x.controller.stage != 0 {
				t.Fatal("unexpected staging")
			}
			x.absent(ticket + ".receipt")
			x.absent(ticket + ".review")
			x.absent(".pending")
		})
	}
}

func TestLANRejectOldAndModifiedApprovals(t *testing.T) {
	for _, name := range []string{"v1-review", "v1-receipt", "v1-restored-receipt", "wrong-verb", "stale", "clock-back", "digest", "edit", "target-bytes", "missing-evidence", "source-swap", "changed-receiver", "occupied", "existing-receipt"} {
		t.Run(name, func(t *testing.T) {
			x := lanFixture(t, false)
			if strings.HasPrefix(name, "v1-") {
				old := x.req
				old.Version, old.Action, old.LAN = 1, "restore", nil
				if name == "v1-receipt" {
					old.Action = "verify"
					old.UID, old.GID = 0, 0
				}
				x.write("request.json", encode(old))
				derived := x.controller.expectedDigest
				x.controller.expectedDigest = old.Rootfs
				must(t, x.do("verify"))
				if name == "v1-restored-receipt" {
					x.write(ticket+".allow", []byte("APPROVE restore "+sum(x.read(ticket+".review"))+"\n"))
					must(t, x.do("restore"))
				}
				x.controller.expectedDigest = derived
				x.write("request.json", encode(x.req))
				if strings.HasSuffix(name, "-receipt") {
					// Exercise receipt-as-review parsing, not just the old filename guard.
					must(t, os.Rename(x.path(ticket+".receipt"), x.path(ticket+".review")))
				}
			} else {
				must(t, x.do("review-lan"))
			}
			b := x.read(ticket + ".review")
			switch name {
			case "digest", "edit", "target-bytes", "missing-evidence":
				var p review
				if !decode(b, &p) {
					t.Fatal("invalid synthetic review")
				}
				switch name {
				case "digest":
					p.Derived.Rootfs = x.req.Rootfs
				case "edit":
					p.Derived.Changes[0].Line++
				case "target-bytes":
					p.Derived.Network += "\n"
				case "missing-evidence":
					p.Derived = nil
				}
				x.write(ticket+".review", encode(p))
			case "stale":
				x.now = x.now.Add(ttl * time.Second)
			case "clock-back":
				x.now = x.now.Add(-time.Second)
			case "source-swap":
				x.write(x.req.Artifact+".incoming", x.wire)
			case "changed-receiver":
				x.controller.location[0] ^= 1
			case "occupied":
				x.controller.occupied = true
			case "existing-receipt":
				x.write(ticket+".receipt", []byte("previous result"))
			}
			// Even approval matching forged/old data must fail fresh comparison.
			x.allow()
			if name == "wrong-verb" {
				x.write(ticket+".allow", []byte("APPROVE restore "+sum(b)+"\n"))
			}
			stages, readbacks := x.controller.stage, x.controller.readbacks
			if x.do("restore-lan") == nil || x.controller.stage != stages || x.controller.readbacks != readbacks {
				t.Fatal("unreviewed LAN operation crossed barrier")
			}
			if name == "existing-receipt" && string(x.read(ticket+".receipt")) != "previous result" {
				t.Fatal("receipt replaced")
			}
			x.absent(".pending")
		})
	}
}

func TestLANUncertainCommitRetainsBarrier(t *testing.T) {
	for _, name := range []string{"busy-after-preflight", "unsafe-empty-root", "expired-under-lock", "swapped-source", "wrong-receipt", "receipt-race"} {
		t.Run(name, func(t *testing.T) {
			x := lanFixture(t, false)
			must(t, x.do("review-lan"))
			x.allow()
			switch name {
			case "busy-after-preflight":
				x.realRestore = true
				x.controller.busy = true
			case "unsafe-empty-root":
				// Real Store rejects the synthetic receiver's empty path before
				// opening any root or attempting ownership translation.
				x.realRestore = true
			case "receipt-race":
				x.controller.touched = func() { x.write(ticket+".receipt", []byte("other")) }
			case "expired-under-lock":
				x.controller.touched = func() { x.now = x.now.Add(ttl * time.Second) }
			case "swapped-source":
				x.controller.touched = func() { x.write(x.req.Artifact+".incoming", x.wire) }
			case "wrong-receipt":
				x.controller.wrongReceipt = true
			}
			if !errors.Is(x.do("restore-lan"), pending) || x.controller.stage != 1 {
				t.Fatal("uncertain outcome not blocked")
			}
			if name != "wrong-receipt" && name != "receipt-race" && x.controller.populated != 0 {
				t.Fatal("untrusted bytes reached staging")
			}
			if !bytes.Equal(x.read(".pending"), x.read(ticket+".review")) || !errors.Is(x.do("restore-lan"), pending) || x.controller.stage != 1 {
				t.Fatal("barrier lost or operation repeated")
			}
			if name == "receipt-race" {
				if string(x.read(ticket+".receipt")) != "other" {
					t.Fatal("racing receipt was replaced")
				}
			} else {
				x.absent(ticket + ".receipt")
			}
		})
	}
}

func TestLANFixedRefusalsAndVerbSeparation(t *testing.T) {
	x := lanFixture(t, false)
	for _, verb := range []string{"verify", "restore", "export", "review-export"} {
		if x.do(verb) == nil {
			t.Fatal("v2 allowed legacy verb", verb)
		}
	}
	for _, verb := range []string{"preview-lan", "review-lan", "restore-lan"} {
		if !known([]string{verb}) || known([]string{verb, "--force"}) {
			t.Fatal("unexpected argument policy", verb)
		}
	}
	pin := x.req.LAN.SourceSHA256
	x.req.LAN.SourceSHA256 = ""
	x.write("request.json", encode(x.req))
	if !errors.Is(x.do("preview-lan"), missingLANPin) {
		t.Fatal("missing source file pin not distinguished")
	}
	x.req.LAN.SourceSHA256 = x.req.Rootfs
	x.write("request.json", encode(x.req))
	if !errors.Is(x.do("review-lan"), unsupportedLAN) {
		t.Fatal("rootfs pin accepted for a single file")
	}
	x.req.LAN.SourceSHA256 = pin
	x.write("request.json", encode(x.req))
	x.controller.occupied = true
	if !errors.Is(x.do("review-lan"), unavailableLAN) {
		t.Fatal("occupied receiver not distinguished")
	}
	bad := lanFixture(t, true)
	if !errors.Is(bad.do("review-lan"), unsupportedLAN) {
		t.Fatal("signed custom DHCP not distinguished")
	}
	for _, d := range []*fixture{x, bad} {
		d.absent(ticket + ".review")
		d.absent(".pending")
		if d.controller.stage != 0 {
			t.Fatal("staging attempted after refusal")
		}
	}
	original := base(t, "restore")
	for _, verb := range []string{"preview-lan", "review-lan", "restore-lan"} {
		if original.do(verb) == nil {
			t.Fatal("v1 allowed LAN verb", verb)
		}
	}
	must(t, original.do("verify"))
	raw := original.read(ticket + ".review")
	if bytes.Contains(raw, []byte("\"lan\"")) || bytes.Contains(raw, []byte("\"unsignedLAN\"")) {
		t.Fatal("legacy wire shape changed")
	}
	original.allow()
	must(t, original.do("restore"))
}

// Simulate a failed anonymous stage before the second wire reaches EOF.
type fullSpool struct{ lxcportable.Store }

func (fullSpool) ReviewLAN(context.Context, io.Reader, ed25519.PublicKey, lxcportable.Manifest, lxcportable.LANChange) (lxcportable.LANReview, error) {
	return lxcportable.LANReview{}, lxcportable.ErrStage
}

func TestLANAnonymousStageFailureNoApproval(t *testing.T) {
	x := lanFixture(t, false)
	v, err := openVault(x.dir)
	must(t, err)
	defer v.close()
	err = run(t.Context(), "review-lan", v, x.controller, func(n int64) transfer {
		return fullSpool{lxcportable.Store{Dir: x.path("spool"), MaxTarBytes: n}}
	}, time.Now, io.Discard)
	if !errors.Is(err, unavailableLAN) || x.controller.receiver != 0 || x.controller.stage != 0 {
		t.Fatal("failed stage not contained", err)
	}
	x.absent(ticket + ".review")
	x.absent(ticket + ".receipt")
	x.absent(".pending")
}
