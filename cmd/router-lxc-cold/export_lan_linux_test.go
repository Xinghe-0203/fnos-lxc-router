package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"os"
	"testing"
	"time"

	"fnos-router/internal/guest"
	"fnos-router/internal/lxcportable"
	"fnos-router/internal/lxcportable/coldlan"
)

// As for ordinary Export, substitute only the shifted source fixture.
// The real scanner + canonical measurement run in lxcportable's tests.
func (s model) ExportLAN(ctx context.Context, src lxcportable.Source, id string, key ed25519.PrivateKey, out io.Writer, reviewed guest.Network) (lxcportable.Manifest, lxcportable.LANFileDigests, error) {
	n, d, err := coldlan.StaticPair(reviewed)
	if err != nil || len(s.sourcePair) != 1 || s.sourcePair[0] != [2]string{n, d} {
		return lxcportable.Manifest{}, lxcportable.LANFileDigests{}, coldlan.ErrLayout
	}
	m, err := s.Export(ctx, src, id, key, out)
	files := lxcportable.LANFileDigests{Network: sum([]byte(s.sourcePair[0][0])), DHCP: sum([]byte(s.sourcePair[0][1]))}
	if s.badMeasurement {
		files.Network = m.SHA256
	}
	return m, files, err
}

func sourceFixture(t *testing.T) *fixture {
	t.Helper()
	var p lanPlan
	raw, err := os.ReadFile("../../internal/testdata/service-policy.json")
	must(t, err)
	must(t, json.Unmarshal(raw, &p))
	n, d, err := guest.InitialLAN(p.Source)
	must(t, err)
	x := base(t, "export", [2]string{n, d})
	x.req.Action, x.req.Version, x.req.OperatorSourceLAN = "export-lan", 3, &p.Source
	x.write("request.json", encode(x.req))
	return x
}

func TestExportLANSourceReceiptToSeparateReceiver(t *testing.T) {
	x := sourceFixture(t)
	for _, verb := range []string{"review-export-lan", "export-lan"} {
		if !known([]string{verb}) || known([]string{verb, "--force"}) {
			t.Fatal("unexpected argument policy", verb)
		}
	}
	for _, verb := range []string{"review-export", "export", "verify", "restore", "preview-lan", "review-lan", "restore-lan", "export-lan"} {
		if x.do(verb) == nil || x.controller.inspect != 0 {
			t.Fatal("wrong operation or unreviewed commit reached source", verb)
		}
	}
	must(t, x.do("review-export-lan"))
	x.absent(ticket + ".cold")
	x.absent(ticket + ".receipt")
	b := x.read(ticket + ".review")
	var p review
	if !decode(b, &p) || p.SourceFiles == nil || p.SourceFiles.Network != sum([]byte(x.sourcePair[0][0])) ||
		p.SourceFiles.DHCP != sum([]byte(x.sourcePair[0][1])) || p.Source == "" || p.Artifact != sum(x.wire) ||
		p.Manifest.SHA256 != x.controller.expectedDigest || p.Derived != nil || !bytes.Equal(encode(p.Request), encode(x.req)) {
		t.Fatal("incomplete source review")
	}
	if x.do("export-lan") == nil {
		t.Fatal("missing independent approval")
	}
	x.absent(".pending")
	x.allow()
	must(t, x.do("export-lan"))
	var result receipt
	raw := x.read(ticket + ".receipt")
	archive := x.read(ticket + ".cold")
	if !decode(raw, &result) || result.Result != "exported-with-lan-evidence" || result.Approved != sum(b) ||
		!bytes.Equal(encode(result.Review), b) || !bytes.Equal(archive, x.wire) || sum(archive) != result.Review.Artifact ||
		x.controller.lock != 2 || x.controller.receiver != 0 || x.controller.stage != 0 {
		t.Fatal("source receipt or final wire not bound to both locked captures")
	}
	for _, name := range []string{".review", ".receipt", ".cold"} {
		st, err := os.Stat(x.path(ticket + name))
		must(t, err)
		if st.Mode() != 0400 {
			t.Fatal("non-private record")
		}
	}
	if bytes.Contains(raw, x.key.Seed()) || bytes.Contains(raw, x.read("host.pin")) || bytes.Contains(raw, []byte(x.payload)) ||
		bytes.Contains(archive, []byte(x.req.OperatorSourceLAN.MAC)) || x.do("export-lan") == nil {
		t.Fatal("leak or replay")
	}
	x.absent(".pending")
	x.absent(ticket + ".part")

	// Manually carry only independently checked fields from the completed
	// source record into a separate v2 operator request. No receipt import.
	y := lanFixture(t, false)
	src := result.Review
	r := &y.req
	r.Ticket = "fff456789abcdeff123456789abcdeff"
	host := bytes.Repeat([]byte{13}, 32)
	y.write("host.pin", host)
	y.write("source.pub", x.read("source.pub"))
	r.Host, r.Signer, r.Artifact = sum(host), src.Request.Signer, src.Artifact
	r.SourceID, r.SourceBinding, r.Revision, r.Rootfs = src.Manifest.SourceID, src.Manifest.SourceBinding, src.Manifest.Revision, src.Manifest.SHA256
	r.LAN.Source, r.LAN.SourceSHA256 = *src.Request.OperatorSourceLAN, src.SourceFiles.Network
	y.write(r.Artifact+".incoming", archive)
	y.write("request.json", encode(*r))
	must(t, y.do("review-lan"))
	y.write(r.Ticket+".allow", []byte("APPROVE restore-lan "+sum(y.read(r.Ticket+".review"))+"\n"))
	must(t, y.do("restore-lan"))
	var got receipt
	if !decode(y.read(r.Ticket+".receipt"), &got) || got.Result != "prepared-lan-only" ||
		got.Review.SourceFiles != nil || got.Review.Manifest != src.Manifest || got.Review.Derived == nil ||
		!bytes.Equal(archive, x.read(ticket+".cold")) || !bytes.Equal(raw, x.read(ticket+".receipt")) {
		t.Fatal("source and receiver evidence mixed or original changed")
	}
}

func TestExportLANInvalidReviewAndLegacyFallback(t *testing.T) {
	for _, name := range []string{"v1", "v2", "old-action", "missing-source", "target", "digest-in-request", "receiver", "running", "attached", "stale", "invalid-mac", "custom", "bad-measurement"} {
		t.Run(name, func(t *testing.T) {
			x := sourceFixture(t)
			switch name {
			case "v1":
				x.req.Version = 1
			case "v2":
				x.req.Version = 2
			case "old-action":
				x.req.Action, x.req.Version = "export", 1
			case "missing-source":
				x.req.OperatorSourceLAN = nil
			case "target":
				x.req.LAN = &lanPlan{}
			case "receiver":
				x.req.UID = 700000
			case "running":
				x.controller.e.State = "running"
			case "attached":
				x.controller.e.NoNIC = false
			case "stale":
				x.req.OperatorSourceLAN.Address = "10.91.1.15/24"
			case "invalid-mac":
				x.req.OperatorSourceLAN.MAC = ""
			case "custom":
				x.sourcePair[0][1] += "# local policy\n"
			case "bad-measurement":
				x.badMeasurement = true
			}
			raw := encode(x.req)
			if name == "digest-in-request" {
				raw = bytes.Replace(raw, []byte(`"operatorSourceLAN":{`), []byte(`"operatorSourceLAN":{"sourceNetworkSHA256":"injected",`), 1)
			}
			x.write("request.json", raw)
			for _, verb := range []string{"review-export", "export", "verify", "restore", "preview-lan", "review-lan", "restore-lan", "review-export-lan", "export-lan"} {
				err := x.do(verb)
				if err == nil || (name == "custom" && verb == "review-export-lan" && !errors.Is(err, unsupportedSourceLAN)) {
					t.Fatal("bad protocol, evidence or refusal", verb, err)
				}
			}
			for _, suffix := range []string{".review", ".receipt", ".part", ".cold"} {
				x.absent(ticket + suffix)
			}
			x.absent(".pending")
			if name == "invalid-mac" && x.controller.inspect != 0 {
				t.Fatal("malformed local request reached controller")
			}
			if name != "custom" {
				return
			}
			// A separate normal export accepts the custom files and creates no LAN record.
			x.req.Action, x.req.Version, x.req.OperatorSourceLAN = "export", 1, nil
			x.req.Ticket = "abc456789abcdeff123456789abcdeff"
			x.write("request.json", encode(x.req))
			must(t, x.do("review-export"))
			b := x.read(x.req.Ticket + ".review")
			x.write(x.req.Ticket+".allow", []byte("APPROVE export "+sum(b)+"\n"))
			must(t, x.do("export"))
			var result receipt
			if !decode(x.read(x.req.Ticket+".receipt"), &result) || result.Result != "exported" ||
				bytes.Contains(b, []byte("sourceFiles")) || bytes.Contains(b, []byte("operatorSourceLAN")) ||
				!bytes.Contains(x.read(x.req.Ticket+".cold"), []byte("# local policy\n")) {
				t.Fatal("ordinary v1 export changed")
			}
		})
	}
}

func TestExportLANRequiresExactApproval(t *testing.T) {
	for _, name := range []string{"wrong-verb", "old-review", "wrong-mac", "no-evidence", "rootfs-as-file", "stale-dhcp", "expired", "replaced-request", "changed-revision"} {
		t.Run(name, func(t *testing.T) {
			x := sourceFixture(t)
			must(t, x.do("review-export-lan"))
			var p review
			if !decode(x.read(ticket+".review"), &p) {
				t.Fatal("missing review")
			}
			switch name {
			case "old-review":
				p.Request.Action, p.Request.Version, p.Request.OperatorSourceLAN, p.SourceFiles = "export", 1, nil, nil
			case "wrong-mac":
				p.Request.OperatorSourceLAN.MAC = "02:00:00:00:01:19"
			case "no-evidence":
				p.SourceFiles = nil
			case "rootfs-as-file":
				p.SourceFiles.Network = p.Manifest.SHA256
			case "stale-dhcp":
				p.SourceFiles.DHCP = p.SourceFiles.Network
			case "expired":
				x.now = x.now.Add(ttl * time.Second)
			case "replaced-request":
				x.write("request.json", encode(x.req))
			case "changed-revision":
				x.controller.e.Revision += 2
			}
			x.write(ticket+".review", encode(p))
			x.allow()
			if name == "wrong-verb" {
				x.write(ticket+".allow", []byte("APPROVE export "+sum(encode(p))+"\n"))
			}
			if x.do("export-lan") == nil || x.controller.lock != 1 {
				t.Fatal("changed approval reached capture")
			}
			x.absent(".pending")
			x.absent(ticket + ".cold")
			x.absent(ticket + ".receipt")
		})
	}
}

func TestExportLANRecheckBeforeNoReplacePublish(t *testing.T) {
	for _, name := range []string{"changed-network", "changed-dhcp", "changed-payload", "changed-measurement-only", "identity", "destination", "expiry"} {
		t.Run(name, func(t *testing.T) {
			x := sourceFixture(t)
			must(t, x.do("review-export-lan"))
			x.allow()
			switch name {
			case "changed-network":
				x.sourcePair[0][0] += "# changed\n"
			case "changed-dhcp":
				x.sourcePair[0][1] += "# changed\n"
			case "changed-payload":
				x.payload = "DISTRIB_ID='changed'\n"
			case "changed-measurement-only":
				x.badMeasurement = true
			case "identity":
				x.controller.drift = true
			case "destination":
				x.controller.onLease = func() { x.write(ticket+".cold", []byte("existing")) }
			case "expiry":
				x.controller.onLease = func() { x.now = x.now.Add(ttl * time.Second) }
			}
			if !errors.Is(x.do("export-lan"), pending) || !bytes.Equal(x.read(".pending"), x.read(ticket+".review")) || !errors.Is(x.do("export-lan"), pending) {
				t.Fatal("uncertain outcome lost barrier or was replayed")
			}
			x.absent(ticket + ".receipt")
			if name == "destination" {
				if string(x.read(ticket+".cold")) != "existing" {
					t.Fatal("overwrote existing archive")
				}
			} else {
				x.absent(ticket + ".cold")
			}
		})
	}
}
