//go:build linux && amd64

package main

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"testing"
	"time"

	"fnos-router/internal/guest"
	"fnos-router/internal/lxcportable"
)

// Exercise the real CLI operator, approval, signature check, application
// inspection and file I/O. The unprivileged store tests separately exercise
// measurement under a stopped lease and a full temporary-tree round trip.
func (s model) ExportApps(ctx context.Context, src lxcportable.Source, id string, key ed25519.PrivateKey, out io.Writer, network *guest.Network) (m lxcportable.Manifest, a lxcportable.AppData, lan *lxcportable.LANFileDigests, err error) {
	err = src.WithStoppedIdentity(ctx, id, func(_ string, _ [32]byte, _ uint64) error {
		var e error
		m, a, e = s.Store.VerifyApps(ctx, bytes.NewReader(s.wire), key.Public().(ed25519.PublicKey))
		if e != nil {
			return e
		}
		if network != nil {
			n, d, e := guest.InitialLAN(*network)
			if e != nil {
				return e
			}
			lan = &lxcportable.LANFileDigests{Network: sum([]byte(n)), DHCP: sum([]byte(d))}
		}
		if s.badMeasurement {
			a.Core = m.SHA256
		}
		_, e = out.Write(s.wire)
		return e
	})
	return
}

func appsSource(t *testing.T, withLAN bool) *fixture {
	t.Helper()
	x := sourceFixture(t)
	if !withLAN {
		x.req.Action = "export"
		x.req.OperatorSourceLAN = nil
	}
	x.req.Version = 4
	x.write("request.json", encode(x.req))
	var raw bytes.Buffer
	w := tar.NewWriter(&raw)
	m := lxcportable.Manifest{SourceID: sourceID, SourceBinding: sum([]byte("stopped guest")), Revision: 2, Arch: "amd64"}
	add := func(name string, mode int64, s string) {
		kind := byte(tar.TypeReg)
		if s == "" {
			kind = tar.TypeDir
		}
		h := &tar.Header{Name: name, Typeflag: kind, Mode: mode, Size: int64(len(s)), Format: tar.FormatPAX, ModTime: time.Unix(1700000000, 123456789).UTC()}
		must(t, w.WriteHeader(h))
		_, err := io.WriteString(w, s)
		must(t, err)
		m.Entries++
		m.DataBytes += h.Size
	}
	add(".", 0755, "")
	add("bin", 0755, "")
	add("bin/sh", 0755, "fixture")
	add("etc", 0755, "")
	add("etc/config", 0755, "")
	add("etc/config/dhcp", 0600, x.sourcePair[0][1])
	add("etc/config/network", 0600, x.sourcePair[0][0])
	add("etc/config/openclash", 0600, "config openclash 'config'\noption config_path '/etc/openclash/config/secret.yaml'\noption small_flash_memory '0'\n")
	add("etc/init.d", 0755, "")
	add("etc/init.d/openclash", 0755, "inert init")
	add("etc/openclash", 0755, "")
	add("etc/openclash/config", 0755, "")
	add("etc/openclash/config/secret.yaml", 0600, "private test payload")
	add("etc/openclash/core", 0755, "")
	add("etc/openclash/core/clash_meta", 0755, "inert core")
	add("etc/openwrt_release", 0644, "DISTRIB_ID='iStoreOS'\nDISTRIB_RELEASE='24.10.8'\nDISTRIB_REVISION='2026073111'\nDISTRIB_TARGET='x86/64'\nDISTRIB_ARCH='x86_64'\n")
	add("sbin", 0755, "")
	add("sbin/init", 0755, "fixture")
	add("usr", 0755, "")
	add("usr/lib", 0755, "")
	add("usr/lib/opkg", 0755, "")
	add("usr/lib/opkg/status", 0644, "Package: kernel\nVersion: 1\nArchitecture: x86_64\nStatus: install ok installed\n\nPackage: luci-app-openclash\nVersion: 0.48.002\nArchitecture: all\nStatus: install ok installed\n\n")
	add("usr/share", 0755, "")
	add("usr/share/openclash", 0755, "")
	add("usr/share/openclash/openclash.sh", 0755, "inert helper")
	must(t, w.Close())
	m.SHA256, m.TarBytes = sum(raw.Bytes()), int64(raw.Len())
	body, err := json.Marshal(m)
	must(t, err)
	header := binary.BigEndian.AppendUint32([]byte("fnos-router/native-lxc-rootfs/v1\n"), uint32(len(body)))
	header = append(header, body...)
	x.wire = append(append(header, ed25519.Sign(x.key, header)...), raw.Bytes()...)
	return x
}

func appsReceiver(t *testing.T, x *fixture, src review, action string) *fixture {
	t.Helper()
	y := base(t, "restore")
	if action == "restore-lan" {
		y = lanFixture(t, false)
	}
	r := &y.req
	r.Version, r.Action, r.Signer = 4, action, src.Request.Signer
	r.Ticket = "fe0ad56789abcdef0123aa456789cdef"
	y.write("source.pub", x.read("source.pub"))
	y.write("host.pin", bytes.Repeat([]byte{18}, 32))
	r.Host = sum(y.read("host.pin"))
	r.SourceID, r.SourceBinding, r.Revision = src.Manifest.SourceID, src.Manifest.SourceBinding, src.Manifest.Revision
	r.Rootfs, r.Artifact, r.SourceAppData = src.Manifest.SHA256, src.Artifact, src.Apps.SHA256
	if action == "verify" {
		r.UID, r.GID = 0, 0
		y.realRestore = true
	}
	y.controller.expectedDigest = r.Rootfs
	y.wire = x.read(ticket + ".cold")
	y.write(r.Artifact+".incoming", y.wire)
	if r.LAN != nil {
		r.LAN.SourceSHA256 = src.SourceFiles.Network
		change, err := r.LAN.preview()
		must(t, err)
		store := lxcportable.Store{Dir: y.path("spool"), MaxTarBytes: r.Limit}
		d, err := store.ReviewLAN(t.Context(), bytes.NewReader(y.wire), x.pub, src.Manifest, change)
		must(t, err)
		y.controller.expectedDigest = d.UnsignedRootfsSHA256
	}
	y.write("request.json", encode(*r))
	return y
}

func TestColdAppsOperator(t *testing.T) {
	for _, action := range []string{"verify", "restore", "restore-lan"} {
		t.Run(action, func(t *testing.T) {
			lan := action == "restore-lan"
			x := appsSource(t, lan)
			must(t, x.do("review-"+x.req.Action))
			x.allow()
			must(t, x.do(x.req.Action))
			var src receipt
			b := x.read(ticket + ".receipt")
			if !decode(b, &src) || src.Review.Apps == nil || src.Review.Apps.Core != sum([]byte("inert core")) ||
				src.Review.Apps.Profile != sum([]byte("private test payload")) || (src.Review.SourceFiles != nil) != lan ||
				!bytes.Equal(x.wire, x.read(ticket+".cold")) || x.controller.lock != 2 {
				t.Fatal("incomplete source evidence")
			}
			y := appsReceiver(t, x, src.Review, action)
			verb := "verify"
			if lan {
				verb = "review-lan"
			}
			must(t, y.do(verb))
			r := y.req
			want := "verified-only"
			if action != "verify" {
				if y.do(action) == nil {
					t.Fatal("missing approval")
				}
				y.absent(".pending")
				y.write(r.Ticket+".allow", []byte("APPROVE "+action+" "+sum(y.read(r.Ticket+".review"))+"\n"))
				must(t, y.do(action))
				want = "prepared-only"
				if lan {
					want = "prepared-lan-only"
				}
				if y.controller.receiver != 2 || y.controller.stage != 1 || y.controller.readbacks != 1 {
					t.Fatal("wrong target operations")
				}
			} else if y.controller.receiver != 0 || y.controller.stage != 0 {
				t.Fatal("verify touched receiver")
			}
			var dst receipt
			got := y.read(r.Ticket + ".receipt")
			if !decode(got, &dst) || dst.Result != want || dst.Review.Apps == nil || *dst.Review.Apps != *src.Review.Apps ||
				dst.Review.Manifest != src.Review.Manifest || dst.Review.Request.SourceAppData != src.Review.Apps.SHA256 {
				t.Fatal("wrong result or lost evidence")
			}
			for _, data := range [][]byte{got, b} {
				for _, s := range []string{"private test payload", "secret.yaml", "etc/openclash", "inert core", "inert helper"} {
					if bytes.Contains(data, []byte(s)) {
						t.Fatal("sensitive data in receipt")
					}
				}
			}
			y.absent(".pending")
			if y.do(action) == nil {
				t.Fatal("replayed operation")
			}
		})
	}
}

func TestColdAppsOperatorRefusals(t *testing.T) {
	x := appsSource(t, false)
	if x.do("measure-export") == nil {
		t.Fatal("capacity probe substituted for application evidence")
	}
	must(t, x.do("review-export"))
	x.allow()
	must(t, x.do("export"))
	var src receipt
	if !decode(x.read(ticket+".receipt"), &src) || src.Review.Apps == nil {
		t.Fatal("missing evidence")
	}
	for _, tc := range []string{"absent", "mismatch", "legacy", "tamper", "stale-review", "wrong-key", "unauthorized-lan", "old-wire"} {
		t.Run(tc, func(t *testing.T) {
			y := appsReceiver(t, x, src.Review, "restore")
			r := &y.req
			switch tc {
			case "absent":
				r.SourceAppData = ""
			case "mismatch":
				r.SourceAppData = r.Rootfs
			case "legacy":
				r.Version = 1
			case "tamper":
				y.wire[len(y.wire)-1] ^= 1
				y.write(r.Artifact+".incoming", y.wire)
			case "stale-review":
				must(t, y.do("verify"))
				p := y.read(r.Ticket + ".review")
				p = bytes.Replace(p, []byte(src.Review.Apps.Core), []byte(r.Rootfs), 1)
				y.write(r.Ticket+".review", p)
				y.write(r.Ticket+".allow", []byte("APPROVE restore "+sum(p)+"\n"))
				if y.do("restore") == nil || y.controller.stage != 0 {
					t.Fatal("changed review reached target")
				}
				y.absent(".pending")
				return
			case "wrong-key":
				y.write("source.pub", base(t, "verify").read("source.pub"))
				r.Signer = sum(y.read("source.pub"))
			case "unauthorized-lan":
				r.LAN = &lanPlan{}
			case "old-wire":
				z := base(t, "restore")
				z.req.Version, z.req.SourceAppData = 4, r.SourceAppData
				y, r = z, &z.req
			}
			y.write("request.json", encode(*r))
			err := y.do("verify")
			if err == nil || y.controller.receiver != 0 || y.controller.stage != 0 || ((tc == "mismatch" || tc == "old-wire") && !errors.Is(err, unsupportedApps)) {
				t.Fatal("bad state accepted", err)
			}
			y.absent(".pending")
			y.absent(r.Ticket + ".review")
			y.absent(r.Ticket + ".receipt")
		})
	}
	for _, tc := range []string{"preset", "missing-evidence", "recheck"} {
		t.Run(tc, func(t *testing.T) {
			y := appsSource(t, false)
			if tc == "preset" {
				y.req.SourceAppData = src.Review.Apps.SHA256
				y.write("request.json", encode(y.req))
				if y.do("review-export") == nil || y.controller.inspect != 0 {
					t.Fatal("injected source data reached capture")
				}
				return
			}
			must(t, y.do("review-export"))
			if tc == "missing-evidence" {
				var q review
				if !decode(y.read(ticket+".review"), &q) {
					t.Fatal("missing review")
				}
				q.Apps = nil
				y.write(ticket+".review", encode(q))
			} else {
				y.badMeasurement = true
			}
			y.allow()
			err := y.do("export")
			if err == nil || errors.Is(err, pending) != (tc == "recheck") {
				t.Fatal("changed capture accepted or lost barrier", err)
			}
			y.absent(ticket + ".receipt")
			y.absent(ticket + ".cold")
		})
	}
}
