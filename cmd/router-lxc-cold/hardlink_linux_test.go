package main

import (
	"archive/tar"
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/json"
	"runtime"
	"testing"
	"time"

	"fnos-router/internal/lxcportable"
)

// Independent signed fixture, through the CLI's real verify command, vault,
// parser and receipt pipeline, without invoking privileged UID remapping.
func TestVerifyHardlinkedWire(t *testing.T) {
	for _, tc := range []struct {
		name, target string
		count        int
		valid        bool
	}{
		{"closed", "bin/sh", 1, true},
		{"escape", "../bin/sh", 1, false},
		{"symlink", "sbin/init", 1, false},
		{"missing-extension", "bin/sh", 0, false},
		{"wrong-count", "bin/sh", 2, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := base(t, "verify")
			x.realRestore = true
			old, entries, size := fixtureTar(t, x.payload)
			raw := bytes.NewBuffer(old[:len(old)-1024]) // replace the two tar terminators
			w := tar.NewWriter(raw)
			must(t, w.WriteHeader(&tar.Header{Name: "usr-alias", Typeflag: tar.TypeLink, Linkname: tc.target,
				Mode: 0755, ModTime: time.Unix(1700000000, 123456789).UTC(), Format: tar.FormatPAX}))
			must(t, w.Close())
			m := lxcportable.Manifest{SourceID: x.req.SourceID, SourceBinding: x.req.SourceBinding, Revision: x.req.Revision,
				Arch: runtime.GOARCH, SHA256: sum(raw.Bytes()), TarBytes: int64(raw.Len()), DataBytes: size, Entries: entries + 1, Hardlinks: tc.count}
			data, e := json.Marshal(m)
			must(t, e)
			head := binary.BigEndian.AppendUint32([]byte("fnos-router/native-lxc-rootfs/v1\n"), uint32(len(data)))
			head = append(head, data...)
			wire := append(append(head, ed25519.Sign(x.key, head)...), raw.Bytes()...)
			x.req.Rootfs = m.SHA256
			x.req.Artifact = sum(wire)
			x.write(x.req.Artifact+".incoming", wire)
			x.write("request.json", encode(x.req))
			err := x.do("verify")
			if (err == nil) != tc.valid || x.controller.receiver != 0 || x.controller.stage != 0 {
				t.Fatal("unexpected CLI verification", err)
			}
			if !tc.valid {
				x.absent(ticket + ".receipt")
				x.absent(ticket + ".review")
				return
			}
			var r receipt
			if !decode(x.read(ticket+".receipt"), &r) || r.Result != "verified-only" || r.Review.Manifest != m || r.Review.Artifact != x.req.Artifact {
				t.Fatal("incomplete verification receipt")
			}
		})
	}
}
