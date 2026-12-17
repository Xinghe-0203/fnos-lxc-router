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

// Exercise the user-facing verifier with a separately constructed v1 stream.
// No privileged receiver is used and no annotation data goes in the receipt.
func TestVerifyGuestUserAttrs(t *testing.T) {
	const safe = `{"user.comment":"Zml4dHVyZS1wZXJzb25hbC1ub3Rl","user.tags":""}`
	for _, tc := range []struct {
		name, record string
		count        int
		valid        bool
	}{
		{"canonical", safe, 2, true},
		{"missing-count", safe, 0, false},
		{"wrong-count", safe, 1, false},
		{"unsupported-control", `{"user.overlay.opaque":"eQ=="}`, 1, false},
		{"unsupported-acl", `{"system.posix_acl_default":"AQ=="}`, 1, false},
		{"duplicate", `{"user.tags":"","user.tags":""}`, 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := base(t, "verify")
			x.realRestore = true
			orig, entries, size := fixtureTar(t, x.payload)
			raw := bytes.NewBuffer(orig[:len(orig)-1024])
			w := tar.NewWriter(raw)
			must(t, w.WriteHeader(&tar.Header{Name: "usr", Typeflag: tar.TypeDir, Mode: 0755, Format: tar.FormatPAX,
				ModTime: time.Unix(1700000000, 123456789).UTC(), PAXRecords: map[string]string{"FNOS.userAttrs": tc.record}}))
			must(t, w.Close())
			m := lxcportable.Manifest{SourceID: x.req.SourceID, SourceBinding: x.req.SourceBinding, Revision: x.req.Revision,
				Arch: runtime.GOARCH, SHA256: sum(raw.Bytes()), TarBytes: int64(raw.Len()), DataBytes: size, Entries: entries + 1, UserAttrs: tc.count}
			data, err := json.Marshal(m)
			must(t, err)
			head := binary.BigEndian.AppendUint32([]byte("fnos-router/native-lxc-rootfs/v1\n"), uint32(len(data)))
			head = append(head, data...)
			wire := append(append(head, ed25519.Sign(x.key, head)...), raw.Bytes()...)
			x.req.Rootfs = m.SHA256
			x.req.Artifact = sum(wire)
			x.write(x.req.Artifact+".incoming", wire)
			x.write("request.json", encode(x.req))
			if err := x.do("verify"); (err == nil) != tc.valid || x.controller.receiver != 0 || x.controller.stage != 0 {
				t.Fatal("unexpected CLI verification", err)
			}
			x.absent(ticket + ".review")
			if !tc.valid {
				x.absent(ticket + ".receipt")
				return
			}
			var r receipt
			b := x.read(ticket + ".receipt")
			if !decode(b, &r) || r.Result != "verified-only" || r.Review.Manifest != m || r.Review.Artifact != x.req.Artifact ||
				bytes.Contains(b, []byte("Zml4dHVyZS1wZXJzb25hbC1ub3Rl")) || bytes.Contains(b, []byte("user.comment")) {
				t.Fatal("receipt not bounded to verified inventory")
			}
		})
	}
}
