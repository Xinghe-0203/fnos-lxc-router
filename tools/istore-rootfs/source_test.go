package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"

	"fnos-router/internal/downloads"
)

// Generate only the fields consumed after the full-file pin check. Neither a
// real firmware image nor a trust anchor is distributed with the tests.
func syntheticRecord() []byte {
	body := []byte("offline fixture")
	var tail [532]byte
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	header := []byte("Ed12345678")
	binary.BigEndian.PutUint64(tail[212:], 0x6801f171)
	binary.BigEndian.PutUint64(tail[236:], 0x69e324f1)
	write := func(offset int, b []byte) {
		base64.StdEncoding.Encode(tail[offset:], append(header, b...))
	}
	write(295, key.Public().(ed25519.PublicKey))
	write(58, ed25519.Sign(key, tail[164:356]))
	write(414, ed25519.Sign(key, body))
	copy(tail[516:], "FWx0")
	binary.BigEndian.PutUint32(tail[528:], 532)
	return append(body, tail[:]...)
}

func TestSourceEvidenceNeverApproves(t *testing.T) {
	data := syntheticRecord()
	a := downloads.Artifact{ID: "istoreos-24-x86-64", Size: int64(len(data)), SHA256: fmt.Sprintf("%x", sha256.Sum256(data))}
	r, err := examine(a, bytes.NewReader(data))
	if err != nil || r.ExpiresUTC != "2026-04-18T06:30:09Z" || r.ValidFromUTC != "2025-04-18T06:30:09Z" ||
		r.EmbeddedRecord != "FWx0-ucert-expired-before-release" || r.PublisherVerified || r.FirstDiskAuthorized {
		t.Fatal(r, err)
	}
	for _, b := range [][]byte{append(bytes.Clone(data), 0), data[:len(data)-1]} {
		if _, err := examine(a, bytes.NewReader(b)); err == nil {
			t.Fatal("accepted wrong size")
		}
	}
	for _, pos := range []int{0, 58, 110, 212, 236, 295, 414, 461, 516, 531} {
		changed := bytes.Clone(data)
		if pos == 0 {
			changed[0] ^= 1
		} else {
			changed[len(data)-532+pos] ^= 1
		}
		if _, err := examine(a, bytes.NewReader(changed)); err != downloads.ErrChecksum {
			t.Fatalf("offset %d: expected whole-image mismatch, got %v", pos, err)
		}
		// An updated digest cannot repair inconsistent signature math.
		other := a
		other.SHA256 = fmt.Sprintf("%x", sha256.Sum256(changed))
		if _, err := examine(other, bytes.NewReader(changed)); err != downloads.ErrFormat {
			t.Fatalf("offset %d: record accepted, got %v", pos, err)
		}
	}
	a.ID = "istoreos-x86-64"
	if _, err := examine(a, bytes.NewReader(data)); err == nil {
		t.Fatal("unexpected trailer accepted")
	}
	clear(data)
	a.SHA256 = fmt.Sprintf("%x", sha256.Sum256(data))
	if r, err := examine(a, bytes.NewReader(data)); err != nil || r.EmbeddedRecord != "no-FWx0-trailer" ||
		r.PublisherVerified || r.FirstDiskAuthorized || r.EmbeddedKeySHA256 != "" {
		t.Fatal(r, err)
	}
}

func TestSourceAuditRejectsOtherInputs(t *testing.T) {
	const id = "istoreos-x86-64"
	for _, other := range []string{"", "local-rootfs-x86-64", "local-x86-64", "openwrt-rootfs-x86-64", "openclash-apk"} {
		if _, err := downloads.PinnedFirmware(other); err == nil {
			t.Fatal(other)
		}
	}
	dir := t.TempDir()
	name := filepath.Join(dir, "istoreos-25.12.6-2026112721-x86-64-squashfs-combined.img.gz")
	if err := os.WriteFile(name, []byte("short"), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), filepath.Base(name))
	if err := os.Symlink(name, link); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"-", name, link, name + ".bak"} {
		var out bytes.Buffer
		if auditSource(id, bad, &out, io.Discard) != 1 || out.Len() != 0 {
			t.Fatal("unexpected report")
		}
	}
	if _, e := readSource("istoreos-24-x86-64", name); e != downloads.ErrUnknown {
		t.Fatal("wrong basename", e)
	}
}

func TestSourceAuditPinnedMedia(t *testing.T) {
	for id, env := range map[string]string{"istoreos-24-x86-64": "ISTOREOS_24_FIXTURE", "istoreos-x86-64": "ISTOREOS_25_FIXTURE"} {
		t.Run(id, func(t *testing.T) {
			path := os.Getenv(env)
			if path == "" {
				t.Skip("set " + env + " to the original Legacy firmware")
			}
			a, err := downloads.PinnedFirmware(id)
			if err != nil {
				t.Fatal(err)
			}
			f, err := os.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			r, err := examine(a, f)
			if err != nil || r.PublisherVerified || r.FirstDiskAuthorized || r.SHA256 != a.SHA256 {
				t.Fatal(r, err)
			}
			if id == "istoreos-24-x86-64" {
				if r.EmbeddedKeySHA256 != "4561d4d3554412e878b7dfd9862cd419aa77345fcbf645d512e1b8a4fa8b6971" ||
					r.ExpiresUTC != "2026-04-18T06:30:09Z" || r.ValidFromUTC != "2025-04-18T06:30:09Z" {
					t.Fatal(r)
				}
			} else if r.EmbeddedRecord != "no-FWx0-trailer" || r.SignatureMath != "not-applicable" {
				t.Fatal(r)
			}
		})
	}
}
