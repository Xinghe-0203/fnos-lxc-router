package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"fnos-router/internal/downloads"
)

// This developer-only command can explain a refusal, never approve a seed.
// No external key override, wall-clock exception, cache write or guest action.
type sourceReport struct {
	Scope               string `json:"scope"`
	Filename            string `json:"filename"`
	SHA256              string `json:"sha256"`
	EmbeddedRecord      string `json:"embeddedRecord"`
	SignatureMath       string `json:"signatureMath"`
	EmbeddedKeySHA256   string `json:"embeddedKeySHA256,omitempty"`
	ValidFromUTC        string `json:"validFromUTC,omitempty"`
	ExpiresUTC          string `json:"expiresUTC,omitempty"`
	PublisherVerified   bool   `json:"publisherVerified"`
	FirstDiskAuthorized bool   `json:"firstDiskAuthorized"`
}

func auditSource(id, input string, out, diag io.Writer) int {
	report, err := readSource(id, input)
	if err != nil {
		fmt.Fprintln(diag, "原厂输入、固定摘要或记录不匹配，拒绝使用。")
		return 1
	}
	if json.NewEncoder(out).Encode(report) != nil {
		return 1
	}
	fmt.Fprintln(diag, "没有独立的发布者认证；不能将此介质用于新装根盘。")
	return 3
}

func readSource(id, input string) (sourceReport, error) {
	a, err := downloads.PinnedFirmware(id)
	p, ok := profiles[id]
	name := "istoreos-" + p.version + "-x86-64-squashfs-combined.img.gz"
	if err != nil || !ok || a.Version != p.version || filepath.Base(input) != name ||
		a.URL != "https://fw.koolcenter.com/iStoreOS/x86_64/"+name {
		return sourceReport{}, downloads.ErrUnknown
	}
	before, err := os.Lstat(input)
	if err != nil || !before.Mode().IsRegular() || before.Size() != a.Size {
		return sourceReport{}, downloads.ErrSize
	}
	f, err := os.OpenFile(input, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return sourceReport{}, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !os.SameFile(before, st) {
		return sourceReport{}, downloads.ErrFormat
	}
	report, err := examine(a, f)
	if err != nil {
		return sourceReport{}, err
	}
	after, err := os.Lstat(input)
	if err != nil || !os.SameFile(before, after) || after.Size() != a.Size || !after.ModTime().Equal(before.ModTime()) {
		return sourceReport{}, downloads.ErrFormat
	}
	report.Filename = name
	return report, nil
}

// Match the full catalog digest BEFORE examining the release-specific layout.
// Pure Ed25519 (not Ed25519ph) needs the original message. Only for the 24
// release do we keep one bounded, private snapshot, never mmap an editable file.
func examine(a downloads.Artifact, src io.Reader) (sourceReport, error) {
	const trailer = 532 // two ucert records and the 16-byte FWx0 footer
	if a.Size <= trailer || a.Size > 241428616 {
		return sourceReport{}, downloads.ErrSize
	}
	r := sourceReport{Scope: "offline-source-audit-only", SHA256: a.SHA256}
	h := sha256.New()
	in := io.TeeReader(src, h)
	var body []byte
	switch a.ID {
	case "istoreos-24-x86-64":
		body = make([]byte, a.Size-trailer)
		if _, err := io.ReadFull(in, body); err != nil {
			return sourceReport{}, downloads.ErrSize
		}
	case "istoreos-x86-64":
		if _, err := io.CopyN(io.Discard, in, a.Size-trailer); err != nil {
			return sourceReport{}, downloads.ErrSize
		}
	default:
		return sourceReport{}, downloads.ErrUnknown
	}
	var tail [trailer]byte
	if _, err := io.ReadFull(in, tail[:]); err != nil {
		return sourceReport{}, downloads.ErrSize
	}
	var extra [1]byte
	if n, e := src.Read(extra[:]); n != 0 || e != io.EOF || fmt.Sprintf("%x", h.Sum(nil)) != a.SHA256 {
		return sourceReport{}, downloads.ErrChecksum
	}
	fwx := string(tail[516:520]) == "FWx0"
	if body == nil && !fwx {
		r.EmbeddedRecord, r.SignatureMath = "no-FWx0-trailer", "not-applicable"
		return r, nil
	}
	if body == nil || !fwx || binary.BigEndian.Uint32(tail[528:]) != trailer {
		return sourceReport{}, downloads.ErrFormat
	}

	// Exact 24.10.8-2026073111 only, NOT a general-purpose ucert parser.
	// Two fixed usign records enclose a signed 192-byte blobmsg. The signed
	// key came from this very file: consistency is NOT independent trust.
	decode := base64.StdEncoding.Strict().DecodeString
	key, e1 := decode(string(tail[295:351]))
	cert, e2 := decode(string(tail[58:158]))
	image, e3 := decode(string(tail[414:514]))
	if e1 != nil || e2 != nil || e3 != nil || len(key) != 42 || len(cert) != 74 || len(image) != 74 ||
		string(key[:2]) != "Ed" || !bytes.Equal(key[:10], cert[:10]) || !bytes.Equal(key[:10], image[:10]) ||
		!ed25519.Verify(key[10:], tail[164:356], cert[10:]) || !ed25519.Verify(key[10:], body, image[10:]) {
		return sourceReport{}, downloads.ErrFormat
	}
	start := binary.BigEndian.Uint64(tail[212:220])
	end := binary.BigEndian.Uint64(tail[236:244])
	// Compare to the earliest possible instant on the published release day
	// (China Standard Time), not to the operator's adjustable system clock.
	if start == 0 || start >= end || end >= uint64(time.Date(2026, 7, 30, 16, 0, 0, 0, time.UTC).Unix()) {
		return sourceReport{}, downloads.ErrFormat
	}
	r.EmbeddedRecord = "FWx0-ucert-expired-before-release"
	r.SignatureMath = "self-signed-certificate-and-image-match-embedded-key-only"
	r.EmbeddedKeySHA256 = fmt.Sprintf("%x", sha256.Sum256(key[10:]))
	r.ValidFromUTC = time.Unix(int64(start), 0).UTC().Format(time.RFC3339)
	r.ExpiresUTC = time.Unix(int64(end), 0).UTC().Format(time.RFC3339)
	return r, nil
}
