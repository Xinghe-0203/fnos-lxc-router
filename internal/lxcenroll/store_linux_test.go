package lxcenroll

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"fnos-router/internal/lxclocal"
)

// Public data from an ephemeral Node WebCrypto P-256 key and raw ECDSA
// signature (SHA-256 over the UTF-8 prompt). No private key or production ID.
func TestWebCryptoApprovalEncoding(t *testing.T) {
	pin := enrollment{"fnos-router/lxc-pin/v1", strings.Repeat("ab", 16), strings.Repeat("c3", 32), 2,
		"048324356fa76090b8926411844415cba36dc4058972a5aef908a2daec1d2877eb368c778385eb2cb1ec1e07503ba911153608bf128fb9fc9b86caac24e9e6c538"}
	raw, err := json.Marshal(pin)
	must(t, err)
	target, ok := parse(string(raw), "")
	if !ok {
		t.Fatal("rejected raw WebCrypto public key")
	}
	var nonce [32]byte
	for i := range nonce {
		nonce[i] = 0xd4
	}
	until := time.UnixMilli(1797447600000)
	prompt := target.prompt(Start, until, nonce)
	var sig [64]byte
	_, err = hex.Decode(sig[:], []byte("b42dd2c372e0fd36065560aa51a70764ca9404a587e8daf601f712a2c0ad980cb70fe14ff5a1a90a1d9c9f1275b48ba90e82775277d6f19e40909e5b2693e2fe"))
	must(t, err)
	if !target.validSignature(prompt, sig) {
		t.Fatal("WebCrypto fixture no longer matches")
	}
	otherNonce := nonce
	otherNonce[0] ^= 1
	for _, other := range []string{"", prompt + "\n", target.prompt(Stop, until, nonce), target.prompt(Start, until.Add(time.Millisecond), nonce),
		target.prompt(Start, until, otherNonce), strings.Replace(prompt, target.tag, digest("other"), 1)} {
		if target.validSignature(other, sig) {
			t.Fatal("accepted signature on altered prompt")
		}
	}
}

func TestCanonicalEnrollmentAndCheckpoints(t *testing.T) {
	f := newFixture(t, 2)
	pin := f.file(pinName)
	offCurve := strings.Repeat("0", 130)
	for _, bad := range []string{
		pin + "\n", strings.Replace(pin, "{", `{"schema":"fnos-router/lxc-pin/v1",`, 1),
		strings.Replace(pin, "{", `{"extra":true,`, 1), strings.Replace(pin, "schema", "Schema", 1),
		strings.Replace(pin, "/v1", "/v2", 1), strings.Replace(pin, f.op.ID, "../other", 1), strings.Replace(pin, f.op.ID, strings.ToUpper(f.op.ID), 1),
		strings.Replace(pin, f.op.ID, strings.Repeat("0", 32), 1), strings.Replace(pin, hex.EncodeToString(f.op.Identity[:]), strings.Repeat("0", 64), 1),
		strings.Replace(pin, `"revision":2`, `"revision":1`, 1),
		pin[:len(pin)-132] + offCurve + `"}`,
	} {
		if _, ok := parse(bad, ""); ok {
			t.Fatal("accepted malformed or ambiguous enrollment")
		}
	}
	record := receipt{digest(pin), Start, 3, digest("approval")}
	for _, bad := range []receipt{
		{digest("other"), Start, 3, record.Approval}, {record.Enrollment, "create", 3, record.Approval},
		{record.Enrollment, Stop, 3, record.Approval}, {record.Enrollment, Start, 1, record.Approval},
		{record.Enrollment, Stop, 2, record.Approval}, {record.Enrollment, Start, 3, strings.Repeat("0", 64)},
	} {
		b, err := json.Marshal(bad)
		must(t, err)
		if _, ok := parse(pin, string(b)); ok {
			t.Fatal("accepted mismatched checkpoint")
		}
	}
}

func TestRejectUnsafeEnrollmentBeforeNativeRead(t *testing.T) {
	for _, kind := range []string{"absent", "wrong owner", "wrong group", "lost authority", "loose directory", "pin writable", "extra file", "pending", "partial pending", "bad last", "symlink", "hard link", "dir link", "fifo", "oversize", "xattr"} {
		t.Run(kind, func(t *testing.T) {
			f := newFixture(t, 2)
			path := f.path(pinName)
			alt := filepath.Join(filepath.Dir(f.ctl.store.path), "old")
			want := ErrClosed
			switch kind {
			case "absent":
				must(t, os.Remove(path))
			case "wrong owner":
				f.ctl.store.uid++
			case "wrong group":
				f.ctl.store.gid++
			case "lost authority":
				f.ctl.store.trusted = func() bool { return false }
			case "loose directory":
				must(t, os.Chmod(f.ctl.store.path, 0750))
			case "pin writable":
				must(t, os.Chmod(path, 0600))
			case "extra file":
				must(t, os.WriteFile(f.path("second.json"), []byte(f.file(pinName)), 0400))
			case "pending", "partial pending":
				want = ErrHeld
				var raw []byte
				if kind == "pending" {
					raw = []byte("held")
				}
				must(t, os.WriteFile(f.path(pendingName), raw, 0600))
			case "bad last":
				must(t, os.WriteFile(f.path(lastName), []byte("bad"), 0600))
			case "symlink":
				must(t, os.Rename(path, alt))
				must(t, os.Symlink(alt, path))
			case "hard link":
				must(t, os.Link(path, alt))
			case "dir link":
				must(t, os.Rename(f.ctl.store.path, alt))
				must(t, os.Symlink(alt, f.ctl.store.path))
			case "fifo":
				must(t, os.Remove(path))
				must(t, syscall.Mkfifo(path, 0400))
			case "oversize":
				must(t, os.Remove(path))
				must(t, os.WriteFile(path, make([]byte, maxRecord+1), 0400))
			case "xattr":
				must(t, os.Chmod(path, 0600))
				err := syscall.Setxattr(path, "user.ineligible", []byte{1}, 0)
				if errors.Is(err, syscall.ENOTSUP) || errors.Is(err, syscall.EPERM) {
					t.Skip("xattr unavailable")
				}
				must(t, err)
				must(t, os.Chmod(path, 0400))
			}
			f.expect(Start, "", want)
			if f.snapshots != 0 || f.dispatches != 0 || f.prompts != 0 {
				t.Fatal("unsafe enrollment reached native backend")
			}
		})
	}
}

func TestAuthorizationNeverFollowsUnreviewedRevision(t *testing.T) {
	f := newFixture(t, 2)
	f.expect(Start, Running, nil)
	approved := f.file(lastName)
	f.op.Revision += 2 // same disk and state, but touched by a different operator
	f.expect(Stop, "", ErrClosed)
	if f.file(lastName) != approved || f.prompts != 1 || f.dispatches != 1 {
		t.Fatal("silently adopted newer state")
	}
	f.absent(pendingName)
}

func TestRestartDoesNotConsumePendingOrAdoptDifferentPin(t *testing.T) {
	f := newFixture(t, 2)
	l, err := f.ctl.store.acquire()
	must(t, err)
	if !l.arm(receipt{digest(f.file(pinName)), Start, 3, digest("approval")}) {
		t.Fatal("arm")
	}
	must(t, l.dir.Close()) // simulated crash before the native call
	retained := f.file(pendingName)
	f.expect(Start, "", ErrHeld)
	f.expect(Status, "", ErrHeld)
	if f.snapshots != 0 || f.file(pendingName) != retained {
		t.Fatal("consumed stale intent")
	}
}

func TestNoAmbientRootOrUnsafeParent(t *testing.T) {
	f := newFixture(t, 2)
	if os.Getuid() != 0 || os.Geteuid() != 0 || os.Getgid() != 0 || os.Getegid() != 0 {
		if got, err := Run(t.Context(), Start, f); got != "" || err != ErrClosed {
			t.Fatal("ambient user reached privileged backend")
		}
	}
	dir := t.TempDir()
	must(t, os.Chmod(dir, 0755))
	if trustedParents(dir) || trustedParents(filepath.Join(dir, "absent")) {
		t.Fatal("ineligible parent")
	}
}

func TestLostTrustAfterConfirmation(t *testing.T) {
	f := newFixture(t, 2)
	trusted := true
	f.ctl.store.trusted = func() bool { return trusted }
	f.confirm = func() { trusted = false }
	f.expect(Start, "", ErrClosed)
	if f.dispatches != 0 {
		t.Fatal("accepted revoked enrollment")
	}
	f.absent(pendingName)
}

func TestInterruptedReceiptCannotBeAcceptedAsSuccess(t *testing.T) {
	f := newFixture(t, 2)
	f.result = func(s *lxclocal.Status) error {
		must(t, os.WriteFile(f.path(lastName), []byte("independent checkpoint"), 0600))
		return nil
	}
	f.expect(Start, "", ErrHeld)
	if f.file(lastName) != "independent checkpoint" {
		t.Fatal("overwrote a foreign checkpoint")
	}
	f.expect(Stop, "", ErrHeld)
	if f.dispatches != 1 {
		t.Fatal("unattended replay")
	}
}
