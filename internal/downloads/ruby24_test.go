package downloads

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// No live servers. Only synthetic bytes supplied by this process may be fetched.
type ruby24Transport func(*http.Request) (*http.Response, error)

func (f ruby24Transport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestRuby24Pins(t *testing.T) {
	p := Ruby24Packages()
	names := strings.Fields("libruby3.3 libyaml ruby ruby-bigdecimal ruby-date ruby-digest ruby-enc ruby-stringio ruby-pstore ruby-psych ruby-yaml")
	m := New(t.TempDir())
	total := int64(0)
	for i, a := range p {
		want := "3.3.14-r2"
		if a.Name == "libyaml" {
			want = "0.2.5-r1"
		}
		cat, err := m.find(a.ID)
		if err != nil || cat != a || a.Name != names[i] || a.Arch != "x86_64" || a.Version != want || a.Kind != "package" || a.Format != "ipk" ||
			a.ID != "owrt24-"+strings.ReplaceAll(a.Name, ".", "-") || a.URL != "https://downloads.openwrt.org/releases/24.10.8/packages/x86_64/packages/"+a.Name+"_"+want+"_x86_64.ipk" ||
			!validPin(a.SHA256) || a.Size <= 0 {
			t.Fatalf("invalid pin at %d", i)
		}
		total += a.Size
	}
	if total != 1642580 || !validPin(Ruby24IndexSHA) {
		t.Fatal("pin set changed")
	}
	// No caller-provided digest can override an official data pin.
	if _, err := m.Import(t.Context(), p[0].ID, strings.Repeat("0", 64), bytes.NewReader([]byte("override"))); !errors.Is(err, ErrChecksum) {
		t.Fatal(err)
	}
	if _, err := m.OpenRootFS(t.Context(), p[0].ID); !errors.Is(err, ErrRootFS) {
		t.Fatal(err)
	}
	p[0].ID = "x"
	if Ruby24Packages()[0].ID == "x" {
		t.Fatal("mutable release pins")
	}
}

// OpenWrt 24.10 release key from openwrt/keyring@fbae29d, usign/d310c6f2833e97f7.
// Never use a key from the candidate release or trust a key ID on its own.
// This is a maintenance check, not an online trust refresh in the FPK.
func validRuby24IndexSignature(index, sigFile []byte) bool {
	const public = "RWTTEMbygz6X95lKDAulctZy3aj15823THXfyrfXgwGbxZlXBd2brNcw"
	key, err := base64.StdEncoding.Strict().DecodeString(public)
	if err != nil || len(key) != 10+ed25519.PublicKeySize || string(key[:2]) != "Ed" {
		return false
	}
	// usign's comment is unsigned. Require the known framing but use the
	// ten-byte binary header and the Ed25519 signature for verification.
	lines := bytes.Split(sigFile, []byte("\n"))
	if len(lines) != 3 || !bytes.HasPrefix(lines[0], []byte("untrusted comment: ")) || len(lines[2]) != 0 {
		return false
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(string(lines[1]))
	return err == nil && len(sig) == 10+ed25519.SignatureSize && bytes.Equal(sig[:10], key[:10]) &&
		ed25519.Verify(ed25519.PublicKey(key[10:]), index, sig[10:])
}

// Verify the reviewed raw Packages bytes AND their usign signature. Look up
// every individual IPK by exact filename, architecture, version, size and hash.
// Guest compatibility and publisher authentication of other assets are separate.
func TestRuby24IndexSnapshot(t *testing.T) {
	dir := os.Getenv("FNOS_OPENCLASH_INDEXES")
	if dir == "" {
		t.Skip("no offline snapshot supplied")
	}
	if !filepath.IsAbs(dir) {
		t.Fatal("expected absolute directory")
	}
	f, err := regular(filepath.Join(dir, "24-packages-Packages"))
	if err != nil {
		t.Fatal("missing offline index")
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 3<<20))
	if err != nil || digest(data) != Ruby24IndexSHA {
		t.Fatal("snapshot mismatch")
	}
	signature, err := regular(filepath.Join(dir, "24-packages-Packages.sig"))
	if err != nil {
		t.Fatal("missing offline usign signature")
	}
	defer signature.Close()
	signed, err := io.ReadAll(io.LimitReader(signature, 513))
	if err != nil || len(signed) > 512 || !validRuby24IndexSignature(data, signed) {
		t.Fatal("invalid OpenWrt release signature")
	}
	data[0] ^= 1
	if validRuby24IndexSignature(data, signed) {
		t.Fatal("signature accepted changed index")
	}
	data[0] ^= 1
	corrupt := bytes.Clone(signed)
	corrupt[len(corrupt)-10] ^= 1
	if validRuby24IndexSignature(data, corrupt) {
		t.Fatal("accepted altered signature")
	}
	rows := map[string]map[string]string{}
	need := map[string]bool{}
	for _, p := range Ruby24Packages() {
		need[p.Name] = true
	}
	for block := range strings.SplitSeq(string(data), "\n\n") {
		first, _, _ := strings.Cut(block, "\n")
		name, ok := strings.CutPrefix(first, "Package: ")
		if !ok || !need[name] {
			continue
		}
		row := map[string]string{}
		for line := range strings.SplitSeq(block, "\n") {
			k, v, ok := strings.Cut(line, ": ")
			if !ok || strings.HasPrefix(line, " ") {
				continue
			}
			if _, dup := row[k]; dup {
				t.Fatal("duplicate metadata")
			}
			row[k] = v
		}
		if rows[name] != nil {
			t.Fatal("duplicate package")
		}
		rows[name] = row
	}
	satisfied := map[string]bool{"libc": true, "libgmp10": true, "libpthread": true, "librt": true, "zlib": true}
	for _, p := range Ruby24Packages() {
		row := rows[p.Name]
		if row["Package"] != p.Name || row["Version"] != p.Version || row["Size"] != strconv.FormatInt(p.Size, 10) || row["Architecture"] != p.Arch || row["SHA256sum"] != p.SHA256 || row["Filename"] != filepath.Base(p.URL) {
			t.Fatalf("pin differs from signed snapshot: %s", p.Name)
		}
		for dep := range strings.SplitSeq(row["Depends"], ", ") {
			if !satisfied[dep] {
				t.Fatalf("unresolved dependency %s for %s", dep, p.Name)
			}
		}
		satisfied[p.Name] = true
	}
}

func TestRuby24StaleRebuildCannotSatisfyNewPin(t *testing.T) {
	// The same upstream filename was rebuilt with the same version and byte
	// length on Dec 14. Never accept the old cache slot or an override header.
	const stale = "9b873245d9d5b3f5138c773d7979e4a772774301304ac064636fe4ae7c1fc2e5"
	a := Ruby24Packages()[2]
	if a.Name != "ruby" || a.Size != 2549 || a.SHA256 == stale {
		t.Fatal("update the same-name rebuild regression")
	}
	m := New(t.TempDir())
	oldPath := m.path(a, stale)
	if err := os.WriteFile(oldPath, bytes.Repeat([]byte{1}, int(a.Size)), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := m.ReadPinnedIPK(t.Context(), a.ID); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("used the old cache slot", err)
	}
	if _, err := m.Import(t.Context(), a.ID, stale, bytes.NewReader(nil)); !errors.Is(err, ErrChecksum) {
		t.Fatal("accepted retired digest override", err)
	}
	if _, err := os.Stat(oldPath); err != nil {
		t.Fatal("deleted retained old file")
	}
}

func TestRuby24GroupCacheAndReadback(t *testing.T) {
	m := New(t.TempDir())
	pins := Ruby24Packages()
	blobs := map[string][]byte{}
	for i, p := range pins {
		blob := bytes.Repeat([]byte{byte(i + 1)}, int(p.Size))
		pins[i].SHA256 = digest(blob)
		blobs[p.URL] = blob
	}
	m.items = pins[:]
	calls := []string{}
	bad := pins[2].URL
	m.client.Transport = ruby24Transport(func(r *http.Request) (*http.Response, error) {
		b, ok := blobs[r.URL.String()]
		if !ok || r.Method != "GET" || r.Header.Get("Accept-Encoding") != "identity" {
			t.Fatal("unexpected request")
		}
		calls = append(calls, r.URL.String())
		if r.URL.String() == bad {
			b = bytes.Clone(b)
			b[0] ^= 1
		}
		return &http.Response{StatusCode: 200, ContentLength: int64(len(b)), Body: io.NopCloser(bytes.NewReader(b)), Header: http.Header{}}, nil
	})
	ctx := t.Context()
	if err := m.CacheRuby24(ctx, nil); err == nil || strings.Contains(err.Error(), m.dir) || strings.Contains(err.Error(), "https://") || len(calls) != 3 {
		t.Fatal("partial error not sanitized", err)
	}
	entryCount(t, m.dir, 2)
	report, err := m.scanRuby24(ctx, pins)
	if err != nil || len(report.Files) != 11 || report.Files[0].State != "matched" || report.Files[2].State != "missing" || len(calls) != 3 {
		t.Fatal("unexpected partial scan", err)
	}
	bad = ""
	last := int64(0)
	if err := m.CacheRuby24(ctx, func(n, total int64) {
		if total != 1642580 || n <= last || n > total {
			t.Fatal("invalid progress", n, last, total)
		}
		last = n
		if _, err := m.ScanRuby24(ctx); !errors.Is(err, ErrBusy) {
			t.Fatal("overlapping scan allowed", err)
		}
		if err := m.CacheRuby24(ctx, nil); !errors.Is(err, ErrBusy) {
			t.Fatal("overlapping group allowed", err)
		}
	}); err != nil || last != 1642580 || len(calls) != 12 {
		t.Fatal("did not reuse valid entries", err, len(calls))
	}
	entryCount(t, m.dir, 11)
	m.client = nil
	report, err = m.scanRuby24(ctx, pins)
	if err != nil || len(report.Files) != 11 || report.IndexSHA != Ruby24IndexSHA || report.Scope != "openwrt-24.10.8-ruby-cache-only" {
		t.Fatal("incomplete scan", err)
	}
	for i, v := range report.Files {
		if v.ID != pins[i].ID || v.Size != pins[i].Size || v.SHA256 != pins[i].SHA256 || v.State != "matched" {
			t.Fatalf("incorrect receipt at %d", i)
		}
	}
	// Synthetic data passing its own test hashes is not production evidence.
	real, err := m.ScanRuby24(ctx)
	if err != nil || real.Files[0].State == "matched" {
		t.Fatal("test bytes promoted to production pins")
	}
	f := m.path(pins[0], pins[0].SHA256)
	wrong := bytes.Repeat([]byte{'x'}, int(pins[0].Size))
	if err := os.WriteFile(f, wrong, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(m.path(pins[1], pins[1].SHA256), 0); err != nil {
		t.Fatal(err)
	}
	link := m.path(pins[2], pins[2].SHA256)
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(f, link); err != nil {
		t.Fatal(err)
	}
	report, err = m.scanRuby24(ctx, pins)
	if err != nil || report.Files[0].State != "mismatch" || report.Files[1].State != "mismatch" || report.Files[2].State != "unreadable" {
		t.Fatal("did not flag corrupt or linked cache", err)
	}
	if got, err := os.ReadFile(f); err != nil || !bytes.Equal(got, wrong) {
		t.Fatal("scan changed data")
	}
}
func TestRuby24BusyAndCancellation(t *testing.T) {
	m := New(t.TempDir())
	m.client = nil
	p := Ruby24Packages()
	if _, err := m.begin(p[0].ID); err != nil {
		t.Fatal(err)
	}
	if err := m.CacheRuby24(t.Context(), nil); !errors.Is(err, ErrBusy) {
		t.Fatal(err)
	}
	m.end(p[0].ID)
	if _, err := m.begin(p[3].ID); err != nil {
		t.Fatal(err)
	}
	if r, err := m.ScanRuby24(t.Context()); !errors.Is(err, ErrBusy) || r.Files != nil {
		t.Fatal("partial receipt after busy")
	}
	m.end(p[3].ID)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := m.CacheRuby24(ctx, nil); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if r, err := m.ScanRuby24(ctx); !errors.Is(err, context.Canceled) || r.Files != nil {
		t.Fatal("partial receipt after cancel")
	}
	entryCount(t, m.dir, 0)
}
