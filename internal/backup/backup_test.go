package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func writeFixture(t *testing.T, dir, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, data, 0600); err != nil {
		t.Fatal(err)
	}
	return p
}

func source(t *testing.T) (Source, []byte) {
	t.Helper()
	dir := t.TempDir()
	disk := make([]byte, 512<<10)
	copy(disk, []byte("iStoreOS /etc/openclash/config/fixture.yaml"))
	copy(disk[300000:], []byte("guest state"))
	return Source{ID: "old-guest", Stopped: true, Settings: json.RawMessage(`{"bridge":"ovs0","mac":"02:00:00:00:00:01","vcpus":2}`),
		Disks: []Disk{{Path: writeFixture(t, dir, "local.img", disk), Format: "raw"}}}, disk
}

func archived(t *testing.T, src Source) []byte {
	t.Helper()
	var w bytes.Buffer
	if err := Export(context.Background(), src, &w); err != nil {
		t.Fatal(err)
	}
	return w.Bytes()
}

func empty(t *testing.T, dir string) {
	t.Helper()
	got, err := os.ReadDir(dir)
	if err != nil || len(got) != 0 {
		t.Fatalf("leftover output: %v %v", got, err)
	}
}

func TestPortableColdRoundTrip(t *testing.T) {
	src, system := source(t)
	dir := t.TempDir()
	data := bytes.Repeat([]byte{7}, 1024)
	efi := []byte("firmware vars")
	src.Disks = append(src.Disks, Disk{Path: writeFixture(t, dir, "data.img", data), Format: "raw"})
	src.EFIPath = writeFixture(t, dir, "efi.dat", efi)
	wire := archived(t, src)
	if len(wire) >= len(system)/4 || bytes.Contains(wire, []byte(dir)) {
		t.Fatal("unexpected uncompressed size or host path")
	}
	dst := t.TempDir()
	m, err := ImportValidated(context.Background(), bytes.NewReader(wire), dst, "clone", func(m *Manifest) error {
		if string(m.Settings) != string(src.Settings) || !m.RequiresNetworkReview {
			t.Error("lost network hints")
		}
		// The validation callback is not permitted to mutate accepted paths.
		m.Files[0].Name = "../oops"
		m.Settings[0] = '!'
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if m.SourceID != src.ID || m.Arch != "x86_64" || len(m.Files) != 3 ||
		string(m.Settings) != string(src.Settings) {
		t.Fatalf("manifest: %+v", m)
	}
	files, err := os.ReadDir(filepath.Join(dst, "clone"))
	if err != nil || len(files) != 4 {
		t.Fatalf("restored files: %v, %v", files, err)
	}
	for name, want := range map[string][]byte{"disk0.raw": system, "disk1.raw": data, "efi.vars": efi, "manifest.json": nil} {
		p := filepath.Join(dst, "clone", name)
		st, err := os.Stat(p)
		if err != nil || st.Mode().Perm() != 0600 || !st.Mode().IsRegular() {
			t.Fatalf("mode %s: %v %v", name, st, err)
		}
		got, err := os.ReadFile(p)
		if err != nil || (want != nil && !bytes.Equal(got, want)) || (want == nil && !json.Valid(got)) {
			t.Fatalf("contents %s", name)
		}
	}
}

func TestRequiresStoppedManagedSources(t *testing.T) {
	src, _ := source(t)
	dir := t.TempDir()
	sym := filepath.Join(dir, "link")
	if err := os.Symlink(src.Disks[0].Path, sym); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Source){
		"running":    func(s *Source) { s.Stopped = false },
		"external":   func(s *Source) { s.External = []string{"host-share"} },
		"alias":      func(s *Source) { s.Disks[0].Path = sym },
		"efi-link":   func(s *Source) { s.EFIPath = sym },
		"format":     func(s *Source) { s.Disks[0].Format = "auto" },
		"short-disk": func(s *Source) { s.Disks[0].Path = writeFixture(t, dir, "bad", []byte{1}) },
		"no-disk":    func(s *Source) { s.Disks = nil },
		"unsafe-id":  func(s *Source) { s.ID = "../other" },
		"settings":   func(s *Source) { s.Settings = json.RawMessage(`{"ip":"a","IP":"b"}`) },
	} {
		t.Run(name, func(t *testing.T) {
			v := src
			v.Disks = append([]Disk(nil), src.Disks...)
			change(&v)
			var out bytes.Buffer
			if err := Export(context.Background(), v, &out); err == nil || out.Len() != 0 {
				t.Fatal("source accepted")
			}
		})
	}
}

func TestFlattenBackedDiskBeforeExport(t *testing.T) {
	src, disk := source(t)
	hdr := make([]byte, 512)
	copy(hdr, []byte("QFI\xfb"))
	binary.BigEndian.PutUint64(hdr[24:], uint64(len(disk)))
	copy(hdr[128:], []byte("/host/private-backing.img"))
	p := writeFixture(t, t.TempDir(), "--weird name.qcow2", hdr)
	src.Disks = []Disk{{Path: p, Format: "qcow2"}}
	src.TempDir = t.TempDir()
	var w bytes.Buffer
	err := export(context.Background(), src, &w, func(_ context.Context, in, out string) error {
		if in != p || filepath.Dir(filepath.Dir(out)) != src.TempDir {
			t.Fatal("wrong conversion paths")
		}
		return os.WriteFile(out, disk, 0600)
	})
	if err != nil {
		t.Fatal(err)
	}
	empty(t, src.TempDir)
	dir := t.TempDir()
	if _, err := Import(context.Background(), &w, dir, "restored"); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(dir, "restored", "disk0.raw"))
	if err != nil || !bytes.Equal(got, disk) {
		t.Fatal("not flattened")
	}
	if err := export(context.Background(), src, io.Discard, func(context.Context, string, string) error { return errors.New("failed") }); err == nil {
		t.Fatal("conversion failure ignored")
	}
	empty(t, src.TempDir)
}

func TestNoReplaceAndPolicy(t *testing.T) {
	src, _ := source(t)
	wire := archived(t, src)
	dir := t.TempDir()
	for _, id := range []string{"", src.ID, "../foo", "x/y", "a.json", strings.Repeat("a", 49)} {
		if _, err := Import(context.Background(), bytes.NewReader(wire), dir, id); err == nil {
			t.Fatalf("accepted %q", id)
		}
	}
	policy := errors.New("no matching bridge")
	if _, err := ImportValidated(context.Background(), bytes.NewReader(wire), dir, "clone", func(*Manifest) error { return policy }); !errors.Is(err, policy) {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if _, err := ImportValidated(ctx, bytes.NewReader(wire), dir, "clone", func(*Manifest) error { cancel(); return nil }); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	empty(t, dir)
	if err := os.Mkdir(filepath.Join(dir, "exists"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("missing", filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"exists", "link"} {
		if _, err := Import(context.Background(), bytes.NewReader(wire), dir, id); !errors.Is(err, os.ErrExist) {
			t.Fatal("overwrote", id, err)
		}
	}
	var wg sync.WaitGroup
	ch := make(chan error, 2)
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := Import(context.Background(), bytes.NewReader(wire), dir, "same")
			ch <- err
		}()
	}
	wg.Wait()
	first, second := <-ch, <-ch
	if (first == nil) == (second == nil) {
		t.Fatal("expected exactly one new instance", first, second)
	}
}

func header(t *testing.T, wire []byte) (*Manifest, []byte) {
	t.Helper()
	z, err := gzip.NewReader(bytes.NewReader(wire))
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()
	m, b, _, err := newArchiveReader(z).readHeader()
	if err != nil {
		t.Fatal(err)
	}
	return m, b
}

func tarFixture(t *testing.T, b, sums []byte, payload func(*tar.Writer) error) []byte {
	t.Helper()
	var w bytes.Buffer
	z := gzip.NewWriter(&w)
	tw := tar.NewWriter(z)
	if err := writeMember(tw, "manifest.json", b); err != nil {
		t.Fatal(err)
	}
	if err := writeMember(tw, "SHA256SUMS", sums); err != nil {
		t.Fatal(err)
	}
	if payload != nil {
		if err := payload(tw); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return w.Bytes()
}

func TestRejectMalformedManifest(t *testing.T) {
	src, _ := source(t)
	wire := archived(t, src)
	m, b := header(t, wire)
	for name, pair := range map[string][2]string{
		"arch":              {"x86_64", "aarch64"},
		"version":           {`"version":1`, `"version":2`},
		"duplicate-field":   {`"version":1`, `"version":1,"Version":1`},
		"duplicate-setting": {`"bridge":`, `"bridge":"a","bridge":`},
		"unknown-field":     {`"size":`, `"link":"outside","size":`},
		"traversal":         {"disk0.raw", "../escape"},
		"absolute":          {"disk0.raw", "/tmp/escape"},
		"efi-first":         {"disk0.raw", "efi.vars"},
		"missing-main":      {"disk0.raw", "disk1.raw"},
		"negative-size":     {"524288", "-1"},
		"oversize":          {"524288", "68719477248"},
		"wrong-size":        {"524288", "524287"},
		"no-review":         {`"requiresNetworkReview":true`, `"requiresNetworkReview":false`},
		"hash":              {`"sha256":"`, `"sha256":"X`},
	} {
		t.Run(name, func(t *testing.T) {
			altered := strings.Replace(string(b), pair[0], pair[1], 1)
			if altered == string(b) {
				t.Fatal("fixture typo")
			}

			w := tarFixture(t, []byte(altered), checksumFile(m, []byte(altered)), nil)
			dir := t.TempDir()
			if _, err := Import(context.Background(), bytes.NewReader(w), dir, "clone"); !errors.Is(err, errManifest) {
				t.Fatal(err)
			}
			empty(t, dir)
		})
	}
}

func TestRejectCorruptOrExtraData(t *testing.T) {
	src, disk := source(t)
	wire := archived(t, src)

	m, b := header(t, wire)
	corrupt := func(i int) []byte { cp := bytes.Clone(wire); cp[i] ^= 1; return cp }
	sums := checksumFile(m, b)
	build := func(name string, data []byte, extra bool) []byte {
		return tarFixture(t, b, sums, func(tw *tar.Writer) error {
			if err := writeMember(tw, name, data); err != nil {
				return err
			}
			if extra {
				return writeMember(tw, name, data)
			}
			return nil
		})
	}
	link := func(kind byte) []byte {
		return tarFixture(t, b, sums, func(tw *tar.Writer) error {
			return tw.WriteHeader(&tar.Header{Name: "disk0.raw", Typeflag: kind, Linkname: "../outside"})
		})
	}
	malformed := func(files []File) []byte {
		copyM := *m
		copyM.Files = files
		bad, err := json.Marshal(copyM)
		if err != nil {
			t.Fatal(err)
		}
		return tarFixture(t, bad, checksumFile(&copyM, bad), nil)
	}
	badDisk := bytes.Clone(disk)
	badDisk[10] ^= 1
	f := m.Files[0]
	big := f
	big.Name = "disk1.raw"
	big.Size = MaxDiskBytes
	for name, v := range map[string][]byte{
		"bad-magic":          corrupt(0),
		"huge-manifest":      tarFixture(t, make([]byte, maxManifestBytes+1), sums, nil),
		"header-hash":        tarFixture(t, b, make([]byte, len(sums)), nil),
		"wrong-gzip-crc":     corrupt(len(wire) - 8),
		"truncated":          wire[:len(wire)-1],
		"trailing":           append(bytes.Clone(wire), 1),
		"second-gzip":        append(bytes.Clone(wire), wire...),
		"extra-output":       build(f.Name, disk, true),
		"disk-digest":        build(f.Name, badDisk, false),
		"wrong-size":         build(f.Name, disk[:100], false),
		"missing-data":       tarFixture(t, b, sums, nil),
		"link":               link(tar.TypeLink),
		"symlink":            link(tar.TypeSymlink),
		"path":               build("../escape", disk, false),
		"duplicate-disk":     malformed([]File{f, f}),
		"aggregate-overflow": malformed([]File{f, big}),
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if _, err := Import(context.Background(), bytes.NewReader(v), dir, "new"); err == nil {
				t.Fatal("accepted broken package")
			}
			empty(t, dir)
		})
	}
}

// Recovery must not require the FPK itself. Only unpack our own fixture here,
// never use external tar to extract an untrusted uploaded archive.
func TestStandardTarAndSHA256(t *testing.T) {
	if _, err := exec.LookPath("tar"); err != nil {
		t.Skip("tar unavailable")
	}
	if _, err := exec.LookPath("sha256sum"); err != nil {
		t.Skip("sha256sum unavailable")
	}
	src, expected := source(t)
	dir := t.TempDir()
	unpack := exec.Command("tar", "-xzf", "-")
	unpack.Dir = dir
	unpack.Stdin = bytes.NewReader(archived(t, src))
	if out, err := unpack.CombinedOutput(); err != nil {
		t.Fatal(err, string(out))
	}
	check := exec.Command("sha256sum", "-c", "SHA256SUMS")
	check.Dir = dir
	if out, err := check.CombinedOutput(); err != nil {
		t.Fatal(err, string(out))
	}
	if got, err := os.ReadFile(filepath.Join(dir, "disk0.raw")); err != nil || !bytes.Equal(got, expected) {
		t.Fatal("unexpected disk", err)
	}
}

// Optional smoke test with a real host utility. Only creates temporary,
// locally generated fixtures; no live domains or existing images are touched.
func TestQemuImgConversion(t *testing.T) {
	if _, err := exec.LookPath(qemuImg); err != nil {
		t.Skip("qemu-img unavailable")
	}
	src, want := source(t)
	overlay := filepath.Join(t.TempDir(), "layer 1.qcow2")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(ctx, qemuImg, "create", "-f", "qcow2", "-F", "raw", "-b", src.Disks[0].Path, overlay).CombinedOutput(); err != nil {
		t.Fatal(err, string(out))
	}
	src.Disks[0] = Disk{Path: overlay, Format: "qcow2"}
	var wire bytes.Buffer
	if err := Export(ctx, src, &wire); err != nil {
		t.Fatal(err)
	}
	dst := t.TempDir()
	if _, err := Import(ctx, &wire, dst, "clone"); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(filepath.Join(dst, "clone", "disk0.raw")); err != nil || !bytes.Equal(want, got) {
		t.Fatal("backing bytes missing", err)
	}
}

func TestLargePAXSize(t *testing.T) {
	// A real PAX size header without allocating or processing an 8 GiB image.
	var buf bytes.Buffer
	if err := fileHeader(tar.NewWriter(&buf), "disk0.raw", 8<<30); err != nil {
		t.Fatal(err)
	}
	if n, err := newArchiveReader(&buf).next("disk0.raw", 8<<30); err != nil || n != 8<<30 {
		t.Fatal(n, err)
	}
}

type changeOnWrite struct {
	once   sync.Once
	change func()
}

func (c *changeOnWrite) Write(b []byte) (int, error) { c.once.Do(c.change); return len(b), nil }

func TestChangedDiskRejected(t *testing.T) {
	src, d := source(t)
	sink := &changeOnWrite{change: func() {
		d[10] ^= 1
		if err := os.WriteFile(src.Disks[0].Path, d, 0600); err != nil {
			t.Fatal(err)
		}
	}}
	if err := Export(context.Background(), src, sink); err == nil {
		t.Fatal("inconsistent guest accepted")
	}
}

type cancelAtEOF struct {
	io.Reader
	cancel context.CancelFunc
}

func (r cancelAtEOF) Read(b []byte) (int, error) {
	n, err := r.Reader.Read(b)
	if err == io.EOF {
		r.cancel()
	}
	return n, err
}

func TestCancelBeforePublish(t *testing.T) {
	src, _ := source(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dir := t.TempDir()
	input := cancelAtEOF{bytes.NewReader(archived(t, src)), cancel}
	if _, err := Import(ctx, input, dir, "clone"); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	empty(t, dir)
}

func TestManifestInventoryBinding(t *testing.T) {
	src, _ := source(t)
	src.Settings = json.RawMessage(`{"id":"old-guest","disks":1,"arch":"x86_64"}`)
	original, _, err := newTestHeader(archived(t, src))
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{`{"id":"other"}`, `{"arch":"aarch64"}`, `{"disks":2}`, `{"disks":null}`, `{"DISKS":0}`} {
		candidate := *original
		candidate.Settings = json.RawMessage(bad)
		altered, err := json.Marshal(candidate)
		if err != nil {
			t.Fatal(err)
		}
		wire := tarFixture(t, altered, checksumFile(&candidate, altered), nil)
		if _, _, err := newTestHeader(wire); !errors.Is(err, errManifest) {
			t.Fatal("accepted inconsistent metadata", bad, err)
		}
	}
}

func newTestHeader(wire []byte) (*Manifest, []byte, error) {
	z, err := gzip.NewReader(bytes.NewReader(wire))
	if err != nil {
		return nil, nil, err
	}
	defer z.Close()
	m, b, _, err := newArchiveReader(z).readHeader()
	return m, b, err
}

func TestRepeatedAndHardLinkedSource(t *testing.T) {
	src, _ := source(t)
	dup := src
	dup.Disks = append(dup.Disks, src.Disks[0])
	if err := Export(context.Background(), dup, io.Discard); err == nil {
		t.Fatal("repeated disk")
	}
	dup = src
	dup.EFIPath = src.Disks[0].Path
	if err := Export(context.Background(), dup, io.Discard); err == nil {
		t.Fatal("disk used as EFI")
	}
	p := src.Disks[0].Path
	if err := os.Link(p, p+".alias"); err != nil {
		t.Fatal(err)
	}
	if err := Export(context.Background(), src, io.Discard); err == nil {
		t.Fatal("hardlinked source")
	}
}

func TestSymlinkInstanceRoot(t *testing.T) {
	src, _ := source(t)
	target := t.TempDir()
	link := filepath.Join(t.TempDir(), "instances")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := Import(context.Background(), bytes.NewReader(archived(t, src)), link, "clone"); err == nil {
		t.Fatal("followed instance root link")
	}
	empty(t, target)
}

func TestRejectNonzeroTarTrailerPadding(t *testing.T) {
	src, _ := source(t)
	src.EFIPath = writeFixture(t, t.TempDir(), "efi.vars", []byte{42})
	z, err := gzip.NewReader(bytes.NewReader(archived(t, src)))
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()
	data, err := io.ReadAll(z)
	if err != nil {
		t.Fatal(err)
	}
	data[len(data)-1025] = 1
	var wire bytes.Buffer
	compressor := gzip.NewWriter(&wire)
	if _, err := compressor.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := compressor.Close(); err != nil {
		t.Fatal(err)
	}
	target := t.TempDir()
	if _, err := Import(context.Background(), &wire, target, "clone"); err == nil {
		t.Fatal("noncanonical tar padding accepted")
	}
	empty(t, target)
}
