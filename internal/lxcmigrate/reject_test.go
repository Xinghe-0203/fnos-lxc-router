package lxcmigrate

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
)

// Rebuild a *correctly* signed fixture to isolate structure checks from
// signature errors. No production signing entry point accepts caller bytes.
func (f fixture) wrap(t *testing.T, data, native []byte, change func([]member) []member) []byte {
	t.Helper()
	items := []member{{manifestName, tar.TypeReg, string(data)}, {signatureName, tar.TypeReg, string(ed25519.Sign(f.key, data))}, {nativeName, tar.TypeReg, string(native)}}
	if change != nil {
		items = change(items)
	}
	return tarData(t, items)
}

func reject(t *testing.T, s Store, pub ed25519.PublicKey, data []byte) {
	t.Helper()
	v, err := s.Verify(t.Context(), bytes.NewReader(data), pub)
	if v != nil || err == nil {
		v.Close()
		t.Fatal("invalid portable archive accepted")
	}
	assertEmpty(t, s)
}

func TestRejectCorruptAmbiguousOrUnsignedEnvelope(t *testing.T) {
	f := newFixture(t)
	data, err := json.Marshal(f.manifest)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(f.wrap(t, data, f.native, nil), f.wire) {
		t.Fatal("fixture is not canonical")
	}
	other, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	flip := func(n int) []byte { b := bytes.Clone(f.wire); b[n] ^= 1; return b }
	nativeOffset := bytes.Index(f.wire, f.native)
	for name, b := range map[string][]byte{
		"empty": nil, "header": flip(0), "manifest": flip(512), "manifestPadding": flip(512 + len(data)),
		"signature": flip(nativeOffset - 1024), "native": flip(nativeOffset + 34), "endBlock": flip(len(f.wire) - 20),
		"shortManifest": f.wire[:520], "shortNative": f.wire[:nativeOffset+12],
		"shortEnd": f.wire[:len(f.wire)-512], "trailingBytes": append(bytes.Clone(f.wire), 0),
		"concatenatedArchives": append(bytes.Clone(f.wire), f.wire...),
	} {
		t.Run(name, func(t *testing.T) { reject(t, f.store, f.pub, b) })
	}
	for name, key := range map[string]ed25519.PublicKey{"unpaired": other, "noKey": nil, "shortKey": f.pub[:27], "emptyKey": make([]byte, 32)} {
		t.Run(name, func(t *testing.T) { reject(t, f.store, key, f.wire) })
	}
	for name, mutate := range map[string]func([]member) []member{
		"duplicateManifest":  func(a []member) []member { return slices.Insert(a, 1, a[0]) },
		"duplicateSignature": func(a []member) []member { return slices.Insert(a, 2, a[1]) },
		"duplicateBackup":    func(a []member) []member { return append(a, a[2]) },
		"hardlink":           func(a []member) []member { a[2] = member{nativeName, tar.TypeLink, manifestName}; return a },
		"symlink":            func(a []member) []member { a[2] = member{nativeName, tar.TypeSymlink, "destination"}; return a },
		"traversal":          func(a []member) []member { a[0].name = "../" + manifestName; return a },
		"absolute":           func(a []member) []member { a[1].name = "/" + signatureName; return a },
		"alias":              func(a []member) []member { a[2].name = "./" + nativeName; return a },
		"extra":              func(a []member) []member { return append(a, member{"other", tar.TypeReg, "x"}) },
		"shortBody":          func(a []member) []member { a[2].body = a[2].body[1:]; return a },
		"oversizeManifest":   func(a []member) []member { a[0].body = strings.Repeat(" ", maxManifest+1); return a },
	} {
		t.Run(name, func(t *testing.T) { reject(t, f.store, f.pub, f.wrap(t, data, f.native, mutate)) })
	}
	for name, b := range map[string][]byte{
		"duplicateJSON":   append([]byte(`{"format":"bad",`), data[1:]...),
		"unknownJSON":     append([]byte(`{"cmd":"ignored",`), data[1:]...),
		"caseFolded":      bytes.Replace(data, []byte(`"uuid"`), []byte(`"UUID"`), 1),
		"nestedDuplicate": bytes.Replace(data, []byte(`"arch":`), []byte(`"arch":"aarch64","arch":`), 1),
		"suffix":          append(bytes.Clone(data), ' '),
		"missing":         nil,
	} {
		t.Run(name, func(t *testing.T) { reject(t, f.store, f.pub, f.wrap(t, b, f.native, nil)) })
	}
}

func TestRejectInvalidSignedInventory(t *testing.T) {
	f := newFixture(t)
	for name, mutate := range map[string]func(*Manifest){
		"format":            func(m *Manifest) { m.Format = "future" },
		"review":            func(m *Manifest) { m.Instance.RequiresNetworkReview = false },
		"unmanagedProject":  func(m *Manifest) { m.Instance.Project = "custom" },
		"invalidName":       func(m *Manifest) { m.Instance.Source = "another-name" },
		"invalidID":         func(m *Manifest) { m.Instance.Source = project + "-" + strings.Repeat("0", 32) },
		"invalidArch":       func(m *Manifest) { m.Instance.Arch = "amd64" },
		"missingDevice":     func(m *Manifest) { m.Mounts = m.Mounts[:1] },
		"wrongDevice":       func(m *Manifest) { m.Mounts[0].Device = "foreign" },
		"foreignVolume":     func(m *Manifest) { m.Mounts[0].Volume = "other" },
		"duplicateVolume":   func(m *Manifest) { m.Instance.Volumes[0] = m.Instance.Volumes[1] },
		"duplicateDevice":   func(m *Manifest) { m.Mounts[0].Device = m.Mounts[1].Device },
		"reservedDevice":    func(m *Manifest) { m.Mounts[0].Device = "container" },
		"crossDevice":       func(m *Manifest) { m.TUN = m.Instance.NIC },
		"sameMount":         func(m *Manifest) { m.Mounts[0].Path = m.Mounts[1].Path },
		"unsafeMount":       func(m *Manifest) { m.Mounts[0].Path = "/data/../etc" },
		"unsafeSnapshot":    func(m *Manifest) { m.Snapshots = []string{"../other"} },
		"duplicateSnapshot": func(m *Manifest) { m.Snapshots = []string{"snap0", "snap0"} },
		"wrongSnapshot":     func(m *Manifest) { m.Snapshots = []string{"different"} },
		"missingSnapshot":   func(m *Manifest) { m.Snapshots = nil },
		"badImage":          func(m *Manifest) { m.Fingerprint = "latest" },
		"badUUID":           func(m *Manifest) { m.UUID = "missing" },
		"badMarker":         func(m *Manifest) { m.OwnerDigest = "missing" },
		"badDigest":         func(m *Manifest) { m.SHA256 = strings.Repeat("a", 64) },
		"invalidHash":       func(m *Manifest) { m.SHA256 = "not-a-hash" },
		"underreported":     func(m *Manifest) { m.ExpandedBytes-- },
		"overreported":      func(m *Manifest) { m.ExpandedBytes++ },
		"overflow":          func(m *Manifest) { m.ExpandedBytes = 1<<63 - 1 },
		"zeroSize":          func(m *Manifest) { m.NativeBytes = 0 },
		"negative":          func(m *Manifest) { m.NativeBytes = -1 },
	} {
		t.Run(name, func(t *testing.T) {
			m := f.manifest.clone()
			mutate(&m)
			b, err := json.Marshal(m)
			if err != nil {
				t.Fatal(err)
			}
			reject(t, f.store, f.pub, f.wrap(t, b, f.native, nil))
		})
	}
}

func TestInspectRejectsMissingMalformedOrUnsafeNativeData(t *testing.T) {
	f := newFixture(t)
	raw := tarData(t, files())
	invalid := map[string][]byte{
		"notGzip": raw, "emptyGzip": gzipData(t, nil), "notTar": gzipData(t, []byte("not tar")),
		"shortTrailer": f.native[:len(f.native)-1], "trailingBytes": append(bytes.Clone(f.native), 'x'),
		"twoGzipMembers":       append(bytes.Clone(f.native), f.native...),
		"missingEndBlock":      gzipData(t, raw[:len(raw)-512]),
		"missingBothEndBlocks": gzipData(t, raw[:len(raw)-1024]),
		"hiddenTar":            gzipData(t, append(bytes.Clone(raw), raw...)),
	}
	withCRC := bytes.Clone(f.native)
	withCRC[len(withCRC)-8] ^= 1
	invalid["badCRC"] = withCRC
	for name, items := range map[string][]member{
		"missingBackupMetadata": slices.Delete(files(), 2, 3), "noIndex": files()[1:], "noVolumesOrSnapshots": files()[:9], "noData": slices.Delete(files(), 11, 13),
		"noCoreConfig": slices.Delete(files(), 9, 11), "noRoot": slices.Delete(files(), 3, 9),
		"noRootFile": slices.Delete(files(), 6, 9), "noDepSnapshot": slices.DeleteFunc(files(), func(v member) bool {
			return v.name == "backup/config/volume-snapshots/snap0"
		}),
		"duplicateName": append(files(), files()[6]), "duplicateIndex": append(files(), files()[0]),
		"pathTraversal":      append(files(), member{"backup/container/rootfs/../../other", tar.TypeReg, "x"}),
		"absolute":           append(files(), member{"/backup/container/rootfs/other", tar.TypeReg, "x"}),
		"backslash":          append(files(), member{"backup/container/rootfs/..\\item", tar.TypeReg, "x"}),
		"unknownVolume":      append(files(), member{"backup/foreign/volume", tar.TypeDir, ""}),
		"unexpectedSnapshot": append(files(), member{"backup/snapshots/unreviewed", tar.TypeDir, ""}),
		"symlinkParent":      append(files(), member{"backup/container/rootfs/etc/clash/child", tar.TypeReg, "x"}),
		"metadataHardlink":   append(files(), member{"backup/container/rootfs/mislinked", tar.TypeLink, "backup/container/backup.yaml"}), "crossVolumeLink": append(files(), member{"backup/data/volume/alias", tar.TypeLink, "backup/container/rootfs/etc/config/openclash"}),
		"unresolvedLink": append(files(), member{"backup/data/volume/link", tar.TypeLink, "other"}),
		"device":         append(files(), member{"backup/container/rootfs/bad", tar.TypeBlock, ""}),
		"longName":       append(files(), member{"backup/data/volume/" + strings.Repeat("x", maxPathBytes), tar.TypeReg, "x"}),
		"oversizedIndex": append([]member{{"backup/index.yaml", tar.TypeReg, strings.Repeat("x", maxIndexBytes+1)}}, files()[1:]...),
	} {
		invalid[name] = gzipData(t, tarData(t, items))
	}
	for name, b := range invalid {
		t.Run(name, func(t *testing.T) {
			var out bytes.Buffer
			if _, err := f.store.Export(t.Context(), capture(), f.key, feed(b), &out); err == nil || out.Len() != 0 {
				t.Fatal("invalid export was published")
			}
			assertEmpty(t, f.store)
			m := f.manifest
			m.NativeBytes = int64(len(b))
			m.SHA256 = digest(b)
			m.ExpandedBytes = maxBytes
			data, err := json.Marshal(m)
			if err != nil {
				t.Fatal(err)
			}
			reject(t, f.store, f.pub, f.wrap(t, data, b, nil))
		})
	}
}

func TestBoundedStagingCancelAndFailureCleanup(t *testing.T) {
	f := newFixture(t)
	s := f.store
	s.MaxNativeBytes = f.manifest.NativeBytes
	s.MaxExpandedBytes = f.manifest.ExpandedBytes
	v, err := s.Verify(t.Context(), bytes.NewReader(f.wire), f.pub)
	if err != nil {
		t.Fatal("exact limits must pass", err)
	}
	if v.Close() != nil || v.Close() != nil {
		t.Fatal("close not idempotent")
	}
	for name, mutate := range map[string]func(*Store){
		"native":   func(s *Store) { s.MaxNativeBytes-- },
		"expanded": func(s *Store) { s.MaxExpandedBytes-- },
		"negative": func(s *Store) { s.MaxNativeBytes = -1 },
		"ceiling":  func(s *Store) { s.MaxExpandedBytes = maxBytes + 1 },
	} {
		t.Run(name, func(t *testing.T) {
			st := s
			mutate(&st)
			reject(t, st, f.pub, f.wire)
			var dst bytes.Buffer
			if _, err := st.Export(t.Context(), capture(), f.key, feed(f.native), &dst); err == nil || dst.Len() != 0 {
				t.Fatal("oversized result published")
			}
			assertEmpty(t, st)
		})
	}
	sentinel := errors.New("adapter reported failure")
	for name, run := range map[string]NativeExporter{
		"failedAfterAllBytes": func(_ context.Context, _ []string, w io.Writer) error { w.Write(f.native); return sentinel },
		"ignoredWriteFailure": func(_ context.Context, _ []string, w io.Writer) error {
			w.Write(f.native)
			w.Write([]byte("x"))
			return nil
		},
		"empty": feed(nil),
	} {
		t.Run(name, func(t *testing.T) {
			var dst bytes.Buffer
			if _, err := s.Export(t.Context(), capture(), f.key, run, &dst); err == nil || dst.Len() != 0 {
				t.Fatal("failed export published")
			}
			assertEmpty(t, s)
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	_, err = s.Export(ctx, capture(), f.key, func(_ context.Context, _ []string, w io.Writer) error {
		_, err := w.Write(f.native)
		cancel()
		return err
	}, io.Discard)
	if !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, err := s.Verify(ctx, bytes.NewReader(f.wire), f.pub); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	assertEmpty(t, s)
}

type shortWriter struct{ left int }

func (w *shortWriter) Write(p []byte) (int, error) {
	if len(p) > w.left {
		n := w.left
		w.left = 0
		return n, io.ErrShortWrite
	}
	w.left -= len(p)
	return len(p), nil
}

func TestInterruptedPublishDoesNotReportSuccess(t *testing.T) {
	f := newFixture(t)
	for _, n := range []int{0, 512, 1025, 1536, 2049, 2560, bytes.Index(f.wire, f.native) + 1, len(f.wire) - 10} {
		m, err := f.store.Export(t.Context(), capture(), f.key, feed(f.native), &shortWriter{left: n})
		if err == nil || m.SHA256 != "" {
			t.Fatalf("partial write at %d was reported successful", n)
		}
		assertEmpty(t, f.store)
	}
}

func TestCanonicalLargePAXHeader(t *testing.T) {
	for _, n := range []int64{1<<33 - 1, 1 << 33, 1<<33 + 1, maxBytes} {
		var b bytes.Buffer
		if err := tar.NewWriter(&b).WriteHeader(header(nativeName, n)); err != nil {
			t.Fatal(err)
		}
		if !matchHeader(bytes.NewReader(b.Bytes()), nativeName, n) {
			t.Fatal("large member mismatch", n)
		}
		if matchHeader(bytes.NewReader(b.Bytes()), nativeName, n-1) {
			t.Fatal("wrong size accepted", n)
		}
		h, err := tar.NewReader(&b).Next()
		if err != nil || h.Size != n || h.Name != nativeName || (n >= 1<<33 && h.Format != tar.FormatPAX) {
			t.Fatal("invalid PAX header", err)
		}
	}
}

func TestUnpairedKeyRejectedBeforeReceivingNativeBody(t *testing.T) {
	f := newFixture(t)
	other, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	offset := bytes.Index(f.wire, f.native)
	r := bytes.NewReader(f.wire)
	if _, err := f.store.Verify(t.Context(), r, other); err == nil {
		t.Fatal("untrusted signature accepted")
	}
	if len(f.wire)-r.Len() >= offset {
		t.Fatal("invalid peer consumed body")
	}
	assertEmpty(t, f.store)
}

func TestManifestSizeAndNativeInventoryLimits(t *testing.T) {
	m := newFixture(t).manifest
	tree := nativeTree(m)
	tree.nameBytes = maxNamesBytes
	if tree.admit(&tar.Header{Name: "backup/index.yaml", Typeflag: tar.TypeReg, Size: 1}) {
		t.Fatal("unbounded aggregate paths")
	}
	tree = nativeTree(m)
	if tree.admit(&tar.Header{Name: "backup/index.yaml", Typeflag: tar.TypeReg, Size: 1, PAXRecords: map[string]string{"GNU.sparse.size": "1"}}) {
		t.Fatal("sparse override accepted")
	}
	for _, h := range []tar.Header{
		{Name: "backup/container", Typeflag: tar.TypeSymlink, Linkname: "/"},
		{Name: "backup/container", Typeflag: tar.TypeDir, Size: 1},
		{Name: "backup/container", Typeflag: tar.TypeDir, Linkname: strings.Repeat("x", maxPathBytes+1)},
	} {
		if tree.admit(&h) {
			t.Fatal("invalid archive root accepted")
		}
	}
}
