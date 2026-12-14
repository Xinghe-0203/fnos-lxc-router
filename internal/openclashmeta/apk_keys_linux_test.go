package openclashmeta

import (
	"bytes"
	"compress/flate"
	"encoding/binary"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"fnos-router/internal/downloads"
)

func TestGuestGaps(t *testing.T) {
	r := Report{Manager: "apk"}
	if !r.HasGaps() {
		t.Fatal("absent trust evidence passed")
	}
	for _, s := range []string{"", sigUnknown, sigInvalid, "future"} {
		r.GuestAPK = &GuestAPKCheck{KeyCount: 3, Status: s}
		if !r.HasGaps() {
			t.Fatalf("status %q passed", s)
		}
	}
	r.GuestAPK.Status = sigValid
	if r.HasGaps() {
		t.Fatal("metadata result lost")
	}
	r.MissingDeclared = []string{"ruby"}
	if !r.HasGaps() {
		t.Fatal("metadata status overrode dependencies")
	}
	if (Report{Manager: "opkg"}).HasGaps() {
		t.Fatal("IPK unexpectedly requires ADB")
	}
}

// Synthetic v0 envelope. No real key material, signatures or package content.
func signatureBlock() []byte {
	payload := []byte{0, 4, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 0x30, 6, 2, 1, 1, 2, 1, 1}
	b := binary.LittleEndian.AppendUint32(nil, 1<<30|uint32(4+len(payload)))
	b = append(b, payload...)
	return append(b, 0, 0)
}

func TestSignatureEnvelope(t *testing.T) {
	meta := []byte("test")
	index := signatureBlock()
	block := binary.LittleEndian.AppendUint32(slices.Clone(index), 2<<30|5)
	read := func(b []byte, schema string) (apkSignature, error) {
		return readAPKSignature(bytes.NewReader(b), schema, meta)
	}
	for i := range len(block) {
		if _, err := read(block[:i], "pckg"); err != errPlugin {
			t.Fatalf("accepted truncated envelope at %d", i)
		}
	}
	sig, err := read(block, "pckg")
	if err != nil || sig.inspect(nil).Status != sigUnknown {
		t.Fatal("bad envelope handling")
	}
	other, err := read(index, "indx")
	if err != nil || bytes.Equal(sig.hash[:], other.hash[:]) {
		t.Fatal("wrong schema binding")
	}
	for name, mutate := range map[string]func([]byte){
		"wrong type":   func(b []byte) { b[3] = 0x80 },
		"undersized":   func(b []byte) { b[0] = 29 },
		"oversized":    func(b []byte) { b[0] = 95 },
		"version":      func(b []byte) { b[4] = 1 },
		"algorithm":    func(b []byte) { b[5] = 3 },
		"empty signer": func(b []byte) { clear(b[6:22]) },
		"padding":      func(b []byte) { b[31] = 9 },
		"second SIG":   func(b []byte) { b[35] = 0x40 },
		"invalid DATA": func(b []byte) { b[32] = 4 },
	} {
		b := slices.Clone(block)
		mutate(b)
		if _, err := read(b, "pckg"); err != errPlugin {
			t.Errorf("accepted %s", name)
		}
	}
	if _, err := read(block, "indx"); err != errPlugin {
		t.Fatal("accepted trailing index bytes")
	}
	if _, err := read(block, "other"); err != errPlugin {
		t.Fatal("unexpected schema accepted")
	}
	if _, err := readAPKSignature(bytes.NewReader(append([]byte{1}, block...)), "pckg", meta[:3]); err != errPlugin {
		t.Fatal("bad metadata padding")
	}
}

func TestGuestKeyBoundaries(t *testing.T) {
	if _, err := parseGuestKeys(nil); err != errGuestKeys {
		t.Fatal("accepted missing keys")
	}
	if _, err := parseGuestKeys(map[string][]byte{
		guestKeyDir + "istore.pem":        []byte("invalid"),
		guestKeyDir + "openwrt-25.12.pem": []byte("invalid"),
		guestKeyDir + "public-key.pem":    []byte("invalid"),
	}); err != errGuestKeys {
		t.Fatal("accepted invalid keys")
	}
	k := item{guestKeyDir + "istore.pem", []byte("invalid")}
	for _, entries := range [][]item{
		{{guestKeyDir + "unknown.pem", k.body}},
		{k, k},
		{{k.name, make([]byte, 1025)}},
		{{k.name, nil}},
	} {
		data := archive(t, entries...)
		if _, err := readInventory(t.Context(), bytes.NewReader(data), profiles[1], make(map[string][]byte)); err != errGuestKeys && err != errDB {
			t.Fatal("ambiguous keys not rejected")
		}
	}
}

// Positive control: the guest's own OpenWrt key must verify the three pinned
// ADB indexes. This does NOT authenticate an unrelated plugin or package file.
func TestPinnedGuestIndexSignatures(t *testing.T) {
	indexes, caches := os.Getenv("FNOS_OPENCLASH_SIGNED_INDEXES"), os.Getenv("FNOS_OPENCLASH_FIXTURES")
	if indexes == "" {
		t.Skip("no offline signature snapshots supplied")
	}
	if !filepath.IsAbs(indexes) || !filepath.IsAbs(caches) {
		t.Fatal("set both offline fixture directories to absolute paths")
	}
	cache := downloads.New(filepath.Join(caches, "25", "downloads"))
	f, err := cache.OpenRootFS(t.Context(), rootSlot)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	files := make(map[string][]byte)
	if _, err = readInventory(t.Context(), f, profiles[1], files); err != nil {
		t.Fatal(err)
	}
	keys, err := parseGuestKeys(files)
	if err != nil || len(keys) != 3 {
		t.Fatal("incomplete guest keys")
	}
	for name, mutate := range map[string]func(map[string][]byte){
		"duplicate": func(m map[string][]byte) { m[guestKeyDir+"istore.pem"] = m[guestKeyDir+"public-key.pem"] },
		"tail":      func(m map[string][]byte) { k := guestKeyDir + "istore.pem"; m[k] = append(slices.Clone(m[k]), 1) },
		"missing":   func(m map[string][]byte) { delete(m, guestKeyDir+"public-key.pem") },
		"renamed": func(m map[string][]byte) {
			k := guestKeyDir + "istore.pem"
			m[guestKeyDir+"other.pem"] = m[k]
			delete(m, k)
		},
	} {
		dup := maps.Clone(files)
		mutate(dup)
		if _, err := parseGuestKeys(dup); err != errGuestKeys {
			t.Errorf("accepted %s key", name)
		}
	}
	for feed, digest := range map[string]string{
		"packages": "489a2df58f787e40778b7ea4b71b6d5b49fe20008740da84969f5282cfdf5608",
		"base":     "828bd46ef68eefb6c2946706cf365bbfeda9e146785cc68bdc499e64b6c57e44",
		"core":     "e02db5e65f73e48359cc4fc75e8995d021ab392548d978d2cea8ed89c33c395c",
	} {
		t.Run(feed, func(t *testing.T) {
			index := pinnedIndex(t, filepath.Join(indexes, "25-"+feed+"-packages.adb"), digest)
			if !bytes.HasPrefix(index, []byte("ADBd")) {
				t.Fatal("unexpected compression")
			}
			z := flate.NewReader(bytes.NewReader(index[4:]))
			defer z.Close()
			raw, err := io.ReadAll(io.LimitReader(z, 4<<20))
			if err != nil || len(raw) < 12 || len(raw) >= 4<<20 || string(raw[:8]) != "ADB.indx" {
				t.Fatal("bad index header")
			}
			n := binary.LittleEndian.Uint32(raw[8:])
			if n < 12 || n > 3<<20 || 8+int(n) > len(raw) {
				t.Fatal("unexpected index length")
			}
			metadata, tail := raw[12:8+n], raw[8+n:]
			verify := func() GuestAPKCheck {
				sig, err := readAPKSignature(bytes.NewReader(tail), "indx", metadata)
				if err != nil {
					t.Fatal(err)
				}
				return sig.inspect(keys)
			}
			got := verify()
			if got.Status != sigValid || got.SignerID != "026c4bef63b5dcffaf46115a5f610f76" {
				t.Fatalf("unexpected signature: %+v", got)
			}
			t.Logf("guest key %s verified ADB metadata", got.SignerID)
			metadata[len(metadata)-1] ^= 1
			if verify().Status != sigInvalid {
				t.Fatal("accepted altered metadata")
			}
			metadata[len(metadata)-1] ^= 1
			tail[((-n)&7)+6] ^= 1
			if verify().Status != sigUnknown {
				t.Fatal("accepted altered key ID")
			}
		})
	}
}
