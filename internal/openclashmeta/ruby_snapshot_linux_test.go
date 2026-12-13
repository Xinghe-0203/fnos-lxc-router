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
	"strings"
	"syscall"
	"testing"

	"fnos-router/internal/downloads"
)

// Test-only evidence for the two specific signed indexes in ruby.zh-CN.md.
// The production command never consults a repository or resolves versions.
func TestPinnedRubyIndexes(t *testing.T) {
	indexes, caches := os.Getenv("FNOS_OPENCLASH_INDEXES"), os.Getenv("FNOS_OPENCLASH_FIXTURES")
	if indexes == "" {
		t.Skip("no offline index snapshots supplied")
	}
	if !filepath.IsAbs(indexes) || !filepath.IsAbs(caches) {
		t.Fatal("set both offline fixture directories to absolute paths")
	}
	for _, tc := range []struct {
		id, file, digest, abi, ruby, yaml string
		p                                 profile
	}{
		{"24", "24-packages-Packages", "d514510e932913770a98ec72d04d20321985ac807e3504daf3cce74dc2d3977a", "libruby3.3", "3.3.14-r2", "0.2.5-r1", profiles[0]},
		{"25", "25-packages-packages.adb", "489a2df58f787e40778b7ea4b71b6d5b49fe20008740da84969f5282cfdf5608", "libruby3.4", "3.4.13-r1", "0.2.5-r2", profiles[1]},
	} {
		t.Run(tc.id, func(t *testing.T) {
			index := pinnedIndex(t, filepath.Join(indexes, tc.file), tc.digest)
			cache := downloads.New(filepath.Join(caches, tc.id, "downloads"))
			f, err := cache.OpenRootFS(t.Context(), rootSlot)
			if err != nil {
				t.Fatal(errRoot)
			}
			defer f.Close()
			installed, err := inventory(t.Context(), f, tc.p)
			if err != nil {
				t.Fatal(err)
			}

			// Only test the named candidates. Another dependency, a constrained
			// name or an alternative requires new evidence, not silent fallback.
			want := map[string]string{"libyaml": tc.yaml, tc.abi: tc.ruby}
			for _, name := range strings.Fields("ruby ruby-yaml ruby-bigdecimal ruby-date ruby-digest ruby-enc ruby-pstore ruby-psych ruby-stringio") {
				want[name] = tc.ruby
			}
			deps := make(map[string][]string)
			add := func(name, version, arch string, requires []string) {
				if _, expected := want[name]; !expected {
					return
				}
				if _, dup := deps[name]; dup || arch != "x86_64" || version != want[name] || len(requires) == 0 {
					t.Fatalf("ambiguous index entry for %s", name)
				}
				deps[name] = requires
			}
			if tc.p.manager == "opkg" {
				for block := range strings.SplitSeq(string(index), "\n\n") {
					row := map[string]string{}
					for line := range strings.SplitSeq(block, "\n") {
						key, val, _ := strings.Cut(line, ": ")
						row[key] = val
					}
					add(row["Package"], row["Version"], row["Architecture"], strings.Split(row["Depends"], ", "))
				}
			} else {
				apkRubyRows(t, index, want, add)
			}
			missing, present := map[string]string{}, map[string]string{}
			queue := []string{"ruby", "ruby-yaml"}
			for len(queue) > 0 {
				name := queue[0]
				queue = queue[1:]
				if v, ok := installed[name]; ok {
					present[name] = v
					continue
				}
				if _, done := missing[name]; done {
					continue
				}
				if _, ok := deps[name]; !ok {
					t.Fatal("unmatched dependency in signed snapshot")
				}
				missing[name] = want[name]
				queue = append(queue, deps[name]...)
			}
			if !maps.Equal(missing, want) || strings.Join(slices.Sorted(maps.Keys(present)), " ") != "libc libgmp10 libpthread librt zlib" {
				t.Fatalf("unexpected name closure: %d absent, %d present", len(missing), len(present))
			}
			t.Logf("signed index snapshot, package names only: absent=%v; pre-existing=%v", missing, present)
		})
	}
}

func pinnedIndex(t *testing.T, path, digest string) []byte {
	t.Helper()
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		t.Fatal("cannot open local index snapshot")
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() <= 0 || st.Size() > 3<<20 {
		t.Fatal("unexpected index file")
	}
	b, err := io.ReadAll(io.LimitReader(f, st.Size()+1))
	if err != nil || int64(len(b)) != st.Size() || sum(b) != digest {
		t.Fatal("snapshot changed; re-audit before using it")
	}
	return b
}

// ADB.indx has a large package reference table, unlike ADB.pckg.
// Keep this decoder outside the command; only the pinned fixture reaches it.
func apkRubyRows(t *testing.T, index []byte, want map[string]string, add func(string, string, string, []string)) {
	t.Helper()
	if !bytes.HasPrefix(index, []byte("ADBd")) {
		t.Fatal("unexpected compression")
	}
	z := flate.NewReader(bytes.NewReader(index[4:]))
	defer z.Close()
	header := [12]byte{}
	order := binary.LittleEndian
	if _, err := io.ReadFull(z, header[:]); err != nil || string(header[:8]) != "ADB.indx" {
		t.Fatal("bad index header")
	}
	size := order.Uint32(header[8:])
	if size < 12 || size > 3<<20 {
		t.Fatal("unexpected index length")
	}
	db := make(adb, size-4)
	if _, err := io.ReadFull(z, db); err != nil {
		t.Fatal(err)
	}
	root := db.object(order.Uint32(db[4:]))
	if len(root) < 3 || root[2]>>28 != 0xe {
		t.Fatal("missing package table")
	}
	pos := int(root[2] & 0x0fffffff)
	if pos < 8 || pos+4 > len(db) {
		t.Fatal("bad table offset")
	}
	n := order.Uint32(db[pos:])
	if n < 2 || n > 8192 || pos+int(n)*4 > len(db) {
		t.Fatal("bad table length")
	}
	for i := 1; i < int(n); i++ {
		info := db.object(order.Uint32(db[pos+4*i:]))
		if len(info) < 6 {
			t.Fatal("bad package metadata")
		}
		name := db.text(info[1])
		if _, ok := want[name]; !ok {
			continue
		}
		if len(info) < 16 {
			t.Fatal("missing dependency field")
		}
		refs := db.object(info[15])
		if len(refs) < 2 {
			t.Fatal("empty dependency field")
		}
		var requires []string
		for _, ref := range refs[1:] {
			entry := db.object(ref)
			if len(entry) != 2 {
				t.Fatalf("unsupported constraint for %s", name)
			}
			requires = append(requires, db.text(entry[1]))
		}
		add(name, db.text(info[2]), db.text(info[5]), requires)
	}
}
