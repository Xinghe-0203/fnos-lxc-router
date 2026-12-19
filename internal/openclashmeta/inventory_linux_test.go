package openclashmeta

import (
	"bytes"
	"context"
	"errors"
	"io"
	"maps"
	"slices"
	"strings"
	"testing"
)

func inventory(ctx context.Context, src io.Reader, p profile) (map[string]string, error) {
	return readInventory(ctx, src, p, make(map[string][]byte))
}

func sampleFiles(p profile) map[string][]byte {
	rel, rev, _ := strings.Cut(p.version, "-")
	files := map[string][]byte{releasePath: []byte("DISTRIB_ID='iStoreOS'\nDISTRIB_RELEASE='" + rel + "'\nDISTRIB_REVISION='" + rev + "'\nDISTRIB_TARGET='x86/64'\nDISTRIB_ARCH='x86_64'\n")}
	var body strings.Builder
	for _, name := range strings.Fields("kernel libc " + firewall4) {
		if name == "ruby" || name == "ruby-yaml" {
			continue
		}
		if p.manager == "apk" {
			body.WriteString("P:" + name + "\nV:1.2-r1\nA:x86_64\nf:S\nD:ruby-yaml\np:ruby\nR:ruby\n\n")
		} else {
			body.WriteString("Package: " + name + "\nVersion: 1.2-r1\nArchitecture: x86_64\nStatus: install hold installed\nDepends: ruby-yaml\nProvides: ruby\n\n")
		}
	}
	if p.manager == "apk" {
		files[apkArch] = []byte("x86_64\n")
		files[apkDB] = []byte(body.String())
	} else {
		files[opkgDB] = []byte(body.String())
	}
	return files
}

func TestGuestInventory(t *testing.T) {
	for _, p := range profiles {
		t.Run(p.manager, func(t *testing.T) {
			var entries []item
			for k, v := range sampleFiles(p) {
				entries = append(entries, item{"./" + k, v})
			}
			data := archive(t, entries...)
			q := p
			q.rootSHA = sum(data)
			records, err := inventory(t.Context(), bytes.NewReader(data), q)
			if err != nil {
				t.Fatal(err)
			}
			r := summarize(q, example(q), records)
			if !slices.Equal(r.KmodRecords, []string{"kmod-inet-diag", "kmod-nft-tproxy", "kmod-tun"}) || !slices.Contains(r.NotChecked, "host-kernel-capabilities") {
				t.Fatalf("package records are not host evidence: %+v", r)
			}
			want := []string{"ruby", "ruby-yaml"}
			if !slices.Equal(r.MissingDeclared, want) || !slices.Equal(r.MissingFirewall4, want) || r.OpenClashRecord || r.MihomoRecord {
				t.Fatalf("inventory: %+v", r)
			}
			for _, name := range []string{"ruby", "ruby-yaml", pluginName, "mihomo"} {
				records[name] = "1"
			}
			r = summarize(q, example(q), records)
			if len(r.MissingDeclared) > 0 || len(r.MissingFirewall4) > 0 || !r.OpenClashRecord || !r.MihomoRecord || !slices.Contains(r.NotChecked, "host-kernel-capabilities") || !slices.Contains(r.NotChecked, "service-state") || !slices.Contains(r.NotChecked, "mihomo-core") {
				t.Fatal("records cannot establish a running guest")
			}
			delete(records, "firewall4")
			r = summarize(q, example(q), records)
			if len(r.MissingDeclared) != 0 || !slices.Equal(r.MissingFirewall4, []string{"firewall4"}) {
				t.Fatal("mixed plugin and firewall profiles")
			}
			if _, err := inventory(t.Context(), bytes.NewReader(data), p); err != errRoot {
				t.Fatal("accepted wrong digest")
			}
			if _, err := inventory(t.Context(), bytes.NewReader(data[:len(data)-4]), q); err != errRoot {
				t.Fatal("accepted damaged gzip")
			}
			if _, err := inventory(t.Context(), bytes.NewReader(archive(t, append(entries, entries[0])...)), q); err != errDB {
				t.Fatal("accepted duplicate metadata")
			}
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			if _, err := inventory(ctx, bytes.NewReader(data), q); !errors.Is(err, context.Canceled) {
				t.Fatal("ignored cancellation")
			}
		})
	}
}

func TestAmbiguousDatabase(t *testing.T) {
	for _, p := range profiles {
		src := sampleFiles(p)
		db, other, flag, badFlag := opkgDB, apkDB, "install hold installed", "install ok unpacked"
		if p.manager == "apk" {
			db, other, flag, badFlag = apkDB, opkgDB, "f:S", "f:Ss"
		}
		for tc, mutate := range map[string]func(map[string][]byte){
			"dual":          func(f map[string][]byte) { f[other] = f[db] },
			"missing":       func(f map[string][]byte) { delete(f, db) },
			"empty":         func(f map[string][]byte) { f[db] = []byte{} },
			"wrong-db-arch": func(f map[string][]byte) { f[db] = bytes.Replace(f[db], []byte("x86_64"), []byte("arm64"), 1) },
			"wrong-release-arch": func(f map[string][]byte) {
				f[releasePath] = bytes.Replace(f[releasePath], []byte("x86_64"), []byte("mipsel"), 1)
			},
			"wrong-apk-arch":   func(f map[string][]byte) { f[apkArch] = []byte("aarch64\n") },
			"duplicate-marker": func(f map[string][]byte) { f[releasePath] = bytes.Repeat(f[releasePath], 2) },
			"missing-kernel":   func(f map[string][]byte) { f[db] = bytes.Replace(f[db], []byte("kernel"), []byte("kernel-fake"), 1) },
			"broken":           func(f map[string][]byte) { f[db] = bytes.Replace(f[db], []byte(flag), []byte(badFlag), 1) },
			"truncated":        func(f map[string][]byte) { f[db] = f[db][:len(f[db])-1] },
			"duplicate-record": func(f map[string][]byte) { f[db] = bytes.Repeat(f[db], 2) },
			"duplicate-field": func(f map[string][]byte) {
				f[db] = bytes.Replace(f[db], []byte("kernel\n"), []byte("kernel\nP:kernel\nPackage: kernel\n"), 1)
			},
		} {
			t.Run(p.manager+"-"+tc, func(t *testing.T) {
				files := maps.Clone(src)
				mutate(files)
				if _, err := parseFiles(files, p); err != errDB {
					t.Fatal("accepted ambiguous metadata")
				}
			})
		}
	}
}

func TestReadOnlyCompressionPins(t *testing.T) {
	before := pinned24()
	for i, alt := range []string{audit24Go1269, audit25Go1269} {
		want := profiles[i]
		for _, pin := range []string{want.rootSHA, alt} {
			p, ok := auditProfile(pin)
			if !ok || p.rootSHA != pin {
				t.Fatal("lost exact compressed identity")
			}
			p.rootSHA = want.rootSHA
			if p != want {
				t.Fatal("wrong plugin or profile selected")
			}
		}
		for _, bad := range []string{alt[:63], strings.ToUpper(alt), alt + " ", alt[:32] + want.rootSHA[32:]} {
			if _, ok := auditProfile(bad); ok {
				t.Fatal("accepted unknown compression")
			}
		}
	}
	after := pinned24()
	if before != after || after.release.RootSHA256 != root24 || after.guest.rootSHA != root24 || after.trusted(Approvals{}) {
		t.Fatal("audit digest leaked into installation policy")
	}
}

func TestKernelPackageRecordsAreBounded(t *testing.T) {
	records := map[string]string{"kmod-tun-extra": "1", "kmod-nft-tproxy": "1", "unrelated": "1", "kernel": "6.18"}
	r := summarize(profiles[0], Manifest{}, records)
	if !slices.Equal(r.KmodRecords, []string{"kmod-nft-tproxy"}) || !slices.Contains(r.MissingFirewall4, "kmod-tun") || !slices.Contains(r.MissingFirewall4, "kmod-inet-diag") {
		t.Fatal(r)
	}
	delete(records, "kmod-nft-tproxy")
	if got := summarize(profiles[0], Manifest{}, records).KmodRecords; got == nil || len(got) != 0 {
		t.Fatal(got)
	}
}
