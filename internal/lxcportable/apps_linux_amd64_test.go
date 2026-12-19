//go:build linux && amd64

package lxcportable

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const appSelector = "config openclash 'config'\n\toption small_flash_memory '0'\n\toption config_path '/etc/openclash/config/test.yaml'\n\toption token 'private-tail'\nconfig overwrite\n\toption config_path 'all'\n"
const appHistory = "etc/openclash/history/test.db"
const appRules = "etc/openclash/rule_provider/inert.mrs"

func appFixture(t *testing.T, apk bool) (sample, LANChange) {
	t.Helper()
	x, c := lanFixture(t)
	files := map[string]string{
		appInit: "synthetic init", appMain: "synthetic helper", appUCI: appSelector,
		appCore: strings.Repeat("never-run", 10000), appHistory: "history data", appRules: "inert binary\x00fixture",
		"etc/openclash/config/other.yaml": "inactive profile", "etc/config/istore": "other app state",
	}
	version := "24.10.8'\nDISTRIB_REVISION='2026073111"
	if apk {
		version = "25.12.6'\nDISTRIB_REVISION='2026112721"
		files[appAPK] = "P:kernel\nV:1\nA:x86_64\nf:S\n\nP:luci-app-openclash\nV:0.48.002\nA:noarch\nf:S\n\n"
		files[appArch] = "x86_64\n"
	} else {
		files[appOPKG] = "Package: kernel\nVersion: 1\nArchitecture: x86_64\nStatus: install ok installed\n\nPackage: luci-app-openclash\nVersion: 0.48.002\nArchitecture: all\nStatus: install ok installed\n\n"
	}
	files[appRelease] = "DISTRIB_ID='iStoreOS'\nDISTRIB_RELEASE='" + version + "'\nDISTRIB_TARGET='x86/64'\nDISTRIB_ARCH='x86_64'\n"
	writeServiceFiles(t, x.src.root, files)
	for _, name := range []string{appInit, appMain, appCore} {
		must(t, os.Chmod(filepath.Join(x.src.root, name), 0755))
	}
	must(t, os.Symlink("/"+appCore, filepath.Join(x.src.root, "etc/openclash/clash")))
	must(t, os.Symlink("history/test.db", filepath.Join(x.src.root, "etc/openclash/cache.db")))
	must(t, os.Link(filepath.Join(x.src.root, appRules), filepath.Join(x.src.root, appRules+".link")))
	return x, c
}

func testDigest(t *testing.T, root, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, name))
	must(t, err)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func TestColdAppDataOriginalAndLAN(t *testing.T) {
	for _, manager := range []string{"opkg", "apk"} {
		t.Run(manager, func(t *testing.T) {
			x, c := appFixture(t, manager == "apk")
			plain, original := x.export(t)
			var output bytes.Buffer
			m, a, files, err := x.store.exportApps(t.Context(), x.src, sampleID, x.key, &output, &c.Source, x.local, privateRoot)
			must(t, err)
			if m != plain || !bytes.Equal(output.Bytes(), original) || files == nil || files.Network != testDigest(t, x.src.root, lanPath) ||
				a.Manager != manager || a.Core != testDigest(t, x.src.root, appCore) || a.Profile != testDigest(t, x.src.root, profilePath) ||
				a.Entries < 12 || !validHex(a.SHA256, 64) || a.SHA256 == m.SHA256 {
				t.Fatal("evidence not bound to archive")
			}
			b, err := json.Marshal(a)
			must(t, err)
			for _, private := range []string{"private-tail", "test.yaml", "etc/", "never-run", "history data", "inert binary", "selector", "token"} {
				if bytes.Contains(b, []byte(private)) {
					t.Fatal("private value in inventory")
				}
			}
			got, r, err := x.store.VerifyApps(t.Context(), bytes.NewReader(original), x.pub)
			must(t, err)
			if m != got || a != r {
				t.Fatal("source and receive data differ")
			}
			noFiles(t, x.dst.private)
			must(t, x.restore(t, m, original))
			derived, err := x.store.ReviewLAN(t.Context(), bytes.NewReader(original), x.pub, m, c)
			must(t, err)
			must(t, x.store.restoreLAN(t.Context(), bytes.NewReader(original), x.pub, derived, c, x.dst, x.mapping))
			checkLANDisk(t, x, original, derived, c)
			for _, root := range []string{m.SHA256, derived.UnsignedRootfsSHA256} {
				dst := x
				dst.src.root = filepath.Join(x.dst.private, root, "rootfs")
				// Only reread the restored static tree. No new signing,
				// identity, guest startup or active router is involved.
				check := newAppCheck()
				want := m
				if root != m.SHA256 {
					want = derived.inventory()
				}
				tmp, err := x.store.spool()
				must(t, err)
				_, err = writeTree(t.Context(), dst.src.root, Manifest{}, maxBytes, tmp, dst.local, privateRoot)
				must(t, err)
				must(t, readTree(t.Context(), tmp, want, check))
				must(t, tmp.Close())
				if check.data != a || testDigest(t, dst.src.root, "etc/config/istore") != testDigest(t, x.src.root, "etc/config/istore") {
					t.Fatal("app data or other iStore state lost")
				}
				check.clear()
			}
			noFiles(t, x.store.Dir)
		})
	}
}

func TestColdAppDataRefusesIncompleteSignedSources(t *testing.T) {
	for _, name := range []string{"missing-plugin-record", "configuration-only", "init", "helper", "core", "profile", "empty-profile", "non-executable", "writable", "symlink", "temporary", "dangling", "wrong-history", "trailing-slash", "unsupported-release", "duplicate-db", "missing-selector"} {
		t.Run(name, func(t *testing.T) {
			x, _ := appFixture(t, false)
			p := func(n string) string { return filepath.Join(x.src.root, n) }
			switch name {
			case "missing-plugin-record":
				writeServiceFiles(t, x.src.root, map[string]string{appOPKG: "Package: kernel\nVersion: 1\nArchitecture: x86_64\nStatus: install ok installed\nDepends: luci-app-openclash\n\n"})
			case "configuration-only":
				must(t, os.Remove(p(appOPKG)))
			case "init":
				must(t, os.Remove(p(appInit)))
			case "helper":
				must(t, os.Remove(p(appMain)))
			case "core":
				must(t, os.Remove(p(appCore)))
			case "profile":
				must(t, os.Remove(p(profilePath)))
			case "empty-profile":
				must(t, os.Truncate(p(profilePath), 0))
			case "non-executable":
				must(t, os.Chmod(p(appCore), 0600))
			case "writable":
				must(t, os.Chmod(p(appUCI), 0666))
			case "symlink":
				must(t, os.Remove(p(profilePath)))
				must(t, os.Symlink("other.yaml", p(profilePath)))
			case "temporary":
				must(t, os.Symlink("/tmp/etc/openclash/GeoSite.dat", p("etc/openclash/GeoSite.dat")))
			case "dangling":
				must(t, os.Remove(p(appHistory)))
			case "wrong-history":
				must(t, os.Remove(p("etc/openclash/cache.db")))
				must(t, os.Symlink("/"+appCore, p("etc/openclash/cache.db")))
			case "trailing-slash":
				must(t, os.Remove(p("etc/openclash/clash")))
				must(t, os.Symlink("/"+appCore+"/", p("etc/openclash/clash")))
			case "unsupported-release":
				writeServiceFiles(t, x.src.root, map[string]string{appRelease: "DISTRIB_ID='OpenWrt'\n"})
			case "duplicate-db":
				writeServiceFiles(t, x.src.root, map[string]string{appAPK: "other"})
			case "missing-selector":
				writeServiceFiles(t, x.src.root, map[string]string{appUCI: "config openclash 'config'\n"})
			}
			_, wire := x.export(t)
			_, err := x.store.Verify(t.Context(), bytes.NewReader(wire), x.pub)
			must(t, err)
			m, a, err := x.store.VerifyApps(t.Context(), bytes.NewReader(wire), x.pub)
			if !errors.Is(err, ErrAppData) || m != (Manifest{}) || a != (AppData{}) {
				t.Fatal("strict read accepted incomplete file set", err)
			}
			var output bytes.Buffer
			m, a, lan, err := x.store.exportApps(t.Context(), x.src, sampleID, x.key, &output, nil, x.local, privateRoot)
			if !errors.Is(err, ErrAppData) || m != (Manifest{}) || a != (AppData{}) || lan != nil || output.Len() != 0 {
				t.Fatal("incomplete source published", err)
			}
			noFiles(t, x.store.Dir)
			noFiles(t, x.dst.private)
		})
	}
}

func TestColdAppDataAuthenticationAndScope(t *testing.T) {
	x, _ := appFixture(t, false)
	var out bytes.Buffer
	m, a, lan, err := x.store.exportApps(t.Context(), x.src, sampleID, x.key, &out, nil, x.local, privateRoot)
	must(t, err)
	if lan != nil {
		t.Fatal("ordinary export supplied LAN evidence")
	}
	changed := bytes.Clone(out.Bytes())
	index := bytes.Index(changed, []byte("history data"))
	if index < 0 {
		t.Fatal("fixture absent")
	}
	changed[index] ^= 1
	other := fixture(t)
	for _, tc := range []struct {
		src io.Reader
		key []byte
	}{
		{bytes.NewReader(changed), x.pub}, {bytes.NewReader(out.Bytes()), other.pub},
		{bytes.NewReader(append(bytes.Clone(out.Bytes()), 1)), x.pub},
	} {
		got, data, err := x.store.VerifyApps(t.Context(), tc.src, tc.key)
		if err == nil || data != (AppData{}) || got != (Manifest{}) {
			t.Fatal("unauthenticated evidence leaked")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, data, err := x.store.VerifyApps(ctx, bytes.NewReader(out.Bytes()), x.pub); !errors.Is(err, context.Canceled) || data != (AppData{}) {
		t.Fatal("ignored cancellation")
	}
	writeServiceFiles(t, x.src.root, map[string]string{appHistory: "new history"})
	m2, a2, _, err := x.store.exportApps(t.Context(), x.src, sampleID, x.key, io.Discard, nil, x.local, privateRoot)
	must(t, err)
	if m2.SHA256 == m.SHA256 || a2.SHA256 == a.SHA256 || a2.Profile != a.Profile || a2.Core != a.Core {
		t.Fatal("unselected history changes not represented")
	}
	x.src.afterFailure = true
	_, data, _, err := x.store.exportApps(t.Context(), x.src, sampleID, x.key, io.Discard, nil, x.local, privateRoot)
	if !errors.Is(err, errBusy) || data != (AppData{}) {
		t.Fatal("failed source lease returned evidence")
	}
	noFiles(t, x.store.Dir)
}

func TestColdAppSelectorSubset(t *testing.T) {
	for _, file := range []string{"test.yaml", "演示 01.yml", "2026-测试.yaml"} {
		if got := selectedGuestFile([]byte(strings.Replace(appSelector, "test.yaml", file, 1))); got != "etc/openclash/config/"+file {
			t.Fatal("wrong selected path")
		}
	}
	for _, bad := range []string{
		"config openclash 'config'\noption config_path '/etc/openclash/config/a.yaml'\n",
		appSelector + appSelector, appSelector + "config unrelated 'config'\n", strings.Replace(appSelector, "small_flash_memory '0'", "small_flash_memory '1'", 1),
		strings.Replace(appSelector, "option config_path", "list config_path", 1), strings.Replace(appSelector, "option config_path", "option config_path '/etc/openclash/config/test.yaml'\noption config_path", 1),
		strings.Replace(appSelector, "test.yaml", "sub/test.yaml", 1), strings.Replace(appSelector, "test.yaml", "../test.yaml", 1), strings.Replace(appSelector, "test.yaml", "a\tb.yaml", 1),
		strings.Replace(appSelector, "test.yaml", "a.yaml' ; option config_path 'b.yaml", 1),
		strings.Replace(appSelector, "test.yaml", "a.yaml\x00", 1), strings.Replace(appSelector, "test.yaml", "a\\\nb.yaml", 1),
		strings.TrimSuffix(appSelector, "\n"), strings.Repeat("#\n", 128<<10) + appSelector,
	} {
		if selectedGuestFile([]byte(bad)) != "" {
			t.Fatal("ambiguous or temporary selection accepted")
		}
	}
}
