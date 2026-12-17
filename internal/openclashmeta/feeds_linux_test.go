package openclashmeta

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"fnos-router/internal/downloads"
)

func fakeNativeFeed(t *testing.T, tag byte, pkgs []IPK) NativeFeed24 {
	t.Helper()
	var index strings.Builder
	for _, a := range pkgs {
		deps := "libc"
		if a.Name == pluginName {
			deps = strings.Join(example(profiles[0]).Depends, ", ")
		}
		fmt.Fprintf(&index, "Package: %s\nVersion: %s\nArchitecture: %s\nFilename: %s_%s_%s.ipk\nSize: %d\nSHA256sum: %s\nDepends: %s\n\n",
			a.Name, a.Version, a.Arch, a.Name, a.Version, a.Arch, a.Size, a.SHA256, deps)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	wrap := func(data []byte) string {
		header := []byte{'E', 'd', tag, 2, 3, 4, 5, 6, 7, 8}
		return "untrusted comment: test-only\n" + base64.StdEncoding.EncodeToString(append(header, data...)) + "\n"
	}
	return NativeFeed24{Packages: index.String(), Signature: wrap(ed25519.Sign(priv, []byte(index.String()))), PublicKey: wrap(pub)}
}

func syntheticIndexes(t *testing.T, p *releasePolicy) (NativeFeed24, NativeFeed24) {
	t.Helper()
	r := &p.release
	ruby, addon := fakeNativeFeed(t, 1, r.Packages[:11]), fakeNativeFeed(t, 2, r.Packages[11:])
	p.rubyIndexSHA, p.rubyKeySHA = sum([]byte(ruby.Packages)), sum([]byte(ruby.PublicKey))
	r.IndexSHA256 = p.rubyIndexSHA
	r.AddonIndexSHA256, r.AddonKeySHA256 = sum([]byte(addon.Packages)), sum([]byte(addon.PublicKey))
	r.GuestKeySHA256 = [3]string{p.rubyKeySHA, r.AddonKeySHA256, sum([]byte("fixture3"))}
	slices.Sort(r.GuestKeySHA256[:])
	return ruby, addon
}

func TestGuestInstallSignedFeedsRequired(t *testing.T) {
	for name, edit := range map[string]func(f *provisioningFixture){
		"booleanOnly": func(f *provisioningFixture) {
			f.initial.RubyFeed = NativeFeed24{}
			f.initial.AddonFeed = NativeFeed24{}
		},
		"wrongKey":           func(f *provisioningFixture) { f.initial.AddonFeed.PublicKey = f.initial.RubyFeed.PublicKey },
		"tamper":             func(f *provisioningFixture) { f.initial.RubyFeed.Packages += "\n" },
		"forged":             func(f *provisioningFixture) { f.initial.AddonFeed.Signature = f.initial.RubyFeed.Signature },
		"noAddon":            func(f *provisioningFixture) { f.initial.AddonFeed = NativeFeed24{} },
		"extraKeyRecord":     func(f *provisioningFixture) { f.initial.RubyFeed.PublicKey += f.initial.AddonFeed.PublicKey },
		"extraSignature":     func(f *provisioningFixture) { f.initial.RubyFeed.Signature += f.initial.AddonFeed.Signature },
		"addonCoveredByRuby": func(f *provisioningFixture) { f.initial.AddonFeed = f.initial.RubyFeed },
		"driftLocked": func(f *provisioningFixture) {
			f.lock.Probe = func(_ context.Context, _ Release) (Resolution, error) {
				r := f.initial
				r.AddonFeed.Signature += "x"
				return r, nil
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newProvisioning(t)
			edit(f)
			if _, err := f.run(t.Context()); !errors.Is(err, ErrDeclined) || f.begins+f.attempts+f.commits != 0 {
				t.Fatal("incomplete native evidence accepted", err)
			}
		})
	}
}

func TestNativeFeedSignatureAndSelectedRecords(t *testing.T) {
	f := newProvisioning(t)
	feed := f.initial.RubyFeed
	r := f.p.release
	index := feed.Packages
	if _, err := json.Marshal(feed); err == nil || strings.Contains(fmt.Sprintf("%#v", feed), "Package:") {
		t.Fatal("raw feed escaped")
	}
	if !feed.verified(r.IndexSHA256, f.p.rubyKeySHA, r.GuestKeySHA256) {
		t.Fatal("valid fixture rejected")
	}
	feed.Packages += "\n"
	if feed.verified(sum([]byte(feed.Packages)), f.p.rubyKeySHA, r.GuestKeySHA256) {
		t.Fatal("unmatched signature accepted")
	}
	for name, bad := range map[string]string{
		"dup": index + index, "filename": strings.Replace(index, "Filename: ", "Filename: ../", 1),
		"size": strings.Replace(index, "Size: ", "Size: 0", 1), "hash": strings.Replace(index, "SHA256sum: ", "SHA256sum: 0", 1),
		"fieldDup":    strings.Replace(index, "Version: ", "Version: unrelated\nVersion: ", 1),
		"fieldFold":   strings.Replace(index, "Version: ", " Version: ", 1),
		"wrongArch":   strings.Replace(index, "Architecture: x86_64", "Architecture: all", 1),
		"collision":   index + f.initial.AddonFeed.Packages,
		"wrongSlot":   "Package: other\nFilename: " + r.Packages[0].Name + "_" + r.Packages[0].Version + "_x86_64.ipk\n\n" + index,
		"constraint":  strings.Replace(index, "Depends: libc", "Depends: libc (>= 0)", 1),
		"alternative": strings.Replace(index, "Depends: libc", "Depends: libc | alt", 1),
		"conflict":    strings.Replace(index, "Depends: libc", "Conflicts: x\nDepends: libc", 1),
	} {
		t.Run(name, func(t *testing.T) {
			if _, ok := signedDependencies(bad, r.Packages[:11], r.Packages[11:]); ok {
				t.Fatal("ambiguous feed accepted")
			}
		})
	}
	media := []string{}
	for _, a := range downloads.Ruby24Packages() {
		media = append(media, f.bytes[a.ID])
	}
	rows, ok := signedDependencies(index, r.Packages[:11], r.Packages[11:])
	if !ok || !matchIPKs(r.Packages[:11], rows, map[string]string{"libc": "1"}, media) {
		t.Fatal("valid dependency order rejected")
	}
	if matchIPKs(r.Packages[:11], rows, map[string]string{}, media) {
		t.Fatal("missing dependency allowed")
	}
	rows[r.Packages[0].Name] = []string{"kernel"}
	if matchIPKs(r.Packages[:11], rows, map[string]string{"kernel": "1", "libc": "1"}, media) {
		t.Fatal("control/index disagreement accepted")
	}
}

func TestNativeFeedInputLimits(t *testing.T) {
	dir := t.TempDir()
	f, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	p := filepath.Join(dir, "index")
	if err := os.WriteFile(p, []byte("data"), 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := readFeedFile(t.Context(), f, "index", 4); err != nil || got != "data" {
		t.Fatal(err)
	}
	if _, err := readFeedFile(t.Context(), f, "index", 3); err == nil {
		t.Fatal("oversized accepted")
	}
	if err := os.Symlink("index", filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	if _, err := readFeedFile(t.Context(), f, "link", 4); err == nil {
		t.Fatal("symlink followed")
	}
	if err := os.Link(p, filepath.Join(dir, "hard")); err != nil {
		t.Fatal(err)
	}
	if _, err := readFeedFile(t.Context(), f, "index", 4); err == nil {
		t.Fatal("hard link accepted")
	}
}
