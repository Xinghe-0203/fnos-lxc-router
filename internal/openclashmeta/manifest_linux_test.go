package openclashmeta

import (
	"archive/tar"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"encoding/binary"
	"fmt"
	"slices"
	"strings"
	"testing"

	"fnos-router/internal/downloads"
)

type item struct {
	name string
	body []byte
}

func archive(t *testing.T, entries ...item) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		if err := tw.WriteHeader(&tar.Header{Name: e.name, Size: int64(len(e.body)), Mode: 0644}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(e.body); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func ipkFixture(t *testing.T, m Manifest) []byte {
	t.Helper()
	control := fmt.Sprintf("Package: %s\nArchitecture: %s\nVersion: %s\nDepends: %s\n", m.Name, m.Arch, m.Version, strings.Join(m.Depends, ", "))
	return archive(t,
		item{"./debian-binary", []byte("2.0\n")},
		item{"./data.tar.gz", []byte("ignored")},
		item{"./control.tar.gz", archive(t, item{"./postinst", []byte("not a script")}, item{"./control", []byte(control)})},
	)
}

// Synthetic ADB containing only the fields consumed by the pin-specific reader.
// No third-party binaries, keys, package scripts or network access.
func apkFixture(t *testing.T, m Manifest, withConstraint bool) []byte {
	t.Helper()
	db := make([]byte, 8)
	le := binary.LittleEndian
	text := func(s string) uint32 {
		ref := 0x80000000 | uint32(len(db))
		db = append(append(db, byte(len(s))), s...)
		return ref
	}
	object := func(fields ...uint32) uint32 {
		for len(db)%4 != 0 {
			db = append(db, 0)
		}
		ref := 0xe0000000 | uint32(len(db))
		db = le.AppendUint32(db, uint32(len(fields)+1))
		for _, v := range fields {
			db = le.AppendUint32(db, v)
		}
		return ref
	}
	var deps []uint32
	for _, d := range m.Depends {
		name := text(d)
		if withConstraint {
			deps = append(deps, object(name, text("999")))
		} else {
			deps = append(deps, object(name))
		}
	}
	fi := make([]uint32, 15)
	fi[0], fi[1], fi[4], fi[14] = text(m.Name), text(m.Version), text(m.Arch), object(deps...)
	root := object(object(fi...))
	le.PutUint32(db[4:], root)
	block := le.AppendUint32([]byte("ADB.pckg"), uint32(len(db)+4))
	var buf bytes.Buffer
	buf.WriteString("ADBd")
	z, err := flate.NewWriter(&buf, flate.BestSpeed)
	if err != nil {
		t.Fatal(err)
	}
	// A synthetic signature-shaped record and one DATA header, not a valid signature.
	block = append(block, db...)
	block = append(block, make([]byte, (-len(block))&7)...)
	block = append(block, signatureBlock()...)
	block = le.AppendUint32(block, 2<<30|5)
	block = append(block, 1, 0, 0, 0)
	if _, err := z.Write(block); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func example(p profile) Manifest {
	deps := strings.Fields("libc dnsmasq-full bash curl ca-bundle ip-full ruby ruby-yaml kmod-tun unzip")
	if p.format == "apk" {
		deps = append(deps, "luci-compat")
	}
	return Manifest{Name: pluginName, Arch: p.arch, Version: pluginVersion, Depends: deps}
}

func TestPackagePinsTrackCatalog(t *testing.T) {
	catalog := downloads.New(t.TempDir()).Catalog()
	for _, p := range profiles {
		if !slices.ContainsFunc(catalog, func(a downloads.Artifact) bool {
			return a.ID == "openclash-"+p.format && a.Kind == "package" && a.Format == p.format &&
				a.Version == pluginVersion && a.Arch == p.arch && a.Size == p.pluginSize && a.SHA256 == p.pluginSHA
		}) {
			t.Fatalf("re-audit %s: pins changed", p.format)
		}
	}
}

func TestPluginInspection(t *testing.T) {
	for _, p := range profiles {
		t.Run(p.format, func(t *testing.T) {
			build := func(m Manifest) []byte {
				if p.format == "apk" {
					return apkFixture(t, m, false)
				}
				return ipkFixture(t, m)
			}
			pin := func(b []byte) profile {
				q := p
				q.pluginSHA, q.pluginSize = sum(b), int64(len(b))
				return q
			}
			b := build(example(p))
			q := pin(b)
			got, err := verifiedPlugin(bytes.NewReader(b), q)
			if err != nil || got.Format != p.format || got.Arch != p.arch || got.SHA != sum(b) || len(got.Depends) != len(example(p).Depends) {
				t.Fatalf("valid fixture rejected: %+v, %v", got, err)
			}
			for _, bad := range [][]byte{b[:len(b)-1], append(slices.Clone(b), 0), bytes.Repeat([]byte{1}, len(b))} {
				if _, err := verifiedPlugin(bytes.NewReader(bad), q); err != errPlugin {
					t.Fatal("accepted altered bytes")
				}
			}
			for tc, mutate := range map[string]func(*Manifest){
				"name":      func(m *Manifest) { m.Name = "another" },
				"version":   func(m *Manifest) { m.Version = "0.49" },
				"arch":      func(m *Manifest) { m.Arch = "aarch64" },
				"missing":   func(m *Manifest) { m.Depends = m.Depends[:len(m.Depends)-1] },
				"extra":     func(m *Manifest) { m.Depends = append(m.Depends, "other") },
				"duplicate": func(m *Manifest) { m.Depends[1] = m.Depends[0] },
			} {
				t.Run(tc, func(t *testing.T) {
					m := example(p)
					mutate(&m)
					b := build(m)
					if _, err := verifiedPlugin(bytes.NewReader(b), pin(b)); err != errPlugin {
						t.Fatal("accepted wrong metadata")
					}
				})
			}
			if p.format == "apk" {
				b = apkFixture(t, example(p), true)
				if _, err := verifiedPlugin(bytes.NewReader(b), pin(b)); err != errPlugin {
					t.Fatal("ignored versioned dependency")
				}
				b = ipkFixture(t, example(p))
			} else {
				b = apkFixture(t, example(p), false)
			}
			if _, err := verifiedPlugin(bytes.NewReader(b), pin(b)); err != errPlugin {
				t.Fatal("accepted wrong package format")
			}
		})
	}
}

func TestADBInvalidOffsets(t *testing.T) {
	db := adb(make([]byte, 16))
	for _, ref := range []uint32{0, 0xe0000000, 0xe0000009, 0xefffffff, 0xd0000008, 0xe0000008} {
		if db.object(ref) != nil {
			t.Fatalf("bad object ref %x accepted", ref)
		}
	}
	db[8] = 255
	if db.object(0xe0000008) != nil || db.text(0x80000008) != "" || db.text(0x8fffffff) != "" {
		t.Fatal("accepted out-of-block length")
	}
}

func TestRuby24TerminalDescription(t *testing.T) {
	const identity = "Package: ruby-yaml\nArchitecture: x86_64\nVersion: 3.3.14-r2\nDepends: libc, ruby, ruby-pstore, ruby-psych\n"
	const desc = "Description:  Ruby module\n"
	const text = " plain continuation\n \n Provides:\n \n - /usr/lib/ruby/3.3/yaml.rb \n \n"
	read := func(control string, enabled bool) (Manifest, error) {
		b := archive(t, item{"./control.tar.gz", archive(t, item{"./control", []byte(control)})})
		return ipkControl(b, enabled)
	}
	m, err := read(identity+desc+text, true)
	if err != nil || m.Name != "ruby-yaml" || m.Arch != "x86_64" || m.Version != "3.3.14-r2" || !slices.Equal(m.Depends, strings.Fields("libc ruby ruby-pstore ruby-psych")) {
		t.Fatal("legitimate terminal Description changed package identity", err)
	}
	if _, err := read(identity+desc+text, false); err != errPlugin {
		t.Fatal("folding reached plugin or core")
	}
	for name, bad := range map[string]string{
		"orphan":             text + identity,
		"dependency-fold":    identity + " more\n" + desc,
		"identity-fold":      strings.Replace(identity, "Version:", " bad\nVersion:", 1) + desc,
		"duplicate":          identity + "Package: other\n" + desc,
		"indented-field":     identity + desc + " Version: other\n",
		"following-field":    identity + desc + text + "Filename: other\n",
		"second-description": identity + desc + text + desc,
		"tab":                identity + desc + "\tline\n",
		"carriage-return":    identity + desc + " line\r\n",
		"nul":                identity + desc + " line\x00\n",
		"unterminated":       identity + desc + " line",
	} {
		if _, err := read(bad, true); err != errPlugin {
			t.Error("accepted", name)
		}
	}
}
