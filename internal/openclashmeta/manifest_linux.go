package openclashmeta

import (
	"archive/tar"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"encoding/binary"
	"io"
	"strings"
)

// The pinned OpenWrt IPK is nested gzip/tar, not a Debian ar archive.
// Only read the named control member. Never copy or run lifecycle scripts.
func ipk(b []byte) (Manifest, error) {
	return ipkControl(b, false)
}

// Only the reviewed Ruby archive bytes can opt into the final Description
// continuations observed in the OpenWrt 24.10.8 feed. Never fold an identity,
// dependency or other field, or treat indented text as another control key.
func ipkControl(b []byte, multilineDescription bool) (Manifest, error) {
	control, err := member(b, "./control.tar.gz")
	if err != nil {
		return Manifest{}, err
	}
	fields, err := member(control, "./control")
	if err != nil {
		return Manifest{}, err
	}
	if bytes.ContainsAny(fields, "\x00\r\t") || !bytes.HasSuffix(fields, []byte("\n")) {
		return Manifest{}, errPlugin
	}
	values := make(map[string]string)
	inDescription := false
	for line := range strings.Lines(string(fields)) {
		line = strings.TrimSuffix(line, "\n")
		if strings.HasPrefix(line, " ") {
			if !multilineDescription || !inDescription || strings.Contains(line, ": ") {
				return Manifest{}, errPlugin
			}
			continue
		}
		k, v, ok := strings.Cut(line, ": ")
		if !ok || !fieldValue.MatchString(k) || values[k] != "" || v == "" || multilineDescription && inDescription {
			return Manifest{}, errPlugin
		}
		values[k] = v
		inDescription = k == "Description"
	}
	return Manifest{
		Name: values["Package"], Version: values["Version"], Arch: values["Architecture"],
		Depends: strings.Split(values["Depends"], ", "),
	}, nil
}

func member(b []byte, name string) ([]byte, error) {
	gz, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil, errPlugin
	}
	defer gz.Close()
	limit := int64(16 << 20)
	// A reviewed core IPK can place its control archive *after* a large
	// data.tar.gz. Never enlarge the bounds for the pinned plugin or Ruby.
	if name == "./control.tar.gz" && len(b) > 16<<20 && len(b) <= 32<<20 {
		limit = 33 << 20
	}
	tr := tar.NewReader(io.LimitReader(gz, limit))
	for range 32 {
		h, err := tr.Next()
		if err != nil {
			break
		}
		if h.Name != name {
			continue
		}
		if h.Typeflag != tar.TypeReg || h.Size <= 0 || h.Size > 16<<10 {
			break
		}
		if data, err := io.ReadAll(tr); err == nil {
			return data, nil
		}
		break
	}
	return nil, errPlugin
}

// Narrow APK v3 reader for this pin only. See apk-tools src/adb.h and
// src/apk_adb.h. ADBd = raw DEFLATE; ADB.pckg starts with one ADB metadata
// block. Inspect only its metadata signature and the first DATA header.
func apk(b []byte) (Manifest, error) {
	if !bytes.HasPrefix(b, []byte("ADBd")) {
		return Manifest{}, errPlugin
	}
	r := flate.NewReader(bytes.NewReader(b[4:]))
	defer r.Close()
	var header [12]byte
	if _, err := io.ReadFull(r, header[:]); err != nil || string(header[:8]) != "ADB.pckg" {
		return Manifest{}, errPlugin
	}
	n := binary.LittleEndian.Uint32(header[8:])
	if n < 12 || n > 128<<10 { // first block type 0, size includes 4-byte header
		return Manifest{}, errPlugin
	}
	db := make(adb, n-4)
	if _, err := io.ReadFull(r, db); err != nil || binary.LittleEndian.Uint32(db) != 0 {
		return Manifest{}, errPlugin
	}
	root := db.object(binary.LittleEndian.Uint32(db[4:]))
	if len(root) < 2 {
		return Manifest{}, errPlugin
	}
	info := db.object(root[1]) // ADBI_PKG_PKGINFO
	if len(info) < 16 {
		return Manifest{}, errPlugin
	}
	m := Manifest{Name: db.text(info[1]), Version: db.text(info[2]), Arch: db.text(info[5])}
	deps := db.object(info[15]) // ADBI_PI_DEPENDS
	if len(deps) < 2 {
		return Manifest{}, errPlugin
	}
	for _, ref := range deps[1:] {
		entry := db.object(ref)
		if len(entry) != 2 { // only a name; never silently drop version/match constraints
			return Manifest{}, errPlugin
		}
		m.Depends = append(m.Depends, db.text(entry[1]))
	}
	sig, err := readAPKSignature(r, "pckg", db)
	if err != nil {
		return Manifest{}, err
	}
	m.apkSignature = sig
	return m, nil
}

type adb []byte

// The high nibble is the type, the remaining 28 bits a byte offset.
// Preserve the count at slot zero so field numbers match the schema.
func (db adb) object(ref uint32) []uint32 {
	pos := int(ref & 0x0fffffff)
	if ref>>28 != 0xe || pos < 8 || pos%4 != 0 || pos+4 > len(db) {
		return nil
	}
	n := binary.LittleEndian.Uint32(db[pos:])
	if n < 2 || n > 64 || pos+4*int(n) > len(db) {
		return nil
	}
	fields := make([]uint32, n)
	for i := range fields {
		fields[i] = binary.LittleEndian.Uint32(db[pos+4*i:])
	}
	return fields
}

func (db adb) text(ref uint32) string {
	pos := int(ref & 0x0fffffff)
	if ref>>28 != 8 || pos < 8 || pos >= len(db) {
		return ""
	}
	end := pos + 1 + int(db[pos])
	if end > len(db) {
		return ""
	}
	return string(db[pos+1 : end])
}
