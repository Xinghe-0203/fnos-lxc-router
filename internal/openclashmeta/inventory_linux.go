package openclashmeta

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"regexp"
	"strings"

	"fnos-router/internal/downloads"
)

const (
	releasePath = "etc/openwrt_release"
	opkgDB      = "usr/lib/opkg/status"
	apkDB       = "lib/apk/db/installed"
	apkArch     = "etc/apk/arch"
)

type cancellable struct {
	ctx context.Context
	io.Reader
}

func (r cancellable) Read(b []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.Reader.Read(b)
}

// The cache reader already checked the tar layout. This second pass keeps
// only the metadata below, never follows links or writes extracted files.
func readInventory(ctx context.Context, src io.Reader, p profile, keyFiles map[string][]byte) (map[string]string, error) {
	hash := sha256.New()
	in := &io.LimitedReader{R: io.TeeReader(src, hash), N: downloads.MaxCompressedBytes + 1}
	gz, err := gzip.NewReader(in)
	if err != nil {
		return nil, errRoot
	}
	defer gz.Close()
	body := &io.LimitedReader{R: cancellable{ctx, gz}, N: (2 << 30) + 1}
	tr := tar.NewReader(body)
	files := map[string][]byte{}
	for entries := 0; ; entries++ {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err != nil || entries >= 65536 {
			return nil, errRoot
		}
		name := strings.TrimPrefix(h.Name, "./")
		var limit int64
		dest := files
		switch name {
		case opkgDB, apkDB:
			limit = 4 << 20
		case releasePath, apkArch:
			limit = 16 << 10
		case opkgKeyDir + "a56f16274c6d486b", opkgKeyDir + "e767f93a0951ff45", opkgKeyDir + rubyKeyID:
			if p.manager != "opkg" {
				return nil, errNativeFeed
			}
			dest = keyFiles
			limit = 512
		default:
			if p.manager == "opkg" && strings.HasPrefix(name, opkgKeyDir) && name != opkgKeyDir {
				return nil, errNativeFeed
			}
			if p.manager != "apk" || !strings.HasPrefix(name, guestKeyDir) || name == guestKeyDir {
				continue
			}
			if !guestPEM(name) {
				return nil, errGuestKeys
			}
			dest = keyFiles
			limit = 1 << 10
		}
		if h.Typeflag != tar.TypeReg || h.Size <= 0 || h.Size > limit || dest[name] != nil {
			return nil, errDB
		}
		dest[name] = make([]byte, h.Size)
		if _, err = io.ReadFull(tr, dest[name]); err != nil {
			return nil, errRoot
		}
	}
	// Drain padding, including gzip CRC/size checks. Only then process the
	// captured metadata. The caller's pin cannot introduce a new release.
	_, err = io.Copy(io.Discard, body)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil || body.N == 0 || in.N == 0 || hex.EncodeToString(hash.Sum(nil)) != p.rootSHA {
		return nil, errRoot
	}
	return parseFiles(files, p)
}

func parseFiles(files map[string][]byte, p profile) (map[string]string, error) {
	return parseReceiptFiles(files, p, nil)
}

func parseReceiptFiles(files map[string][]byte, p profile, requested map[string]IPK) (map[string]string, error) {
	release, revision, _ := strings.Cut(p.version, "-")
	expected := map[string]string{
		"DISTRIB_ID": "'iStoreOS'", "DISTRIB_TARGET": "'x86/64'", "DISTRIB_ARCH": "'x86_64'",
		"DISTRIB_RELEASE": "'" + release + "'", "DISTRIB_REVISION": "'" + revision + "'",
	}
	// Read literal fields only. A guest release marker is never a shell script.
	for line := range strings.Lines(string(files[releasePath])) {
		k, v, ok := strings.Cut(strings.TrimSuffix(line, "\n"), "=")
		if !ok {
			return nil, errDB
		}
		if want, known := expected[k]; known {
			if want == "" || want != v {
				return nil, errDB
			}
			expected[k] = ""
		}
	}
	for _, v := range expected {
		if v != "" {
			return nil, errDB
		}
	}
	if p.manager == "opkg" && files[opkgDB] != nil && files[apkDB] == nil && files[apkArch] == nil {
		return parseInstalled(files[opkgDB], false, requested)
	}
	if p.manager == "apk" && files[apkDB] != nil && files[opkgDB] == nil && string(files[apkArch]) == "x86_64\n" {
		return parseInstalled(files[apkDB], true, nil)
	}
	return nil, errDB
}

var fieldValue = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+_~-]{0,127}$`)

// Only literal package names with complete records count. A dependency,
// provider, filename, broken record or residual config is never proof.
func parseInstalled(b []byte, isAPK bool, requested map[string]IPK) (map[string]string, error) {
	if len(b) == 0 || bytes.ContainsAny(b, "\x00\r") || !bytes.HasSuffix(b, []byte("\n\n")) {
		return nil, errDB
	}
	keys := [4]string{"Package", "Version", "Architecture", "Status"}
	separator, universal := ": ", "all"
	if isAPK {
		keys = [4]string{"P", "V", "A", "f"}
		separator, universal = ":", "noarch"
	}
	records := make(map[string]string)
	for record := range strings.SplitSeq(string(b[:len(b)-2]), "\n\n") {
		if record == "" || len(record) > 128<<10 || len(records) >= 16384 {
			return nil, errDB
		}
		var fields [4]string
		for line := range strings.SplitSeq(record, "\n") {
			k, v, ok := strings.Cut(line, separator)
			for idx, name := range keys {
				if k == name {
					if !ok || v == "" || fields[idx] != "" {
						return nil, errDB
					}
					fields[idx] = v
				}
			}
		}
		name, version, arch, status := fields[0], fields[1], fields[2], fields[3]
		if !fieldValue.MatchString(name) || !fieldValue.MatchString(version) || records[name] != "" ||
			(arch != "x86_64" && arch != universal) {
			return nil, errDB
		}
		// In the pinned APK database, uppercase S marks sha256-160.
		// Lowercase s/f/x mark broken scripts, files or xattrs.
		// opkg-lede 38eccbb1 marks explicitly requested packages SF_USER.
		// Only the pending, exact post-install set may carry this flag.
		// Inventory, prior records and APK verification stay unchanged.
		pkg, approved := requested[name]
		explicit := approved && pkg.Version == version && pkg.Arch == arch && status == "install user installed"
		if isAPK && status != "S" || !isAPK && status != "install ok installed" && status != "install hold installed" && !explicit {
			return nil, errDB
		}
		records[name] = version
	}
	if records["kernel"] == "" {
		return nil, errDB
	}
	return records, nil
}
