package openclashmeta

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"slices"
	"strconv"
	"strings"
)

const (
	opkgKeyDir = "etc/opkg/keys/"
	rubyKeyID  = "d310c6f2833e97f7"
	// Exact original key *file* in both 24.x archives. Its public key also
	// matches openwrt/keyring@fbae29d/usign/d310c6f2833e97f7, independently
	// pinned in the release maintenance tests. Neither key IDs nor unsigned
	// comments select a trust anchor.
	rubyKeySHA   = "e3624aa9be785362a172595b4919b233268871c4365a9b8da2b42ac41745ad95"
	maxFeedBytes = 3 << 20
)

var errNativeFeed = errors.New("固定的 24 版索引、来宾公钥、分离签名或实际依赖包不匹配；未放行安装")

// NativeFeed24 carries the raw, immutable uncompressed Packages file,
// detached Packages.sig and existing guest key file. It grants no authority.
// The agent cannot supply a new key: both the reviewed digest and the
// original guest key set must independently match.
type NativeFeed24 struct {
	Packages, Signature, PublicKey string
}

func (NativeFeed24) String() string               { return "openclashmeta.NativeFeed24{redacted}" }
func (f NativeFeed24) GoString() string           { return f.String() }
func (NativeFeed24) MarshalJSON() ([]byte, error) { return nil, errNativeFeed }

func usignRecord(raw string, n int) []byte {
	if len(raw) > 512 || strings.ContainsAny(raw, "\r\x00") {
		return nil
	}
	h, rest, ok := strings.Cut(raw, "\n")
	body, tail, done := strings.Cut(rest, "\n")
	if !ok || !done || tail != "" || !strings.HasPrefix(h, "untrusted comment: ") ||
		len(body) != base64.StdEncoding.EncodedLen(n+10) {
		return nil
	}
	b, err := base64.StdEncoding.Strict().DecodeString(body)
	if err != nil || len(b) != n+10 || string(b[:2]) != "Ed" {
		return nil
	}
	return b
}

// Authenticate the entire index before interpreting any records. The key
// must match a fixed guest key-file hash, not just its eight-byte usign ID.
func (f NativeFeed24) verified(indexSHA, keySHA string, keys [3]string) bool {
	if !validDigest(indexSHA) || !validDigest(keySHA) || !slices.Contains(keys[:], keySHA) ||
		len(f.Packages) == 0 || len(f.Packages) > maxFeedBytes || len(f.PublicKey) > 512 ||
		sum([]byte(f.Packages)) != indexSHA || sum([]byte(f.PublicKey)) != keySHA {
		return false
	}
	key, sig := usignRecord(f.PublicKey, ed25519.PublicKeySize), usignRecord(f.Signature, ed25519.SignatureSize)
	return key != nil && sig != nil && bytes.Equal(key[:10], sig[:10]) &&
		ed25519.Verify(ed25519.PublicKey(key[10:]), []byte(f.Packages), sig[10:])
}

// Accept exactly one row per selected filename and package, with no overlap
// between the dependency feed and the separately approved add-on feed.
// Only the pinned opkg grammar is supported. No providers, constraints,
// replacements or alternatives can silently introduce another package.
func signedDependencies(index string, selected, excluded []IPK) (map[string][]string, bool) {
	if len(index) == 0 || len(index) > maxFeedBytes || !strings.HasSuffix(index, "\n\n") || strings.ContainsAny(index, "\x00\r") {
		return nil, false
	}
	want, filenames := make(map[string]IPK), make(map[string]string)
	for _, a := range selected {
		want[a.Name] = a
		filenames[a.Name+"_"+a.Version+"_"+a.Arch+".ipk"] = a.Name
	}
	if len(want) != len(selected) || len(filenames) != len(selected) || len(want) == 0 {
		return nil, false
	}
	seen := make(map[string][]string)
	for block := range strings.SplitSeq(strings.TrimSuffix(index, "\n\n"), "\n\n") {
		first, _, _ := strings.Cut(block, "\n")
		name, ok := strings.CutPrefix(first, "Package: ")
		if !ok || !fieldValue.MatchString(name) || strings.Contains(block, "\nPackage: ") ||
			len(block) > 128<<10 || slices.ContainsFunc(excluded, func(a IPK) bool { return a.Name == name }) {
			return nil, false
		}
		a, selected := want[name]
		if !selected {
			for line := range strings.SplitSeq(block, "\n") {
				if file, ok := strings.CutPrefix(line, "Filename: "); ok && filenames[file] != "" {
					return nil, false
				}
			}
			continue
		}
		if seen[name] != nil {
			return nil, false
		}
		fields := map[string]string{}
		description := false
		for line := range strings.SplitSeq(block, "\n") {
			if description && strings.HasPrefix(line, " ") {
				continue
			}
			k, v, ok := strings.Cut(line, ": ")
			if !ok || description || !fieldValue.MatchString(k) || v == "" || fields[k] != "" {
				return nil, false
			}
			fields[k] = v
			description = k == "Description"
		}
		if fields["Version"] != a.Version || fields["Architecture"] != a.Arch ||
			fields["Size"] != strconv.FormatInt(a.Size, 10) || fields["SHA256sum"] != a.SHA256 ||
			filenames[fields["Filename"]] != name || fields["Conflicts"] != "" || fields["Replaces"] != "" {
			return nil, false
		}
		deps := strings.Split(fields["Depends"], ", ")
		slices.Sort(deps)
		for i, dep := range deps {
			if !fieldValue.MatchString(dep) || i > 0 && deps[i-1] == dep {
				return nil, false
			}
		}
		seen[name] = deps
	}
	return seen, len(seen) == len(want)
}

func guestRubyKey(files map[string][]byte, pins [3]string) (string, error) {
	if len(files) != len(pins) {
		return "", errNativeFeed
	}
	var hashes []string
	for path, raw := range files {
		k := usignRecord(string(raw), ed25519.PublicKeySize)
		if k == nil || path != opkgKeyDir+hex.EncodeToString(k[2:10]) {
			return "", errNativeFeed
		}
		hashes = append(hashes, sum(raw))
	}
	slices.Sort(hashes)
	key := files[opkgKeyDir+rubyKeyID]
	if !slices.Equal(hashes, pins[:]) || sum(key) != rubyKeySHA {
		return "", errNativeFeed
	}
	return string(key), nil
}

// Check pins, signed dependency edges, the exact IPK control and package
// order against the original inventory. This is additional evidence, never
// a replacement for the live native solver, ABI checks or authorizations.
func matchIPKs(pkgs []IPK, signed map[string][]string, installed map[string]string, media []string) bool {
	if len(media) != len(pkgs) || len(signed) != len(pkgs) {
		return false
	}
	for i, a := range pkgs {
		if installed[a.Name] != "" || len(signed[a.Name]) == 0 || int64(len(media[i])) != a.Size || sum([]byte(media[i])) != a.SHA256 {
			return false
		}
		m, err := ipkControl([]byte(media[i]), a.Name != pluginName && a.Name != "mihomo")
		slices.Sort(m.Depends)
		if err != nil || m.Name != a.Name || m.Version != a.Version || m.Arch != a.Arch || !slices.Equal(m.Depends, signed[a.Name]) {
			return false
		}
		for _, dep := range m.Depends {
			if installed[dep] == "" {
				return false
			}
		}
		installed[a.Name] = a.Version
	}
	return true
}
