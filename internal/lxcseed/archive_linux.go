package lxcseed

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"maps"
	"path"
	"slices"
	"strings"

	"fnos-router/internal/guest"
)

const (
	entries        = 1089
	maxContents    = 12009459
	maxFile        = 1 << 20
	networkPath    = "etc/config/network"
	dhcpPath       = "etc/config/dhcp"
	startupPath    = "etc/rc.d/S35odhcpd"
	ntpStartupPath = "etc/rc.d/S98sysntpd"
	defaultsPath   = "etc/uci-defaults/15_odhcpd"
)

type owner struct{ uid, gid uint32 }
type node struct {
	kind string
	mode uint32
	data []byte
}
type tree map[string]node

func (n node) description() Member {
	if n.kind == "" {
		return Member{Kind: "absent"}
	}
	return Member{n.kind, n.mode, len(n.data), checksum(n.data)}
}

func inventory(t tree, ids owner) Inventory {
	var result Inventory
	h := sha256.New()
	enc := json.NewEncoder(h)
	for _, name := range slices.Sorted(maps.Keys(t)) {
		n := t[name]
		switch n.kind {
		case "file":
			result.Files++
			result.FileBytes += len(n.data)
		case "link":
			result.Links++
		case "dir":
			result.Directories++
		default:
			return Inventory{}
		}
		item := struct {
			Path         string
			UID, GID     uint32
			ModifiedUnix int64
			Member       Member
		}{name, ids.uid, ids.gid, modified, n.description()}
		if enc.Encode(item) != nil {
			return Inventory{}
		}
	}
	result.SHA256 = hex.EncodeToString(h.Sum(nil))
	return result
}

// Authenticate the exact compressed bytes BEFORE interpreting a header.
// OpenRootFS already checked archive framing and the two x86-64 entries;
// enforce this stricter generation's shape as well. No unbounded inflation.
func decode(ctx context.Context, compressed []byte) (tree, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if len(compressed) != compressedSize || checksum(compressed) != SourceSHA256 {
		return nil, ErrSeed
	}
	src := bytes.NewReader(compressed)
	gz, err := gzip.NewReader(src)
	if err != nil {
		return nil, ErrSeed
	}
	defer gz.Close()
	gz.Multistream(false)
	limit := &io.LimitedReader{R: gz, N: tarSize + 1}
	hash := sha256.New()
	payload := io.TeeReader(limit, hash)
	tr := tar.NewReader(payload)
	t := make(tree, entries)
	left := maxContents
	for {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil || add(t, h, tr, &left) != nil {
			return nil, ErrSeed
		}
	}
	// Consume all padding and force gzip checksum/trailer validation.
	if _, err = io.Copy(io.Discard, payload); err != nil || limit.N != 1 || src.Len() != 0 ||
		hex.EncodeToString(hash.Sum(nil)) != archiveSHA256 || left != 0 || len(t) != entries || !validGraph(t) {
		return nil, ErrSeed
	}
	return t, nil
}

func cleanName(s string) bool {
	if s == "" || len(s) > 96 || s == "." || s == ".." || strings.HasPrefix(s, "../") ||
		strings.HasPrefix(s, "/") || path.Clean(s) != s || strings.Count(s, "/") > 9 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("-./_[]", c)) {
			return false
		}
	}
	return true
}

func add(t tree, h *tar.Header, r io.Reader, left *int) error {
	if len(t) >= entries || h.Format != tar.FormatGNU || h.Uid != 0 || h.Gid != 0 ||
		h.Uname != "" || h.Gname != "" || h.Mode < 0 || h.Mode > 0777 || h.Size < 0 || h.Size > maxFile ||
		h.Size > int64(*left) || h.Typeflag != tar.TypeReg && h.Size != 0 ||
		h.Typeflag != tar.TypeSymlink && h.Linkname != "" || len(h.PAXRecords) != 0 || len(h.Xattrs) != 0 ||
		h.Devmajor != 0 || h.Devminor != 0 || h.ModTime.Unix() != modified || h.ModTime.Nanosecond() != 0 {
		return ErrSeed
	}
	name, ok := strings.CutPrefix(h.Name, "./")
	if !ok {
		return ErrSeed
	}
	if h.Typeflag == tar.TypeDir {
		if h.Name == "./" {
			name = "."
		} else if name, ok = strings.CutSuffix(name, "/"); !ok {
			return ErrSeed
		}
	}
	if name == "." {
		if h.Name != "./" || h.Typeflag != tar.TypeDir || len(t) != 0 {
			return ErrSeed
		}
	} else if !cleanName(name) || t[path.Dir(name)].kind != "dir" {
		return ErrSeed
	}
	if _, exists := t[name]; exists {
		return ErrSeed
	}
	first, _, nested := strings.Cut(name, "/")
	if (first == "dev" || first == "proc" || first == "sys" || first == "run") && (nested || h.Typeflag != tar.TypeDir) {
		return ErrSeed
	}
	n := node{mode: uint32(h.Mode)}
	switch h.Typeflag {
	case tar.TypeReg:
		if h.Mode != 0600 && h.Mode != 0644 && h.Mode != 0755 {
			return ErrSeed
		}
		n.kind = "file"
		n.data = make([]byte, int(h.Size))
		if _, err := io.ReadFull(r, n.data); err != nil {
			return ErrSeed
		}
		*left -= int(h.Size)
	case tar.TypeDir:
		if (name == "root" && h.Mode != 0750) || (name != "root" && h.Mode != 0755) {
			return ErrSeed
		}
		n.kind = "dir"
	case tar.TypeSymlink:
		if h.Mode != 0777 || target(name, h.Linkname) == "" {
			return ErrSeed
		}
		n.kind = "link"
		n.data = []byte(h.Linkname)
	default:
		return ErrSeed
	}
	t[name] = n
	return nil
}

// Only initial ".." components are permitted. Resolve against the guest
// namespace as plain strings, never filepath.EvalSymlinks or host paths.
func target(name, link string) string {
	if len(link) > 64 {
		return ""
	}
	base := path.Dir(name)
	if strings.HasPrefix(link, "/") {
		base, link = ".", link[1:]
	} else {
		for strings.HasPrefix(link, "../") {
			if base == "." {
				return ""
			}
			base, link = path.Dir(base), link[3:]
		}
	}
	if !cleanName(link) {
		return ""
	}
	result := path.Join(base, link)
	if !cleanName(result) {
		return ""
	}
	return result
}

func validGraph(t tree) bool {
	// Only these five supplied runtime links may finish at an absent file.
	virtual := map[string]string{
		"etc/TZ": "/tmp/TZ", "etc/localtime": "/tmp/localtime",
		"etc/mtab": "/proc/mounts", "etc/ppp/resolv.conf": "/tmp/resolv.conf.ppp",
		"etc/resolv.conf": "/tmp/resolv.conf",
	}
	if t["."].kind != "dir" {
		return false
	}
	for name, n := range t {
		if name != "." && (!cleanName(name) || t[path.Dir(name)].kind != "dir") {
			return false
		}
		current := name
		for depth := 0; n.kind == "link"; depth++ {
			if depth >= 40 {
				return false
			}
			link := string(n.data)
			next := target(current, link)
			if next == "" || t[path.Dir(next)].kind != "dir" {
				return false
			}
			child, ok := t[next]
			if !ok {
				if virtual[current] != link {
					return false
				}
				break
			}
			current, n = next, child
		}
	}
	return true
}

// Never edit upstream bytes in place. Preserve vendor defaults, including
// 15_odhcpd. On a NEW copy only, omit two reviewed boot links. The native
// LXC profile drops SYS_TIME; this sysntpd requests it and enables respawn.
// Keep the executable, capability file and dnsmasq jail policy unchanged.
func derive(original tree, req Request) (Recipe, tree, error) {
	network, dhcp, err := guest.InitialLAN(req.Network)
	if err != nil {
		return Recipe{}, nil, ErrRequest
	}
	if _, exists := original[networkPath]; exists || !validGraph(original) ||
		original[dhcpPath].description() != (Member{"file", 0600, 1183, "a3ab720d8cd674dced9d6c22963a900e700480d9e666285c52c0cf0a418ba5bb"}) ||
		original[startupPath].description() != (Member{"link", 0777, 16, "13583b51d270635701094c9f34d6ce3b0f5cf81e8a31ec8f3135c902760d645a"}) ||
		string(original[startupPath].data) != "../init.d/odhcpd" ||
		original[ntpStartupPath].description() != (Member{"link", 0777, 17, "697d5d0feb99a73868104d240265f749d61f222d01816166c3665c9d68b562a8"}) ||
		string(original[ntpStartupPath].data) != "../init.d/sysntpd" ||
		original[defaultsPath].description() != (Member{"file", 0755, 2713, "74127917302aef81ef1edee7088345314a9e40dbcd3e4ae0a422a70f36ef4e8a"}) ||
		original["etc/openwrt_release"].description() != (Member{"file", 0644, 204, "e2ffc5b326a610e41ffcae2f11bcf04c14e00117fda1450077a87694922991b0"}) {
		return Recipe{}, nil, ErrSeed
	}
	t := maps.Clone(original)
	t[networkPath] = node{"file", 0600, []byte(network)}
	t[dhcpPath] = node{"file", 0600, []byte(dhcp)}
	delete(t, startupPath)
	delete(t, ntpStartupPath)
	if !validGraph(t) {
		return Recipe{}, nil, ErrSeed
	}
	n := req.Network
	result := Recipe{
		Schema: schema, Artifact: artifact, SourceSHA256: SourceSHA256, TarSHA256: archiveSHA256,
		CompressedBytes: compressedSize, TarBytes: tarSize, ModifiedUnix: modified,
		UIDBase: req.UIDBase, GIDBase: req.GIDBase,
		MAC: n.MAC, AddressMode: n.AddressMode, Address: n.Address, Gateway: n.Gateway,
		Original: inventory(original, owner{}), Derived: inventory(t, owner{req.UIDBase, req.GIDBase}),
	}
	copy(result.DNS[:], n.DNS)
	for i, name := range []string{networkPath, dhcpPath, startupPath, ntpStartupPath} {
		result.Changes[i] = Change{name, original[name].description(), t[name].description()}
	}
	if result.Original.SHA256 != "0f9cba4c82663b36e044de8a41dd7061ec567ab061cb8b8a5d0a04f2c2998bcd" ||
		result.Original.Files != 753 || result.Original.Directories != 118 ||
		result.Original.Links != 218 || result.Original.FileBytes != maxContents ||
		result.Derived.Files != 754 || result.Derived.Directories != 118 ||
		result.Derived.Links != 216 || result.Derived.FileBytes != maxContents-1183+len(network)+len(dhcp) {
		return Recipe{}, nil, ErrSeed
	}
	return result, t, nil
}
