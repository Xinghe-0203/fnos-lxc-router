package lxcportable

import (
	"archive/tar"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"hash"
	"io"
	"path"
	"runtime"
	"strings"

	"fnos-router/internal/guest"
	"fnos-router/internal/lxcportable/coldlan"
	"fnos-router/internal/openclashmeta"
)

var ErrAppData = errors.New("未核实持久化应用数据或受支持的 iStoreOS、OpenClash 文件布局")

// AppData is private evidence over a fixed subset of ONE signed cold copy,
// not an attestation of a release, package trust, configuration or runtime.
// Only fixed release/manager labels and counts/digests may leave the observer.
// The signature remains over the original, unmodified whole-tree manifest.
type AppData struct {
	Release string `json:"guestRelease"`
	Manager string `json:"packageManager"`
	Entries int    `json:"entries"`
	Core    string `json:"coreSHA256"`
	Profile string `json:"selectedProfileSHA256"`
	SHA256  string `json:"appDataSHA256"`
}

// ExportApps composes the same stopped-source lease, original signed bytes
// and (optionally) static LAN evidence with a bounded application inventory.
func (s Store) ExportApps(ctx context.Context, source Source, id string, key ed25519.PrivateKey, dst io.Writer, reviewed *guest.Network) (Manifest, AppData, *LANFileDigests, error) {
	return s.exportApps(ctx, source, id, key, dst, reviewed, checkedMapping, shiftedRoot(id))
}

func (s Store) exportApps(ctx context.Context, source Source, id string, key ed25519.PrivateKey, dst io.Writer, reviewed *guest.Network, check func(Mapping) error, policy diskPolicy) (Manifest, AppData, *LANFileDigests, error) {
	a := newAppCheck()
	defer a.clear()
	if reviewed != nil {
		network, dhcp, err := coldlan.StaticPair(*reviewed)
		if err != nil {
			return Manifest{}, AppData{}, nil, coldlan.ErrLayout
		}
		a.lan = &sourceLANCheck{network: network, dhcp: dhcp}
	}
	m, err := s.exportObserved(ctx, source, id, key, dst, check, policy, a)
	if err != nil {
		return Manifest{}, AppData{}, nil, err
	}
	if a.lan != nil {
		return m, a.data, &a.lan.files, nil
	}
	return m, a.data, nil, nil
}

// VerifyApps checks the pinned signature, payload digest and exact EOF before
// examining application files, in the same pass that rechecks canonical tar.
// The operator must separately compare the source record, including its hashes.
func (s Store) VerifyApps(ctx context.Context, src io.Reader, pinned ed25519.PublicKey) (Manifest, AppData, error) {
	a := newAppCheck()
	defer a.clear()
	m, f, err := s.receiveObserved(ctx, src, pinned, a)
	if f != nil {
		f.Close()
	}
	if err != nil {
		return Manifest{}, AppData{}, err
	}
	return m, a.data, nil
}

const (
	appRelease = "etc/openwrt_release"
	appOPKG    = "usr/lib/opkg/status"
	appAPK     = "lib/apk/db/installed"
	appArch    = "etc/apk/arch"
	appUCI     = "etc/config/openclash"
	appInit    = "etc/init.d/openclash"
	appMain    = "usr/share/openclash/openclash.sh"
	appCore    = "etc/openclash/core/clash_meta"
)

type appCheck struct {
	data     AppData
	lan      *sourceLANCheck
	digest   hash.Hash
	subset   *tar.Writer
	meta     map[string][]byte
	selected string
	required map[string]bool
	files    map[string]bool
	links    []string
}

func newAppCheck() *appCheck {
	h := sha256.New()
	_, _ = io.WriteString(h, "fnos-router/native-lxc-app-files/v1\x00")
	return &appCheck{
		digest: h, subset: tar.NewWriter(h),
		meta: make(map[string][]byte), files: make(map[string]bool),
		required: map[string]bool{appCore: true, appUCI: true, appInit: true, appMain: true},
	}
}

func (a *appCheck) clear() {
	for _, v := range a.meta {
		clear(v)
	}
}

func appMember(name string) bool {
	switch name {
	case appRelease, appOPKG, appAPK, appArch, appUCI, appInit, "etc/openclash", "usr/share/openclash":
		return true
	}
	return strings.HasPrefix(name, "etc/openclash/") || strings.HasPrefix(name, "usr/share/openclash/")
}

func (a *appCheck) put(ctx context.Context, h *tar.Header, src io.Reader, canonical io.Writer) error {
	if appMember(h.Name) {
		if err := a.observe(ctx, h, src, canonical); err != nil {
			return err
		}
		// For the combined export, apply the LAN alias checks to this
		// header as well. No application member is a rewritten LAN file.
		if a.lan != nil && !lanEntry(h) {
			return coldlan.ErrLayout
		}
		return nil
	}
	if a.lan != nil {
		return a.lan.put(ctx, h, src, canonical)
	}
	if _, err := io.CopyN(canonical, src, h.Size); err != nil {
		return fail(ctx, ErrBundle)
	}
	return nil
}

// In addition to the signed whole-tree digest, measure the canonical, ordered
// application entries (including metadata, rules, history, inactive profiles
// and scripts). No path from a guest file is ever used for a host file open.
func (a *appCheck) observe(ctx context.Context, h *tar.Header, src io.Reader, canonical io.Writer) error {
	name := h.Name
	var limit int64
	switch name {
	case appRelease, appArch:
		limit = 16 << 10
	case appOPKG, appAPK:
		limit = 4 << 20
	case appUCI:
		limit = 256 << 10
	}
	if limit > 0 || a.required[name] {
		if h.Typeflag != tar.TypeReg || h.Size <= 0 || (limit > 0 && h.Size > limit) || h.Uid != 0 || h.Gid != 0 || h.Mode&0422 != 0400 {
			return ErrAppData
		}
		if (name == appCore || name == appInit || name == appMain) && h.Mode&0100 == 0 {
			return ErrAppData
		}
		delete(a.required, name)
	}
	// Keep only direct in-subset references to ordinary files. In particular,
	// never follow aliases into /tmp, another disk, an unrecorded volume, or
	// a second symlink. The upstream persistent-mode "clash" symlink is normal.
	if name == "etc/openclash/clash" && (h.Typeflag != tar.TypeSymlink || guestTarget(name, h.Linkname) != appCore) {
		return ErrAppData
	}
	switch h.Typeflag {
	case tar.TypeReg:
		a.files[name] = true
	case tar.TypeSymlink:
		// guestTarget cleans separators. Here the final component must
		// actually denote a file, not a directory or "file/.".
		if strings.HasSuffix(h.Linkname, "/") || strings.HasSuffix(h.Linkname, "/.") {
			return ErrAppData
		}
		dest := guestTarget(name, h.Linkname)
		if name == "etc/openclash/cache.db" {
			base := path.Base(a.selected)
			if a.selected == "" || dest != "etc/openclash/history/"+strings.TrimSuffix(base, path.Ext(base))+".db" {
				return ErrAppData
			}
		}
		a.links = append(a.links, dest)
	case tar.TypeLink:
		a.links = append(a.links, h.Linkname)
	}
	if err := a.subset.WriteHeader(h); err != nil {
		return fail(ctx, ErrBundle)
	}
	a.data.Entries++
	dst := io.MultiWriter(canonical, a.subset)
	var single hash.Hash
	if name == appCore || name == a.selected {
		single = sha256.New()
		dst = io.MultiWriter(dst, single)
	}
	if limit > 0 {
		if (name == appOPKG && a.meta[appAPK] != nil) || (name == appAPK && a.meta[appOPKG] != nil) {
			return ErrAppData
		}
		b := make([]byte, h.Size)
		a.meta[name] = b
		if _, err := io.ReadFull(src, b); err != nil {
			return fail(ctx, ErrBundle)
		}
		if _, err := dst.Write(b); err != nil {
			return fail(ctx, ErrBundle)
		}
		if name == appUCI {
			// readTree enforces depth-first canonical order: etc/config
			// always precedes etc/openclash/config.
			a.selected = selectedGuestFile(b)
			clear(b)
			if a.selected == "" {
				return ErrAppData
			}
			a.required[a.selected] = true
		}
	} else if _, err := io.CopyN(dst, src, h.Size); err != nil {
		return fail(ctx, ErrBundle)
	}
	if name == appCore {
		a.data.Core = hex.EncodeToString(single.Sum(nil))
	}
	if name == a.selected {
		a.data.Profile = hex.EncodeToString(single.Sum(nil))
	}
	return nil
}

func (a *appCheck) finish(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if runtime.GOARCH != "amd64" || len(a.required) > 0 || a.selected == "" || !validHex(a.data.Profile, 64) || !validHex(a.data.Core, 64) {
		return ErrAppData
	}
	for _, dest := range a.links {
		if !a.files[dest] || path.Clean(dest) != dest {
			return ErrAppData
		}
	}
	version, manager, ok := openclashmeta.ColdGuest(a.meta[appRelease], a.meta[appOPKG], a.meta[appAPK], a.meta[appArch])
	if !ok {
		return ErrAppData
	}
	if a.lan != nil {
		if err := a.lan.finish(ctx); err != nil {
			return err
		}
	}
	if err := a.subset.Close(); err != nil {
		return fail(ctx, ErrBundle)
	}
	a.data.Release, a.data.Manager = version, manager
	a.data.SHA256 = hex.EncodeToString(a.digest.Sum(nil))
	return ctx.Err()
}
