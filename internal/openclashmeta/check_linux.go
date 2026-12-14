// Package openclashmeta checks two fixed offline iStoreOS / OpenClash pairs.
// A package record is not an installed file, a live service or a host capability.
package openclashmeta

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"slices"
	"strings"
	"syscall"

	"fnos-router/internal/downloads"
)

const (
	pluginName    = "luci-app-openclash"
	pluginVersion = "0.48.002"
	rootSlot      = "local-rootfs-x86-64"
)

// The root pins identify the project's derived tar.gz files, NOT the vendor's
// combined images. A new conversion or release requires a fresh inspection.
type profile struct {
	version, rootSHA, manager, format, arch string
	pluginSHA                               string
	pluginSize                              int64
}

var profiles = [...]profile{
	{
		version: "24.10.8-2026073111", manager: "opkg", format: "ipk", arch: "all",
		rootSHA:   "bc958805ed17536399d07f9297b1dcdbf13d3b7c94744d42e791e3f4684008df",
		pluginSHA: "f3f0d0514553aea8d542c62dc52ac26d1f79dbda24204280f1cb8ea7fff71e9e", pluginSize: 10710754,
	},
	{
		version: "25.12.6-2026112721", manager: "apk", format: "apk", arch: "noarch",
		rootSHA:   "2887079195931992968a1588d7f09f236a78d33fad6ec33452aae194c630c6ec",
		pluginSHA: "f7ebbd43f9be15c5e6df26e5d0c03d50d0bb8f7fa4cc0d2c2bf048b08c0b155b", pluginSize: 10702048,
	},
}

var (
	errProfile = errors.New("不支持的派生 rootfs 摘要；仅核验已固定的两个 iStoreOS 样本")
	errRoot    = errors.New("离线 rootfs 缓存缺失、损坏或与预期摘要不符")
	errDB      = errors.New("发行标记、架构或软件包数据库不完整或不匹配")
	errPlugin  = errors.New("对应插件缓存缺失，或摘要、格式、架构、依赖声明不符合固定版本")
)

// These are upstream's Firewall4 instructions, not the package Depends fields.
// Include firewall4 itself because this is the only profile checked here.
const firewall4 = "bash ca-bundle curl dnsmasq-full firewall4 ip-full kmod-inet-diag kmod-nft-tproxy kmod-tun luci luci-base luci-compat ruby ruby-yaml unzip"

type Report struct {
	Scope            string   `json:"scope"`
	GuestRelease     string   `json:"guestRelease"`
	GuestArch        string   `json:"guestArch"`
	RootSHA          string   `json:"rootfsSHA256"`
	Manager          string   `json:"packageManager"`
	GuestKernel      string   `json:"guestKernelPackageVersion"`
	Records          int      `json:"packageRecords"`
	Plugin           Manifest `json:"verifiedArtifact"`
	MissingDeclared  []string `json:"missingDeclared"`
	MissingFirewall4 []string `json:"missingFirewall4"`
	OpenClashRecord  bool     `json:"openClashRecord"`
	MihomoRecord     bool     `json:"mihomoRecord"`
	NotChecked       []string `json:"notChecked"`

	GuestAPK *GuestAPKCheck `json:"guestAPKCheck,omitempty"`
}

type Manifest struct {
	Name    string   `json:"name"`
	Version string   `json:"version"`
	Format  string   `json:"format"`
	Arch    string   `json:"arch"`
	SHA     string   `json:"sha256"`
	Depends []string `json:"depends"`

	apkSignature apkSignature
}

// Check only reads an existing cache. Manager.New is inert. OpenRootFS checks
// the slot digest and tar structure, Path checks the official package pin.
// Rehash the bytes actually examined so a changed pin, descriptor or reopened
// path cannot yield a report for a different pair. Never repair a bad slot.
func Check(ctx context.Context, dir, rootSHA string) (Report, error) {
	if err := ctx.Err(); err != nil {
		return Report{}, err
	}
	for _, p := range profiles {
		if rootSHA == p.rootSHA {
			return check(ctx, downloads.New(dir), p)
		}
	}
	return Report{}, errProfile
}

func check(ctx context.Context, cache *downloads.Manager, p profile) (Report, error) {
	root, err := cache.OpenRootFS(ctx, rootSlot)
	if err != nil {
		if ctx.Err() != nil {
			return Report{}, ctx.Err()
		}
		return Report{}, errRoot
	}
	defer root.Close()
	keyFiles := make(map[string][]byte)
	records, err := readInventory(ctx, root, p, keyFiles)
	if err != nil {
		return Report{}, err
	}
	path, err := cache.Path("openclash-" + p.format)
	if err != nil {
		return Report{}, errPlugin
	}
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() || before.Size() != p.pluginSize {
		return Report{}, errPlugin
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return Report{}, errPlugin
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !os.SameFile(before, st) || st.Size() != p.pluginSize {
		return Report{}, errPlugin
	}
	manifest, err := verifiedPlugin(f, p)
	if err != nil {
		return Report{}, err
	}
	if err := ctx.Err(); err != nil {
		return Report{}, err
	}
	report := summarize(p, manifest, records)
	if p.manager == "apk" {
		keys, err := parseGuestKeys(keyFiles)
		if err != nil {
			return Report{}, err
		}
		result := manifest.apkSignature.inspect(keys)
		report.GuestAPK = &result
	}
	return report, nil
}

func sum(data []byte) string {
	hash := sha256.Sum256(data)
	return hex.EncodeToString(hash[:])
}

func verifiedPlugin(r io.Reader, p profile) (Manifest, error) {
	// The size comes from a fixed profile, never a package field. One extra
	// byte detects trailing data without growing a buffer for a 10 MiB file.
	b := make([]byte, p.pluginSize+1)
	n, err := io.ReadFull(r, b)
	if err != io.ErrUnexpectedEOF || int64(n) != p.pluginSize || sum(b[:n]) != p.pluginSHA {
		return Manifest{}, errPlugin
	}
	b = b[:n]
	// Only parse fixed, fully hashed bytes. These are deliberately narrow
	// readers, not validators or signature verifiers for arbitrary packages.
	want := strings.Fields("bash ca-bundle curl dnsmasq-full ip-full kmod-tun libc ruby ruby-yaml unzip")
	var m Manifest
	switch p.format {
	case "ipk":
		m, err = ipk(b)
	case "apk":
		m, err = apk(b)
		want = append(want, "luci-compat")
		slices.Sort(want)
	default:
		return Manifest{}, errPlugin
	}
	slices.Sort(m.Depends)
	if err != nil || m.Name != pluginName || m.Version != pluginVersion || m.Arch != p.arch || !slices.Equal(m.Depends, want) {
		return Manifest{}, errPlugin
	}
	m.Format, m.SHA = p.format, p.pluginSHA
	return m, nil
}

func summarize(p profile, m Manifest, records map[string]string) Report {
	missing := func(names []string) []string {
		out := []string{}
		for _, name := range names {
			if _, ok := records[name]; !ok {
				out = append(out, name)
			}
		}
		return out
	}
	return Report{
		Scope: "offline-inventory-only", GuestRelease: "iStoreOS " + p.version, GuestArch: "x86_64",
		RootSHA: p.rootSHA, Manager: p.manager, GuestKernel: records["kernel"], Records: len(records),
		Plugin: m, MissingDeclared: missing(m.Depends), MissingFirewall4: missing(strings.Fields(firewall4)),
		OpenClashRecord: records[pluginName] != "", MihomoRecord: records["mihomo"] != "",
		NotChecked: []string{"publisher-signature", "dependency-closure", "installed-files", "host-kernel-capabilities", "mihomo-core", "service-state", "network"},
	}
}
