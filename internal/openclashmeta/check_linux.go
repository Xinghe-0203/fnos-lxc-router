// Package openclashmeta checks two fixed offline iStoreOS / OpenClash pairs.
// A package record is not an installed file, a live service or a host capability.
package openclashmeta

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"slices"
	"strings"

	"fnos-router/internal/downloads"
)

const (
	pluginName    = "luci-app-openclash"
	pluginVersion = "0.48.002"
	rootSlot      = "local-rootfs-x86-64"

	// Provisioning remains pinned to the originally reviewed Go 1.27.5
	// archives only. The 1.26.9 variants are for Check's read-only inventory.
	root24        = "bc958805ed17536399d07f9297b1dcdbf13d3b7c94744d42e791e3f4684008df"
	root25        = "2887079195931992968a1588d7f09f236a78d33fad6ec33452aae194c630c6ec"
	audit24Go1269 = "64a32c1586786d95885df75d2aedad65f41f850e0db5252606fad53cc0bababb"
	audit25Go1269 = "f7b282ce1f7edecc57dadfc2c18f73a9675e24204b6c568977bbd42242d997fb"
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
		rootSHA:   root24,
		pluginSHA: "f3f0d0514553aea8d542c62dc52ac26d1f79dbda24204280f1cb8ea7fff71e9e", pluginSize: 10710754,
	},
	{
		version: "25.12.6-2026112721", manager: "apk", format: "apk", arch: "noarch",
		rootSHA:   root25,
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
	KmodRecords      []string `json:"kernelPackageRecords"`
	OpenClashRecord  bool     `json:"openClashRecord"`
	MihomoRecord     bool     `json:"mihomoRecord"`
	NotChecked       []string `json:"notChecked"`

	GuestIPK *GuestIPKCheck `json:"guestIPKCheck,omitempty"`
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

// Match only the exact published lab pairs. Both gzip variants for each
// release decoded to the same tar bytes in an independent comparison.
// Use a copy: readInventory must hash the exact requested gzip bytes, not
// silently switch to an alternate cache entry or change any release policy.
func auditProfile(pin string) (profile, bool) {
	original := pin
	switch pin {
	case audit24Go1269:
		original = root24
	case audit25Go1269:
		original = root25
	}
	for _, p := range profiles {
		if p.rootSHA == original {
			p.rootSHA = pin
			return p, true
		}
	}
	return profile{}, false
}

// CachePlugin identifies the compatible slot for a recorded local digest.
// It never means a cache file exists, was re-read or is safe to install.
func CachePlugin(rootSHA string) string {
	p, ok := auditProfile(rootSHA)
	if !ok {
		return ""
	}
	return "openclash-" + p.format
}

// CheckCurrent uses the same manager and slot guards as download and import.
// Only the manager's current local pointer selects a reviewed lab profile.
func CheckCurrent(ctx context.Context, cache *downloads.Manager) (Report, error) {
	if err := ctx.Err(); err != nil {
		return Report{}, err
	}
	pin, err := cache.LocalRootHint()
	if err != nil {
		return Report{}, errRoot
	}
	p, ok := auditProfile(pin)
	if !ok {
		return Report{}, errProfile
	}
	return check(ctx, cache, p)
}

// Check is the read-only CLI with an explicit, independently supplied digest.
func Check(ctx context.Context, dir, rootSHA string) (Report, error) {
	if err := ctx.Err(); err != nil {
		return Report{}, err
	}
	p, ok := auditProfile(rootSHA)
	if !ok {
		return Report{}, errProfile
	}
	return check(ctx, downloads.New(dir), p)
}

func check(ctx context.Context, cache *downloads.Manager, p profile) (Report, error) {
	return checkFeed(ctx, cache, p, nil)
}

func checkFeed(ctx context.Context, cache *downloads.Manager, p profile, feed *NativeFeed24) (Report, error) {
	var report Report
	err := cache.InspectOpenClash(ctx, p.rootSHA, "openclash-"+p.format, func(root, plugin io.Reader) error {
		keyFiles := make(map[string][]byte)
		records, err := readInventory(ctx, root, p, keyFiles)
		if err != nil {
			return err
		}
		manifest, err := verifiedPlugin(cancellable{ctx, plugin}, p)
		if err != nil {
			return err
		}
		report = summarize(p, manifest, records)
		if feed != nil {
			report.GuestIPK, err = auditRuby24(ctx, cache, *feed, keyFiles, records)
			if err != nil {
				return err
			}
		}
		if p.manager == "apk" {
			keys, err := parseGuestKeys(keyFiles)
			if err != nil {
				return err
			}
			result := manifest.apkSignature.inspect(keys)
			report.GuestAPK = &result
		}
		return ctx.Err()
	})
	// Never expose an OS path, package body or partial report to the caller.
	if err != nil {
		if ctx.Err() != nil {
			return Report{}, ctx.Err()
		}
		switch err {
		case downloads.ErrBusy, downloads.ErrPairChanged, errRoot, errDB, errPlugin, errGuestKeys, errNativeFeed:
			return Report{}, err
		}
		return Report{}, errors.New("派生 rootfs 或对应的插件缓存缺失、损坏或与支持的版本不符")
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
	// Only report exact package records on the bounded Firewall4 checklist.
	// This never establishes that the running host or guest can use a module.
	required := strings.Fields(firewall4)
	kmods := []string{}
	for _, name := range required {
		if _, ok := records[name]; ok && strings.HasPrefix(name, "kmod-") {
			kmods = append(kmods, name)
		}
	}
	return Report{
		Scope: "offline-inventory-only", GuestRelease: "iStoreOS " + p.version, GuestArch: "x86_64",
		RootSHA: p.rootSHA, Manager: p.manager, GuestKernel: records["kernel"], Records: len(records),
		Plugin: m, MissingDeclared: missing(m.Depends), MissingFirewall4: missing(required),
		KmodRecords:     kmods,
		OpenClashRecord: records[pluginName] != "", MihomoRecord: records["mihomo"] != "",
		NotChecked: []string{"publisher-signature", "dependency-closure", "installed-files", "host-kernel-capabilities", "mihomo-core", "service-state", "network"},
	}
}
