// Package downloads caches release artifacts, never executable instructions.
// The manager owns a private directory, separate from all active guest disks.
package downloads

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	istore24Pin        = "2ce609e2625f9ba67723ec29b0b509baa300c6b74f528596490d950909e09a9c"
	MaxCompressedBytes = 512 << 20
	MaxImageBytes      = 8 << 30
	guestPackageLimit  = 32 << 20
)

var (
	ErrUnknown  = errors.New("未知的依赖编号")
	ErrBusy     = errors.New("该依赖正在处理中")
	ErrChecksum = errors.New("SHA-256 校验失败")
	ErrSize     = errors.New("文件为空、大小不符或超过限制")
	ErrFormat   = errors.New("仅支持 x86_64 Legacy BIOS 的 MBR 系统盘")
	ErrOffline  = errors.New("此条目需要离线导入")
	ErrRootFS   = errors.New("请选择容器根文件系统 (.tar.gz)，不能使用磁盘镜像或插件包")
)

// Artifact is a snapshot. Cached means present, not a fresh integrity check.
// Empty URL identifies a local, user-pinned slot, never an official release.
type Artifact struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Kind    string `json:"kind"`
	Arch    string `json:"arch"`
	Version string `json:"version"`
	Format  string `json:"format"`
	URL     string `json:"url"`
	SHA256  string `json:"sha256"`
	Size    int64  `json:"size"`
	Cached  bool   `json:"cached"`
}

func (a Artifact) limit() int64 {
	switch a.Format {
	case "img.gz", "tar.gz":
		return MaxCompressedBytes
	case "img":
		return MaxImageBytes
	default:
		return guestPackageLimit
	}
}

// Pins are release-specific. Do not resolve "latest" during installation or
// replace the pins with checksums returned by the download itself.
func releases() []Artifact {
	const firmware = "https://fw.koolcenter.com/iStoreOS/x86_64/"
	const openclash = "https://github.com/vernesong/OpenClash/releases/download/v0.48.002/"
	base := []Artifact{
		// https://downloads.openwrt.org/releases/25.12.6/targets/x86/64/sha256sums
		// Upstream OpenWrt user space, not iStoreOS. The distribution's COPYING
		// identifies GPL-2.0-only with additional component licenses possible.
		{ID: "openwrt-rootfs-x86-64", Name: "OpenWrt · 容器根文件系统", Kind: "rootfs", Arch: "x86_64", Version: "25.12.6", Format: "tar.gz",
			URL:    "https://downloads.openwrt.org/releases/25.12.6/targets/x86/64/openwrt-25.12.6-x86-64-rootfs.tar.gz",
			SHA256: "55e52bb34de582a1ebe56bd50f94ff54ac7c77f5bca9cae807656d1930456da4", Size: 4828527},
		{ID: "local-rootfs-x86-64", Name: "本地容器根文件系统 (.tar.gz)", Kind: "rootfs", Arch: "x86_64", Version: "自备", Format: "tar.gz"},
		// https://fw.koolcenter.com/iStoreOS/x86_64/version.latest.v2
		{ID: "istoreos-x86-64", Name: "iStoreOS · Legacy BIOS", Kind: "image", Arch: "x86_64", Version: "25.12.6-2026112721", Format: "img.gz",
			URL:    firmware + "istoreos-25.12.6-2026112721-x86-64-squashfs-combined.img.gz",
			SHA256: "da562d907bd3fbbece1a9dc54eccec74031f81a3ce7ee73ac588f8223bfda32f", Size: 234296378},
		// https://fw.koolcenter.com/iStoreOS/x86_64/version.latest
		{ID: "istoreos-24-x86-64", Name: "iStoreOS · Legacy BIOS", Kind: "image", Arch: "x86_64", Version: "24.10.8-2026073111", Format: "img.gz",
			URL:    firmware + "istoreos-24.10.8-2026073111-x86-64-squashfs-combined.img.gz",
			SHA256: istore24Pin, Size: 241428616},
		// https://api.github.com/repos/vernesong/OpenClash/releases/tags/v0.48.002
		{ID: "openclash-ipk", Name: "OpenClash · opkg", Kind: "package", Arch: "all", Version: "0.48.002", Format: "ipk",
			URL:    openclash + "luci-app-openclash_0.48.002_all.ipk",
			SHA256: "f3f0d0514553aea8d542c62dc52ac26d1f79dbda24204280f1cb8ea7fff71e9e", Size: 10710754},
		{ID: "openclash-apk", Name: "OpenClash · apk", Kind: "package", Arch: "noarch", Version: "0.48.002", Format: "apk",
			URL:    openclash + "luci-app-openclash-0.48.002.apk",
			SHA256: "f7ebbd43f9be15c5e6df26e5d0c03d50d0bb8f7fa4cc0d2c2bf048b08c0b155b", Size: 10702048},
		{ID: "local-x86-64", Name: "本地镜像 (.img.gz)", Kind: "image", Arch: "x86_64", Version: "自备", Format: "img.gz"},
		{ID: "local-raw-x86-64", Name: "本地镜像 (.img)", Kind: "image", Arch: "x86_64", Version: "自备", Format: "img"},
	}
	ruby := Ruby24Packages()
	return append(base, ruby[:]...)
}

// PinnedFirmware returns an immutable release snapshot, never local metadata.
// Unlike Catalog it does not inspect the caller's cache or touch the disk.
// A pin binds the bytes; it does not authenticate the publisher.
func PinnedFirmware(id string) (Artifact, error) {
	for _, a := range releases() {
		if a.ID == id && a.Kind == "image" && a.Format == "img.gz" && a.Arch == "x86_64" &&
			a.URL != "" && a.Size > 0 && a.Size <= a.limit() && validPin(a.SHA256) {
			return a, nil
		}
	}
	return Artifact{}, ErrUnknown
}

type Manager struct {
	dir    string
	items  []Artifact
	client *http.Client
	mu     sync.Mutex
	busy   map[string]bool

	ruby24Mu sync.Mutex // Explicit group cache operations only; never an install lock.
	verifyMu sync.Mutex // One explicit cache scan at a time; no waiting queue.
}

// New performs no network or disk operations. Use one manager per directory.
func New(dir string) *Manager {
	return &Manager{dir: dir, items: releases(), busy: make(map[string]bool),
		client: &http.Client{Timeout: 30 * time.Minute, CheckRedirect: redirect}}
}

// 189256120 is the GitHub repository ID for vernesong/OpenClash.
var releasePath = regexp.MustCompile(`^/github-production-release-asset/189256120/[A-Za-z0-9_-]+$`)

// Only GitHub's release CDN requires a redirect. Never accept a caller URL,
// plain HTTP, arbitrary ports, chained redirects, or redirects from firmware.
func redirect(req *http.Request, via []*http.Request) error {
	if len(via) != 1 {
		return http.ErrUseLastResponse
	}
	from := via[0].URL
	u := req.URL
	if from.Scheme == "https" && from.Host == "github.com" && from.User == nil &&
		strings.HasPrefix(from.Path, "/vernesong/OpenClash/releases/download/") &&
		u.Scheme == "https" && u.Host == "release-assets.githubusercontent.com" &&
		u.User == nil && u.RawPath == "" && u.Fragment == "" && releasePath.MatchString(u.Path) {
		return nil
	}
	return http.ErrUseLastResponse
}

func (m *Manager) find(id string) (Artifact, error) {
	for _, a := range m.items {
		if a.ID == id {
			return a, nil
		}
	}
	return Artifact{}, ErrUnknown
}

func (m *Manager) begin(id string) (Artifact, error) {
	a, err := m.find(id)
	if err != nil {
		return a, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.busy[id] {
		return a, ErrBusy
	}
	m.busy[id] = true
	return a, nil
}

func (m *Manager) end(id string) {
	m.mu.Lock()
	delete(m.busy, id)
	m.mu.Unlock()
}

func (m *Manager) Catalog() []Artifact {
	items := append([]Artifact(nil), m.items...)
	for i, a := range items {
		if f, pin, err := m.open(a); err == nil {
			items[i].Cached = true
			items[i].SHA256 = pin
			if s, err := f.Stat(); err == nil {
				items[i].Size = s.Size()
			}
			f.Close()
		}
	}
	return items
}

// Download fetches a fixed HTTPS asset, or reuses a verified local copy.
// Progress runs synchronously, outside locks. It reports bytes, not success.
func (m *Manager) Download(ctx context.Context, id string, progress func(done, total int64)) (string, error) {
	a, err := m.begin(id)
	if err != nil {
		return "", err
	}
	defer m.end(id)
	if a.URL == "" {
		return "", ErrOffline
	}
	f, err := m.verified(ctx, a)
	if err == nil {
		defer f.Close()
		if progress != nil {
			progress(a.Size, a.Size)
		}
		if err := ctx.Err(); err != nil {
			return "", err
		}
		return f.Name(), nil
	}
	// Do not turn access failures or unexpected file types into network
	// activity or silently replace them. Only missing or corrupt blobs retry.
	if !errors.Is(err, os.ErrNotExist) && !errors.Is(err, ErrSize) && !errors.Is(err, ErrChecksum) {
		return "", err
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.URL, nil)
	if err != nil || req.URL.Scheme != "https" || req.URL.User != nil || !validPin(a.SHA256) || a.Size <= 0 || a.Size > a.limit() {
		return "", errors.New("发布清单配置无效")
	}
	req.Header.Set("Accept-Encoding", "identity")
	resp, err := m.client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		// Do not expose signed redirect URLs in errors or logs.
		return "", errors.New("无法连接官方发布源，请检查网络或离线导入")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("官方发布源返回 HTTP %d", resp.StatusCode)
	}
	if resp.ContentLength >= 0 && resp.ContentLength != a.Size {
		return "", ErrSize
	}
	return m.store(ctx, a, resp.Body, progress)
}

// Import also accepts offline copies of pinned official releases. A client
// cannot override an official hash; a local slot always requires its own pin.
// The caller owns r and must close a stalled request body on cancellation.
func (m *Manager) Import(ctx context.Context, id, sha256 string, r io.Reader) (string, error) {
	a, err := m.begin(id)
	if err != nil {
		return "", err
	}
	defer m.end(id)
	pin := strings.ToLower(strings.TrimSpace(sha256))
	if a.URL == "" {
		if !validPin(pin) {
			return "", ErrChecksum
		}
		a.SHA256 = pin
	} else if pin != "" && pin != a.SHA256 {
		return "", ErrChecksum
	}
	return m.store(ctx, a, r, nil)
}

// Path returns a verified cache path, not a guest disk. Use Extract to
// materialize an image without reopening a path between verification and use.
func (m *Manager) Path(id string) (string, error) {
	a, err := m.find(id)
	if err != nil {
		return "", err
	}
	f, err := m.verified(context.Background(), a)
	if err != nil {
		return "", err
	}
	defer f.Close()
	return f.Name(), nil
}

// OpenRootFS returns a descriptor at offset 0 after checking both the digest
// and archive structure. This is not authorization to boot or extract. Any
// future importer must confine operations to a fresh guest root and verify
// provenance, mapping and runtime policy independently. The caller must close it.
func (m *Manager) OpenRootFS(ctx context.Context, id string) (*os.File, error) {
	a, err := m.find(id)
	if err != nil {
		return nil, err
	}
	if a.Kind != "rootfs" || a.Format != "tar.gz" {
		return nil, ErrRootFS
	}
	return m.verified(ctx, a)
}

// Remove only touches the requested cache slot, never active guest files.
func (m *Manager) Remove(id string) error {
	a, err := m.begin(id)
	if err != nil {
		return err
	}
	defer m.end(id)
	m.mu.Lock()
	defer m.mu.Unlock()
	pin, err := m.pin(a)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := unlink(m.path(a, pin)); err != nil {
		return err
	}
	if a.URL == "" {
		return unlink(m.index(a))
	}
	return nil
}
