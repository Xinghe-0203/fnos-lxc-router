package downloads

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
)

// Ruby24IndexSHA is the SHA-256 of the detached-signature-checked OpenWrt
// 24.10.8 x86_64 Packages snapshot, not of any one binary. No refresh, mirror
// or alternative dependency selection at runtime.
const Ruby24IndexSHA = "d514510e932913770a98ec72d04d20321985ac807e3504daf3cce74dc2d3977a"

// Ruby24Packages is the reviewed 24.10.8 opkg closure, in dependency order.
// These are cache pins, not an authorization to install in iStoreOS.
// The APK index for 25.x is not a source of whole-file IPK SHA-256 values.
func Ruby24Packages() [11]Artifact {
	const base = "https://downloads.openwrt.org/releases/24.10.8/packages/x86_64/packages/"
	ipk := func(name, version string, size int64, sha string) Artifact {
		return Artifact{ID: "owrt24-" + strings.ReplaceAll(name, ".", "-"), Name: name, Kind: "package", Arch: "x86_64",
			Version: version, Format: "ipk", Size: size, SHA256: sha, URL: base + name + "_" + version + "_x86_64.ipk"}
	}
	return [11]Artifact{
		ipk("libruby3.3", "3.3.14-r2", 1391343, "a9a8450a9cd948728cad71662d8ac4aa00f15cf7260de9bbf1765cef5df695f2"),
		ipk("libyaml", "0.2.5-r1", 42303, "ef81f5c420ee4dce419552229d633e9662c0706a9c01f56f5347bcef59ee93b4"),
		ipk("ruby", "3.3.14-r2", 2549, "9b873245d9d5b3f5138c773d7979e4a772774301304ac064636fe4ae7c1fc2e5"),
		ipk("ruby-bigdecimal", "3.3.14-r2", 43772, "33516da86b15cb4cff92334edd288fe51bd7e3aad68bcc079c9ff5166dfba09c"),
		ipk("ruby-date", "3.3.14-r2", 64409, "8cae77180919cb23393a9fc48d667157b878e3b7e09ce118e1a4908be8fd5c9b"),
		ipk("ruby-digest", "3.3.14-r2", 25805, "a3cee4196c9a39b8ae5c1d0b807a8d6fa90b202f1b2977150e5ddbbdc6636f03"),
		ipk("ruby-enc", "3.3.14-r2", 10560, "6f16b8c356290b8848321a415fa8be0a3a5db830575d915624e19d1b3f2c653c"),
		ipk("ruby-stringio", "3.3.14-r2", 13368, "ff579958ebdc64a171a77b2f7ec14d22df6083c588f7efa6307b1c7d6bcad4c0"),
		ipk("ruby-pstore", "3.3.14-r2", 7936, "12b58e13937c665a49a11d3da88aeaeb21627522886fafec36215c491c79a95d"),
		ipk("ruby-psych", "3.3.14-r2", 35212, "e3c7931713ae8e6525d521c30f2cbb593abf8a3a7522962e5af7511d137ff771"),
		ipk("ruby-yaml", "3.3.14-r2", 5392, "ad2399d681134b55217c713a61da184bc0c94249bbe681192bc61fca38bd188a"),
	}
}

// CacheRuby24 fetches only these fixed IPKs. A partial failure keeps each
// previously validated file. A subsequent explicit call rechecks cached bytes
// before reusing them. The group is not a package-manager transaction.
func (m *Manager) CacheRuby24(ctx context.Context, progress func(done, total int64)) error {
	if !m.ruby24Mu.TryLock() {
		return ErrBusy
	}
	defer m.ruby24Mu.Unlock()
	packages := Ruby24Packages()
	var done, total int64
	for _, p := range packages {
		total += p.Size
	}
	for _, p := range packages {
		_, err := m.Download(ctx, p.ID, func(n, _ int64) {
			if progress != nil {
				progress(done+n, total)
			}
		})
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if errors.Is(err, ErrBusy) {
				return ErrBusy
			}
			// Never send cache paths or signed URLs to the jobs endpoint.
			return fmt.Errorf("%s 缓存失败，请核对固定版本和来源。已通过校验的文件保留，未安装任何软件。", p.Name)
		}
		done += p.Size
	}
	return ctx.Err()
}

// Ruby24Scan records separate reads, not an atomic or durable trust decision.
type Ruby24Scan struct {
	Scope    string       `json:"scope"`
	IndexSHA string       `json:"indexSHA256"`
	Files    []Ruby24File `json:"files"`
}
type Ruby24File struct {
	ID     string `json:"id"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
	State  string `json:"state"`
}

// ScanRuby24 never fetches, repairs or interprets package contents. Every
// member goes through the same descriptor, digest, busy and change checks as
// single-file verification. An interrupted scan returns no partial receipt.
func (m *Manager) ScanRuby24(ctx context.Context) (Ruby24Scan, error) {
	return m.scanRuby24(ctx, Ruby24Packages())
}

func (m *Manager) scanRuby24(ctx context.Context, pins [11]Artifact) (Ruby24Scan, error) {
	if !m.ruby24Mu.TryLock() {
		return Ruby24Scan{}, ErrBusy
	}
	defer m.ruby24Mu.Unlock()
	report := Ruby24Scan{Scope: "openwrt-24.10.8-ruby-cache-only", IndexSHA: Ruby24IndexSHA}
	for _, p := range pins {
		if err := ctx.Err(); err != nil {
			return Ruby24Scan{}, err
		}
		file := Ruby24File{ID: p.ID, SHA256: p.SHA256, Size: p.Size, State: "unreadable"}
		v, err := m.Verify(ctx, p.ID)
		switch {
		case errors.Is(err, ErrBusy):
			return Ruby24Scan{}, ErrBusy
		case errors.Is(err, os.ErrNotExist):
			file.State = "missing"
		case errors.Is(err, ErrSize) || errors.Is(err, ErrChecksum):
			file.State = "mismatch"
		case err == nil && v.ID == p.ID && v.SHA256 == p.SHA256 && v.Size == p.Size && v.Structure == "":
			file.State = "matched"
		}
		report.Files = append(report.Files, file)
	}
	if err := ctx.Err(); err != nil {
		return Ruby24Scan{}, err
	}
	return report, nil
}
