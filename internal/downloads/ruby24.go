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
const Ruby24IndexSHA = "ed5bd9e01b991092231b411ea8fabb93bdb8ba557890a087bf8296398d97da65"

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
		ipk("libruby3.3", "3.3.14-r2", 1391228, "ca0d8fcd84bb0489217985ba6c5d18a46a0f98d898eb3f50a4828ab43888bcbe"),
		ipk("libyaml", "0.2.5-r1", 42300, "8164014d3efa211ef4324383f5d57f6a00d01a2e7fed4b643afa17113bb72f5a"),
		ipk("ruby", "3.3.14-r2", 2549, "01bed1190221e786392c6f618cd2f1bd9c1f69899c84610fb470e8f674d60f44"),
		ipk("ruby-bigdecimal", "3.3.14-r2", 43782, "2a35bad76df9aafa5efea186b526ff180605eb0a00c5344c6d559ccdf7e65c28"),
		ipk("ruby-date", "3.3.14-r2", 64408, "e403613f103141db5c4e775c75a35e7ba8cb0463cdd3ee90c284fcc09a15d475"),
		ipk("ruby-digest", "3.3.14-r2", 25830, "e8b09be1048a6bd15de8686c0384846d639c039d5e852b4b277a89557d4e5746"),
		ipk("ruby-enc", "3.3.14-r2", 10566, "1b6aa6c063decb1b80be10001ab0c441bafcbc58f5d43f9da43e434286388701"),
		ipk("ruby-stringio", "3.3.14-r2", 13369, "83886b8dd2f7e6d93b24fea759ccf9b4e689bb52f9ec8d79c53b7889ddb6ff00"),
		ipk("ruby-pstore", "3.3.14-r2", 7947, "dd5be034cfd5953254ca2f6c0f7d60722d0332f77f7890f283510efe5aa7ccc7"),
		ipk("ruby-psych", "3.3.14-r2", 35211, "f8d85e39cc6149bc49c38047aade2bf4f76778b48044406b5f241f2881ab9a6c"),
		ipk("ruby-yaml", "3.3.14-r2", 5390, "8ff87bd31dc4f0389fe63197a0b9235e488bc395b54fa27365643e6f0e1c0b17"),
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
