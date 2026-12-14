// router-verify inspects an authenticated migration bundle offline. This is
// a standalone operator tool; no Incus connection, restore or network API.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"fnos-router/internal/lxcmigrate"
)

const help = `用法（独立 Linux 本地验包，不需要 Incus 或 root）：
  router-verify --archive <绝对路径> --trusted-public-key <可信公钥绝对路径> --work-dir <私有目录绝对路径> [--expected-sha256 <归档 SHA-256>]
    [--target-extensions <扩展清单绝对路径>] [--target-import-flags <导入选项清单绝对路径>]
只接受经独立渠道固定的 Ed25519 公钥（PKIX PUBLIC KEY PEM）。
归档权限 0400/0600，工作目录须已存在且权限 0700。可选摘要为完整外层 tar 的 64 位小写十六进制值。
目标清单可分别提供，仅接受 0400/0600 的本地 JSON 字符串数组。只比较清单，不核实目标或授权恢复。
退出码 0 仍可能有缺项，请查看 targetEvidence 中各项的 status 和 missing。
成功仅输出 JSON 摘要；不解包来宾、不恢复、不接网，不检查目标主机兼容性。`

var (
	errArgs      = errors.New("参数错误，请使用 --help 查看用法")
	errKey       = errors.New("未能读取独立可信的 Ed25519 公钥，请核对来源、格式与文件权限")
	errArchive   = errors.New("归档不是受限的本地普通文件，或文件大小、权限不合规")
	errWork      = errors.New("工作目录不安全、不可用或可用空间不足")
	errIntegrity = errors.New("验包失败，请核对来源公钥、归档完整性、格式与工作空间")
	errChecksum  = errors.New("完整归档的 SHA-256 与独立提供的摘要不一致")
	errCancel    = errors.New("验包已取消或超时")
	errOutput    = errors.New("无法写出验包结果")
)

type options struct {
	archive, key, work, expected string
	extensions, importFlags      string
}

// Use a closed argument set. Do not echo paths, keys or unexpected arguments
// to diagnostics, and never let a later option silently replace a trust pin.
func parse(args []string) (options, error) {
	var o options
	fields := map[string]*string{
		"--archive": &o.archive, "--trusted-public-key": &o.key, "--work-dir": &o.work,
		"--expected-sha256":   &o.expected,
		"--target-extensions": &o.extensions, "--target-import-flags": &o.importFlags,
	}
	if len(args) < 6 || len(args) > 2*len(fields) || len(args)%2 != 0 {
		return options{}, errArgs
	}
	for i := 0; i < len(args); i += 2 {
		dst, ok := fields[args[i]]
		if !ok || *dst != "" || args[i+1] == "" {
			return options{}, errArgs
		}
		*dst = args[i+1]
	}
	if o.archive == "" || o.key == "" || o.work == "" {
		return options{}, errArgs
	}
	if o.expected != "" {
		if len(o.expected) != sha256.Size*2 {
			return options{}, errArgs
		}
		b, err := hex.DecodeString(o.expected)
		if err != nil || hex.EncodeToString(b) != o.expected {
			return options{}, errArgs
		}
	}
	return o, nil
}

// Allowlist the public summary. Never serialize a Manifest, Review, source
// record, owner marker, archive entry, key or caller-provided argument here.
type report struct {
	Scope                 string          `json:"scope"`
	Format                string          `json:"format"`
	ArchiveBytes          int64           `json:"archiveBytes"`
	ArchiveSHA256         string          `json:"archiveSHA256"`
	ExpectedSHA256Matched bool            `json:"expectedSHA256Matched,omitempty"`
	NativeBytes           int64           `json:"nativeBytes"`
	NativeSHA256          string          `json:"nativeSHA256"`
	ExpandedBytes         int64           `json:"expandedBytes"`
	Architecture          string          `json:"architecture"`
	DependentVolumes      int             `json:"dependentVolumes"`
	Snapshots             int             `json:"snapshots"`
	HasNIC                bool            `json:"hasNIC"`
	HasTUN                bool            `json:"hasTUN"`
	NetworkReviewRequired bool            `json:"networkReviewRequired"`
	Checks                []string        `json:"checksPassed"`
	Target                *targetEvidence `json:"targetEvidence,omitempty"`
}

func inspect(ctx context.Context, o options) (report, error) {
	if os.Geteuid() != os.Getuid() || os.Getegid() != os.Getgid() {
		return report{}, errWork
	}
	key, err := readKey(o.key)
	if err != nil {
		return report{}, errKey
	}
	f, st, err := openInput(o.archive, archiveInput)
	if err != nil {
		return report{}, errArchive
	}
	defer f.Close()
	if !workspace(o.work, st.Size()) {
		return report{}, errWork
	}
	h := sha256.New()
	src := &io.LimitedReader{R: f, N: st.Size() + 1}
	store := lxcmigrate.Store{Dir: o.work}
	v, err := store.Verify(ctx, io.TeeReader(src, h), key)
	if errors.Is(err, lxcmigrate.ErrEmptySnapshot) {
		return report{}, lxcmigrate.ErrEmptySnapshot
	}
	if err != nil {
		return report{}, errIntegrity
	}
	defer v.Close()
	if src.N != 1 || !unchanged(f, st) {
		return report{}, errIntegrity
	}
	sum := hex.EncodeToString(h.Sum(nil))
	if o.expected != "" && sum != o.expected {
		return report{}, errChecksum
	}
	m := v.Manifest()
	target, err := assessTarget(o, m.Instance)
	if err != nil {
		return report{}, err
	}
	return report{
		Target: target,
		Scope:  "archive-only", Format: m.Format, ArchiveBytes: st.Size(), ArchiveSHA256: sum, ExpectedSHA256Matched: o.expected != "",
		NativeBytes: m.NativeBytes, NativeSHA256: m.SHA256, ExpandedBytes: m.ExpandedBytes,
		Architecture: m.Instance.Arch, DependentVolumes: len(m.Mounts), Snapshots: len(m.Snapshots),
		HasNIC: m.Instance.NIC != "", HasTUN: m.TUN != "", NetworkReviewRequired: m.Instance.RequiresNetworkReview,
		Checks: []string{"manifest-ed25519", "native-sha256", "gzip-integrity", "tar-layout", "volume-snapshot-coverage"},
	}, nil
}

func execute(ctx context.Context, args []string, out io.Writer) error {
	if len(args) == 1 && (args[0] == "--help" || args[0] == "-h") {
		if _, err := fmt.Fprintln(out, help); err != nil {
			return errOutput
		}
		return nil
	}
	o, err := parse(args)
	if err != nil {
		return err
	}
	if ctx.Err() != nil {
		return errCancel
	}
	r, err := inspect(ctx, o)
	if ctx.Err() != nil {
		return errCancel
	}
	if err != nil {
		return err
	}
	if err := json.NewEncoder(out).Encode(r); err != nil {
		return errOutput
	}
	return nil
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 2*time.Hour)
	defer cancel()
	if err := execute(ctx, os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
