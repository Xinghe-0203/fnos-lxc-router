// Package lxcseed verifies pinned local inputs for a new native LXC disk.
// It has no download, create, start or network operation.
package lxcseed

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"

	"fnos-router/internal/guest"
)

const (
	// SourceSHA256 authenticates neither the operator nor the derived disk.
	// This reviewed recipe supports this one catalog pin and no local slots.
	SourceSHA256   = "55e52bb34de582a1ebe56bd50f94ff54ac7c77f5bca9cae807656d1930456da4"
	artifact       = "openwrt-rootfs-x86-64"
	sourceFile     = artifact + "-" + SourceSHA256 + ".tar.gz"
	archiveSHA256  = "cf16679fc56a6b4ff16f95565adff6990babff8cb854c6333f540439ae1355f3"
	compressedSize = 4828527
	tarSize        = 12820480
	modified       = 1792273538 // all members in the reviewed tar have this mtime
	schema         = "fnos-router/lxcseed/openwrt-25.12.6-x86-64/v2"
)

var (
	ErrRequest  = errors.New("仅支持已批准的独占映射和规范的单网卡参数")
	ErrSeed     = errors.New("本机新装源、固定版本或归档结构不匹配")
	ErrApproval = errors.New("新装配方与独立核准的摘要不一致")
	ErrStage    = errors.New("无法确认空白隔离目录或完整写入结果")
	ErrLocal    = errors.New("仅限受信任的本机 x86-64 管理程序")
)

// Native must be the trusted local runtime owner. Under one exclusive lease,
// it checks both ranges, supplies a NEW private root, rechecks both ranges,
// seals, syncs and publishes without replacing a previous disk. No browser,
// service account or caller-controlled path qualifies as this boundary.
type Native interface {
	WithPreparedMapping(context.Context, string, uint32, uint32, func(root string) error) error
}

type Request struct {
	UIDBase, GIDBase uint32
	Network          guest.Network // first-install data; never brings up an interface
}

// Member describes semantic file contents; a link digest covers the raw
// guest link text, NOT bytes reached by following a link on the host.
type Member struct {
	Kind   string // absent, file, dir, link
	Mode   uint32
	Size   int
	SHA256 string
}

type Change struct {
	Path          string
	Before, After Member
}

type Inventory struct {
	Directories, Files, Links, FileBytes int
	SHA256                               string
}

// Recipe binds both inventories and four individual changes. iStore profiles
// also bind a separate isolation strategy and signer identities.
// It is sensitive (local network details); do not log it.
// The native seal separately binds the actual inode and on-disk result.
type Recipe struct {
	Schema, Artifact, SourceSHA256, TarSHA256 string
	CompressedBytes, TarBytes                 int
	ModifiedUnix                              int64
	UIDBase, GIDBase                          uint32
	MAC, AddressMode, Address, Gateway        string
	DNS                                       [3]string
	Original, Derived                         Inventory
	Changes                                   [4]Change
	IStore                                    IStoreReview `json:",omitzero"`
}

func checksum(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}

// Fingerprint is the native RootfsSHA256 for this exact derivation, not
// the upstream SHA-256. JSON field order and inventory ordering are versioned.
// It is NOT a signature or authority to act.
func (r Recipe) Fingerprint() string {
	if r.Schema == IStoreSchema {
		if !r.validIStore() {
			return ""
		}
	} else if r.Schema != schema || r.Derived.SHA256 == "" || r.IStore != (IStoreReview{}) {
		return ""
	}
	data, err := json.Marshal(r)
	if err != nil {
		return ""
	}
	return checksum(data)
}

func (req Request) validated() (Request, error) {
	n := req.Network
	if req.UIDBase < 65536 || req.UIDBase > math.MaxUint32-65536 ||
		req.GIDBase < 65536 || req.GIDBase > math.MaxUint32-65536 ||
		len(n.MAC) != 17 || strings.ToLower(n.MAC) != n.MAC || len(n.AddressMode) > 6 ||
		len(n.Address) > 18 || len(n.Gateway) > 15 || len(n.DNS) > 3 {
		return Request{}, ErrRequest
	}
	req.Network.DNS = slices.Clone(n.DNS)
	for _, d := range req.Network.DNS {
		if len(d) > 15 {
			return Request{}, ErrRequest
		}
	}
	if guest.Validate(req.Network) != nil {
		return Request{}, ErrRequest
	}
	return req, nil
}

func local() (locations, error) {
	if runtime.GOARCH != "amd64" || os.Getuid() != 0 || os.Geteuid() != 0 || os.Getgid() != 0 || os.Getegid() != 0 {
		return locations{}, ErrLocal
	}
	return locations{anchor: "/"}, nil
}

// Inspect checks the fixed local seed and prepares a reviewable recipe in
// memory. It does not create a directory, reserve an ID or authorize Prepare.
func Inspect(ctx context.Context, req Request) (Recipe, error) {
	loc, err := local()
	if err != nil {
		return Recipe{}, err
	}
	result, err := loc.inspect(ctx, req)
	if err != nil {
		return Recipe{}, err
	}
	return result.recipe, nil
}

type plan struct {
	recipe Recipe
	tree   tree
	stamp  sourceStamp
}

func (loc locations) inspect(ctx context.Context, req Request) (plan, error) {
	if ctx == nil {
		return plan{}, ErrRequest
	}
	if ctx.Err() != nil {
		return plan{}, ctx.Err()
	}
	req, err := req.validated()
	if err != nil {
		return plan{}, err
	}
	compressed, stamp, err := loc.readSeed(ctx)
	if err != nil {
		return plan{}, err
	}
	original, err := decode(ctx, compressed)
	if err != nil {
		return plan{}, err
	}
	recipe, derived, err := derive(original, req)
	if err != nil {
		return plan{}, err
	}
	if ctx.Err() != nil {
		return plan{}, ctx.Err()
	}
	if !loc.sameSeed(stamp) {
		return plan{}, ErrSeed
	}
	return plan{recipe, derived, stamp}, nil
}

// Prepare is a separate opt-in action. An authenticated local caller must
// obtain this approval independently of the app, after reviewing Inspect.
// On any error, including a lease postcheck, no usable receipt is returned.
// Reconcile an uncertain publication with the runtime; never retry blindly.
func Prepare(ctx context.Context, native Native, req Request, approvedSHA256 string) (Recipe, error) {
	loc, err := local()
	if err != nil {
		return Recipe{}, err
	}
	return loc.prepare(ctx, native, req, approvedSHA256)
}

func (loc locations) prepare(ctx context.Context, native Native, req Request, approved string) (Recipe, error) {
	if native == nil {
		return Recipe{}, ErrLocal
	}
	if len(approved) != 64 || approved != strings.ToLower(approved) {
		return Recipe{}, ErrApproval
	}
	if _, err := hex.DecodeString(approved); err != nil {
		return Recipe{}, ErrApproval
	}
	p, err := loc.inspect(ctx, req)
	if err != nil {
		return Recipe{}, err
	}
	if p.recipe.Fingerprint() != approved {
		return Recipe{}, ErrApproval
	}
	return loc.publish(ctx, native, p)
}

func (loc locations) publish(ctx context.Context, native Native, p plan) (Recipe, error) {
	r := p.recipe
	var guard sync.Mutex
	calls, complete, closed := 0, false, false
	err := native.WithPreparedMapping(ctx, r.Fingerprint(), r.UIDBase, r.GIDBase, func(root string) error {
		guard.Lock()
		defer guard.Unlock()
		calls++
		if calls != 1 || closed {
			return ErrStage
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		// Read nothing from a guest. Only our private, verified in-memory
		// snapshot is materialized. Recheck the source generation and the
		// full intended result inside the mapping lease, before any write.
		target := owner{r.UIDBase, r.GIDBase}
		if !loc.sameSeed(p.stamp) || inventory(p.tree, target) != r.Derived {
			return ErrSeed
		}
		if err := loc.materialize(ctx, root, p.tree, target); err != nil {
			return err
		}
		if !loc.sameSeed(p.stamp) {
			return ErrSeed
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		complete = true
		return nil
	})
	guard.Lock()
	defer guard.Unlock()
	closed = true
	if err != nil {
		return Recipe{}, err
	}
	if calls != 1 || !complete {
		return Recipe{}, ErrStage
	}
	if ctx.Err() != nil {
		return Recipe{}, ctx.Err()
	}
	return r, nil
}
