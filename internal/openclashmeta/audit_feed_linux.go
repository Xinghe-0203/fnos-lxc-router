package openclashmeta

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"fnos-router/internal/downloads"
)

// GuestIPKCheck is deliberately limited to the eleven Ruby dependency
// packages. It is not a claim about the plugin, core, appliance or solver.
type GuestIPKCheck struct {
	Scope             string   `json:"scope"`
	IndexSHA          string   `json:"indexSHA256"`
	SignerID          string   `json:"signerKeyID"`
	Matched           []string `json:"matchedDependencies"`
	TotalBytes        int64    `json:"matchedBytes"`
	InstallAuthorized bool     `json:"installAuthorized"`
}

// Match files by fixed name beneath the same opened directory. No user-
// specified key file, positional URLs, devices, FIFOs or symlinks.
func readFeedFile(ctx context.Context, dir *os.File, name string, limit int64) (string, error) {
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	fd, err := syscall.Openat(int(dir.Fd()), name, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_NOCTTY, 0)
	if err != nil {
		return "", errNativeFeed
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() <= 0 || st.Size() > limit || st.Sys().(*syscall.Stat_t).Nlink != 1 {
		return "", errNativeFeed
	}
	data, err := io.ReadAll(io.LimitReader(cancellable{ctx, f}, st.Size()+1))
	if err != nil || int64(len(data)) != st.Size() {
		return "", errNativeFeed
	}
	return string(data), ctx.Err()
}

// CheckRuby24 is the read-only CLI entry point: the only additional inputs
// are the original Packages and Packages.sig snapshots, not trust overrides.
func CheckRuby24(ctx context.Context, cacheDir, rootSHA, indexDir string) (Report, error) {
	if ctx.Err() != nil {
		return Report{}, ctx.Err()
	}
	p, ok := auditProfile(rootSHA)
	if !ok || p.manager != "opkg" {
		return Report{}, errProfile
	}
	if !filepath.IsAbs(indexDir) || filepath.Clean(indexDir) != indexDir {
		return Report{}, errNativeFeed
	}
	dir, err := os.OpenFile(indexDir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return Report{}, errNativeFeed
	}
	defer dir.Close()
	index, err := readFeedFile(ctx, dir, "24-packages-Packages", maxFeedBytes)
	if err != nil {
		return Report{}, err
	}
	sig, err := readFeedFile(ctx, dir, "24-packages-Packages.sig", 512)
	if err != nil {
		return Report{}, err
	}
	return checkFeed(ctx, downloads.New(cacheDir), p, &NativeFeed24{Packages: index, Signature: sig})
}

func auditRuby24(ctx context.Context, cache *downloads.Manager, feed NativeFeed24, keys map[string][]byte, records map[string]string) (*GuestIPKCheck, error) {
	p := pinned24()
	r := p.release
	key, err := guestRubyKey(keys, r.GuestKeySHA256)
	if err != nil {
		return nil, err
	}
	feed.PublicKey = key
	if !feed.verified(r.IndexSHA256, p.rubyKeySHA, r.GuestKeySHA256) {
		return nil, errNativeFeed
	}
	signed, ok := signedDependencies(feed.Packages, r.Packages[:11], r.Packages[11:])
	if !ok {
		return nil, errNativeFeed
	}
	var media [11]string
	out := GuestIPKCheck{Scope: "guest-key-ruby-ipks-only", IndexSHA: r.IndexSHA256, SignerID: rubyKeyID}
	for i, pkg := range downloads.Ruby24Packages() {
		media[i], err = cache.ReadPinnedIPK(ctx, pkg.ID)
		if err != nil {
			return nil, errNativeFeed
		}
		out.Matched = append(out.Matched, pkg.Name)
		out.TotalBytes += int64(len(media[i]))
	}
	if !matchIPKs(r.Packages[:11], signed, records, media[:]) || ctx.Err() != nil {
		return nil, errNativeFeed
	}
	return &out, nil
}
