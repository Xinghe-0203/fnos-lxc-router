package lxcportable

import (
	"context"
	"io"
	"os"

	"fnos-router/internal/lxcseed"
)

// Compiled only by the non-root Go test overlay. Production has no entry
// point that bypasses the local signatures, owner, or interactive admission.
func LabBridge(ctx context.Context, r lxcseed.Request, p lxcseed.Layout, rev lxcseed.IStoreReview, src io.Reader, dir string, n lxcseed.Native) (lxcseed.Recipe, error) {
	if os.Geteuid() == 0 || n == nil {
		return lxcseed.Recipe{}, ErrOwner
	}
	if e := os.Chmod(dir, 0700); e != nil {
		return lxcseed.Recipe{}, e
	}
	f, e := (Store{Dir: dir}).spool()
	if e != nil {
		return lxcseed.Recipe{}, e
	}
	defer f.Close()
	recipe, e := deriveIStore(ctx, r, p, rev, src, f)
	if e != nil {
		return lxcseed.Recipe{}, e
	}
	return recipe, publishIStore(ctx, n, recipe, f, Mapping{uint32(os.Geteuid()), uint32(os.Getegid())}, func() bool { return ctx.Err() == nil })
}
