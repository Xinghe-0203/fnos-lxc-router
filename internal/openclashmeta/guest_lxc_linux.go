package openclashmeta

import (
	"context"
	"encoding/hex"
	"io"
	"os"
	"runtime"
	"time"

	"fnos-router/internal/downloads"
	"fnos-router/internal/lxclocal"
	"fnos-router/internal/lxcseed"
)

// GuestOperator24 is provided by the independent, authenticated local
// operator. It must own a durable, exclusive journal (separate from the
// native lifecycle lock), a live terminal and a native offline solver.
// Current checks that the same authorized pending record is still pinned,
// the session has not been revoked and there is no competing maintenance.
// Do not re-enter the native or NIC lock from Current. No browser, network,
// runtime path or enabled flag may select the operator.
type GuestOperator24 struct {
	Local   Local
	Current func(context.Context, Pending) error
}

// ProvisionLXC24 is the production adapter for Locked.ApplyOpkg. Not a
// grant of trust: the current release is deliberately unapproved. The
// trusted operator supplies all other callbacks, never the command runner.
// In particular a media cache or a guest's self-report is not consent.
func ProvisionLXC24(ctx context.Context, cache *downloads.Manager, core *os.File,
	sigs Approvals, recipe lxcseed.Recipe, operator GuestOperator24) (Receipt, error) {
	p := pinned24()
	if !p.trusted(sigs) {
		return Receipt{}, ErrTrust
	}
	if ctx == nil || ctx.Err() != nil || runtime.GOARCH != "amd64" || os.Getuid() != 0 || os.Geteuid() != 0 || os.Getgid() != 0 || os.Getegid() != 0 {
		return Receipt{}, ErrDeclined
	}
	// The native store pins a recipe (including mapping and transformed
	// disk), NOT the old compression-specific release inventory hash.
	digest := recipe.Fingerprint()
	if recipe.Schema != lxcseed.IStoreSchema || recipe.IStore.Major != lxcseed.IStore24 || recipe.Artifact != "istoreos-24-x86-64" ||
		recipe.SourceSHA256 != "2ce609e2625f9ba67723ec29b0b509baa300c6b74f528596490d950909e09a9c" ||
		recipe.TarSHA256 != "786230fd9cd90c2e6298e6a22247946448b2177513267cb318c89e376b59bf68" ||
		!validDigest(digest) || digest == p.release.RootSHA256 {
		return Receipt{}, ErrDeclined
	}
	// Verify the independently enrolled source/build authority and both
	// full inputs again. Do this *before* starting the consent clock.
	reviewCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	source := lxcseed.IStore24
	req, stamp, err := source.Manifest()
	if err != nil || stamp == [32]byte{} || !sameRequest24(recipe, req) {
		return Receipt{}, ErrDeclined
	}
	verified, err := source.Read(reviewCtx, req, func(layout lxcseed.Layout, review lxcseed.IStoreReview, _ io.Reader) error {
		if !samePolicy24(recipe, layout, review) {
			return ErrDeclined
		}
		return nil // Read drains and rehashes the raw stream before success.
	})
	if err != nil || verified != stamp || reviewCtx.Err() != nil {
		return Receipt{}, ErrDeclined
	}
	native := lxclocal.New()
	adapter := guestBridge24{
		observe: native.ObserveOpkgGuest, lease: native.WithOpkgGuest,
		recipe: digest, mapping: lxclocal.Mapping{UIDBase: recipe.UIDBase, GIDBase: recipe.GIDBase},
		inspect: inspectGuest24, attach: attachGuest24,
		policy: func() bool {
			now, current, err := source.Manifest()
			return err == nil && current == stamp && sameRequest24(recipe, now)
		},
	}
	guard, err := adapter.bind(operator)
	if err != nil {
		return Receipt{}, err
	}
	return Provision24(ctx, cache, core, sigs, guard)
}

func sameRequest24(r lxcseed.Recipe, req lxcseed.Request) bool {
	n := req.Network
	var dns [3]string
	if len(n.DNS) > len(dns) {
		return false
	}
	copy(dns[:], n.DNS)
	return r.UIDBase == req.UIDBase && r.GIDBase == req.GIDBase && r.MAC == n.MAC &&
		r.AddressMode == n.AddressMode && r.Address == n.Address && r.Gateway == n.Gateway && r.DNS == dns
}

func samePolicy24(r lxcseed.Recipe, l lxcseed.Layout, proof lxcseed.IStoreReview) bool {
	return r.Schema == lxcseed.IStoreSchema && proof.Major == lxcseed.IStore24 && r.IStore.Major == proof.Major &&
		r.SourceSHA256 == l.Image.SHA256 && r.TarSHA256 == l.TarSHA256 && r.Original.SHA256 == l.TarSHA256 &&
		r.IStore.SourceKeySHA256 == proof.SourceKeySHA256 && r.IStore.BuildKeySHA256 == proof.BuildKeySHA256 &&
		r.IStore.PolicySHA256 == proof.PolicySHA256 && validDigest(r.Fingerprint())
}

type guestBridge24 struct {
	policy  func() bool
	observe func(context.Context, string) (lxclocal.OpkgGuest, error)
	lease   func(context.Context, lxclocal.OpkgGuest, func(context.Context, func() error) error) error
	recipe  string
	mapping lxclocal.Mapping
	inspect func(context.Context, lxclocal.OpkgGuest, guestCheck24) error
	attach  func(context.Context, lxclocal.OpkgGuest, guestPhase24, Pending, Payload, func() error) (string, error)
}

func (b guestBridge24) matches(g lxclocal.OpkgGuest, r Read) bool {
	return validDigest(b.recipe) && g.RootfsSHA256 == b.recipe && g.RootfsSHA256 != r.Guest.RootSHA256 &&
		g.ID == hex.EncodeToString(r.Guest.Instance[:]) && g.Identity == r.Guest.Owner &&
		g.Revision == r.Revision && g.Mapping == b.mapping && g.State == "running" && g.NoNIC && g.PID > 1 &&
		g.InitGeneration != [32]byte{} && [16]byte(g.InitGeneration[:16]) == r.Guest.Boot
}

func (b guestBridge24) bind(op GuestOperator24) (Local, error) {
	local := op.Local
	if b.policy == nil || b.observe == nil || b.lease == nil || b.inspect == nil || b.attach == nil || local.Probe == nil || local.TryLock == nil || local.Confirm == nil || op.Current == nil {
		return Local{}, ErrDeclined
	}
	var initial lxclocal.OpkgGuest
	var first Resolution
	var start time.Time
	out := Local{Confirm: local.Confirm}
	out.Probe = func(ctx context.Context, release Release) (Resolution, error) {
		if ctx.Err() != nil || !b.policy() {
			return Resolution{}, ErrDeclined
		}
		start = time.Now()
		if deadline, ok := ctx.Deadline(); ok && deadline.Add(-time.Minute).Before(start) {
			start = deadline.Add(-time.Minute)
		}
		r, err := local.Probe(ctx, release)
		if err != nil || r.Guest.Instance == [16]byte{} || ctx.Err() != nil {
			return Resolution{}, ErrDeclined
		}
		g, err := b.observe(ctx, hex.EncodeToString(r.Guest.Instance[:]))
		if err != nil || !b.matches(g, r.Read) {
			return Resolution{}, ErrDeclined
		}
		if b.check(ctx, g, guestCheck24{release: release, read: r.Read}) != nil {
			return Resolution{}, ErrDeclined
		}
		first, initial = r, g
		return r, nil
	}
	out.TryLock = func(ctx context.Context, id Identity) (Locked, error) {
		if start.IsZero() || id != first.Guest || ctx.Err() != nil {
			return Locked{}, ErrDeclined
		}
		lock, err := local.TryLock(ctx, id)
		if err != nil || lock.Unlock == nil {
			return Locked{}, ErrDeclined
		}
		if lock.ApplyOpkg != nil || lock.Probe == nil || lock.Begin == nil || lock.Readback == nil || lock.Commit == nil {
			lock.Unlock()
			return Locked{}, ErrDeclined
		}
		wrapped := lock
		var release Release
		var marker Pending
		wrapped.Probe = func(ctx context.Context, r Release) (Resolution, error) {
			got, err := lock.Probe(ctx, r)
			if err != nil || got != first || b.check(ctx, initial, guestCheck24{release: r, read: first.Read}) != nil {
				return Resolution{}, ErrDeclined
			}
			release = r
			return got, nil
		}
		wrapped.Begin = func(ctx context.Context, r Review) (Pending, error) {
			if release != r.Release || r.Guest != first.Guest || r.Revision != first.Revision || marker != (Pending{}) || ctx.Err() != nil || !b.policy() {
				return Pending{}, ErrDeclined
			}
			p, err := lock.Begin(ctx, r)
			if err != nil {
				return Pending{}, ErrUnconfirmed
			}
			marker = p
			return p, nil
		}
		issued := false
		wrapped.ApplyOpkg = func(ctx context.Context, p Pending, data Payload) (Pending, error) {
			if issued || p != marker || p.Ticket == [16]byte{} || p.Set != release.digest() || p.Guest != first.Guest || p.Revision != first.Revision+1 {
				return Pending{}, ErrUnconfirmed
			}
			issued = true
			err := b.lease(ctx, initial, func(tx context.Context, check func() error) error {
				fresh := func() error {
					if tx.Err() != nil || !b.policy() || op.Current(tx, p) != nil || check() != nil || tx.Err() != nil {
						return ErrUnconfirmed
					}
					return nil
				}
				return b.apply(tx, initial, guestCheck24{release: release, read: first.Read, ticket: p.Ticket}, p, data, fresh, start)
			})
			if err != nil || ctx.Err() != nil {
				return Pending{}, ErrUnconfirmed
			}
			return p, nil
		}
		var last Read
		reads := 0
		wrapped.Readback = func(ctx context.Context, p Pending) (Read, error) {
			if !issued || reads >= 2 || p != marker || op.Current(ctx, p) != nil {
				return Read{}, ErrUnconfirmed
			}
			r, err := lock.Readback(ctx, p)
			if err != nil || r.Guest != first.Guest || r.Revision != p.Revision || r.Pending != p.Ticket ||
				b.check(ctx, initial, guestCheck24{release: release, read: r, installed: true, ticket: p.Ticket}) != nil ||
				op.Current(ctx, p) != nil || ctx.Err() != nil {
				return Read{}, ErrUnconfirmed
			}
			last = r
			reads++
			return r, nil
		}
		wrapped.Commit = func(ctx context.Context, r Receipt) error {
			if !issued || reads != 2 || r.Pending != marker || r.InstalledDBSHA256 != sum([]byte(last.OpkgStatus)) ||
				r.CoreExecutableSHA256 != last.CoreHash || op.Current(ctx, marker) != nil || ctx.Err() != nil {
				return ErrUnconfirmed
			}
			// Commit the independent journal under the same validated native
			// and disk-only leases. Its own implementation must be durable.
			return b.lease(ctx, initial, func(tx context.Context, check func() error) error {
				if check() != nil || b.inspect(tx, initial, guestCheck24{release: release, read: last, installed: true, ticket: marker.Ticket}) != nil ||
					!b.policy() || op.Current(tx, marker) != nil || check() != nil || tx.Err() != nil {
					return ErrUnconfirmed
				}
				return lock.Commit(tx, r)
			})
		}
		return wrapped, nil
	}
	return out, nil
}

func (b guestBridge24) check(ctx context.Context, g lxclocal.OpkgGuest, want guestCheck24) error {
	return b.lease(ctx, g, func(tx context.Context, check func() error) error {
		if !b.policy() || check() != nil || b.inspect(tx, g, want) != nil || !b.policy() {
			return ErrDeclined
		}
		return nil
	})
}
