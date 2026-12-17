package openclashmeta

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"slices"

	"fnos-router/internal/lxclocal"
)

// No HTTP, opkg stdout or caller-supplied "success" flag can construct a
// live sample. The native lease checks the boot, PID, mapping, exclusive
// maintenance and loopback-only guest; then the disk and mount inspection
// checks the actual files, service policy, private spool and core.
type sample24 struct {
	read Read
	keys map[string]string
}

func (d guestDisk24) keys24(ctx context.Context, want [3]string) (map[string]string, error) {
	keys := map[string]string{}
	var hashes [3]string
	for i, id := range [...]string{"a56f16274c6d486b", rubyKeyID, "e767f93a0951ff45"} {
		raw, _, e := d.text24(ctx, opkgKeyDir+id, 0644, 512)
		key := usignRecord(raw, ed25519.PublicKeySize)
		if e != nil || key == nil || hex.EncodeToString(key[2:10]) != id {
			return nil, ErrDeclined
		}
		hashes[i] = sum([]byte(raw))
		keys[hashes[i]] = raw
	}
	slices.Sort(hashes[:])
	if hashes != want || len(keys) != len(want) {
		return nil, ErrDeclined
	}
	return keys, nil
}

func sampleGuest24(ctx context.Context, g lxclocal.OpkgGuest, release Release, id Identity, p Pending) (sample24, error) {
	root, e := openGuestRoot24(ctx, g)
	if e != nil {
		return sample24{}, ErrDeclined
	}
	defer root.Close()
	d := guestDisk24{root, g.Mapping}
	keys, e := d.keys24(ctx, release.GuestKeySHA256)
	if e != nil {
		return sample24{}, ErrDeclined
	}
	version, _, e := d.text24(ctx, releasePath, 0644, 16<<10)
	if e != nil {
		return sample24{}, ErrDeclined
	}
	db, _, e := d.text24(ctx, opkgDB, 0644, 4<<20)
	if e != nil {
		return sample24{}, ErrDeclined
	}
	installed := p != (Pending{})
	r := Read{Guest: id, Revision: g.Revision, KeySHA256: release.GuestKeySHA256, Running: g.State == "running",
		Unprivileged: g.Mapping.UIDBase != 0 && g.Mapping.GIDBase != 0, NoNIC: g.NoNIC,
		ReleaseFile: version, OpkgStatus: db, HasNoCore: !installed}
	if installed {
		if p.Guest != id || p.Revision != g.Revision+1 || p.Set != release.digest() || p.Ticket == [16]byte{} {
			return sample24{}, ErrDeclined
		}
		r.Pending, r.Revision, r.CoreHash = p.Ticket, p.Revision, release.CoreExecutableSHA256
	}
	if !d.state(ctx, guestCheck24{release: release, read: r, ticket: p.Ticket, installed: installed}) || ctx.Err() != nil {
		return sample24{}, ErrDeclined
	}
	// state checked the core hash (or absence), init policy, config, and
	// database bytes; openGuestRoot24 checked the actual mount table.
	r.NoHostMounts, r.ServiceDisabled = true, true
	return sample24{r, keys}, nil
}

func nativeSample24(c *lxclocal.Client, permit permit24, rel Release, mapping lxclocal.Mapping, session [32]byte) func(context.Context, Pending) (sample24, error) {
	return func(ctx context.Context, p Pending) (sample24, error) {
		name := hex.EncodeToString(permit.instance[:])
		g, e := c.ObserveOpkgGuest(ctx, name)
		if e != nil || g.ID != name || g.Identity != permit.owner || g.Revision != permit.revision ||
			g.RootfsSHA256 != permit.recipe || g.Mapping != mapping || g.InitGeneration == [32]byte{} || !g.NoNIC ||
			g.PID <= 1 || g.State != "running" || session == [32]byte{} {
			return sample24{}, ErrDeclined
		}
		id := Identity{Owner: g.Identity, Instance: permit.instance, Boot: [16]byte(g.InitGeneration[:16]), Session: session, RootSHA256: rel.RootSHA256}
		var result sample24
		e = c.WithOpkgGuest(ctx, g, func(tx context.Context, check func() error) error {
			if check() != nil {
				return ErrDeclined
			}
			got, e := sampleGuest24(tx, g, rel, id, p)
			if e != nil || check() != nil {
				return ErrDeclined
			}
			got.read.NoMaintenance = true
			result = got
			return nil
		})
		if e != nil || ctx.Err() != nil {
			return sample24{}, ErrDeclined
		}
		return result, nil
	}
}

// Resolve the deliberately narrow native opkg grammar (literal dependency
// names, no alternatives or version selection) using the guest's ORIGINAL
// usign keys, both full signed indexes and the fresh installed database.
// The caller independently compares all 13 IPK controls. The real in-guest
// --noaction solver must ALSO agree before the single install dispatch.
func resolve24(ctx context.Context, p releasePolicy, s sample24, media guestDisk24) (Resolution, error) {
	r := p.release
	available, ok := records(p, s.read)
	if !ok || s.read.Pending != [16]byte{} || !s.read.HasNoCore || s.read.CoreHash != "" || sum([]byte(s.read.OpkgStatus)) != r.InitialDBSHA256 {
		return Resolution{}, ErrDeclined
	}
	res := Resolution{Read: s.read}
	for _, group := range []struct {
		name, index, key           string
		from, to, skipFrom, skipTo int
		out                        *NativeFeed24
	}{
		{"24-packages-Packages", r.IndexSHA256, p.rubyKeySHA, 0, 11, 11, 13, &res.RubyFeed},
		{"24-addon-Packages", r.AddonIndexSHA256, r.AddonKeySHA256, 11, 13, 0, 11, &res.AddonFeed},
	} {
		index, _, e := media.text24(ctx, group.name, 0400, maxFeedBytes)
		sig, _, other := media.text24(ctx, group.name+".sig", 0400, 512)
		f := NativeFeed24{Packages: index, Signature: sig, PublicKey: s.keys[group.key]}
		if e != nil || other != nil || !f.verified(group.index, group.key, s.read.KeySHA256) {
			return Resolution{}, ErrDeclined
		}
		pkgs := r.Packages[group.from:group.to]
		signed, ok := signedDependencies(index, pkgs, r.Packages[group.skipFrom:group.skipTo])
		if !ok {
			return Resolution{}, ErrDeclined
		}
		for i, pkg := range pkgs {
			if available[pkg.Name] != "" || len(signed[pkg.Name]) == 0 || (pkg.Arch != "x86_64" && pkg.Arch != "all") {
				return Resolution{}, ErrDeclined
			}
			for _, dep := range signed[pkg.Name] {
				if available[dep] == "" {
					return Resolution{}, ErrDeclined
				}
			}
			available[pkg.Name] = pkg.Version
			res.Packages[group.from+i] = pkg
		}
		*group.out = f
	}
	if ctx.Err() != nil {
		return Resolution{}, ErrDeclined
	}
	res.NativeSignatures, res.ExactTransaction, res.CompatibleABI = true, true, true
	return res, nil
}
