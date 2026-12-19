package openclashmeta

import (
	"context"
	"crypto/rand"
	"fmt"
	"os"
	"syscall"
	"time"

	"fnos-router/internal/downloads"
	"fnos-router/internal/lxclocal"
	"fnos-router/internal/lxcseed"
)

type console24 struct {
	loc      adminRoot24
	media    guestDisk24
	policy   releasePolicy
	permit   permit24
	grant    [3]fileStamp24
	live     func() bool
	exchange func(context.Context, string) (string, error)
	sample   func(context.Context, Pending) (sample24, error)
}

func readGrant24(ctx context.Context, media guestDisk24, policy releasePolicy) (permit24, Approvals, [3]fileStamp24, error) {
	var data [3]string
	var stamp [3]fileStamp24
	var approval Approvals
	for i, name := range []string{"permit", "source.sig", "build.sig"} {
		var e error
		data[i], stamp[i], e = media.text24(ctx, name, 0400, 512)
		if e != nil || i > 0 && len(data[i]) != 64 {
			return permit24{}, Approvals{}, [3]fileStamp24{}, ErrTrust
		}
	}
	copy(approval.SourceReview[:], data[1])
	copy(approval.BuildReview[:], data[2])
	if !policy.trusted(approval) {
		return permit24{}, Approvals{}, [3]fileStamp24{}, ErrTrust
	}
	permit, e := parsePermit24(data[0], policy.release.digest())
	if e != nil {
		return permit24{}, Approvals{}, [3]fileStamp24{}, ErrDeclined
	}
	return permit, approval, stamp, nil
}

func (c console24) active(ctx context.Context) bool {
	if ctx.Err() != nil || !c.live() || !c.loc.same("media", c.media.root) {
		return false
	}
	permit, _, stamp, e := readGrant24(ctx, c.media, c.policy)
	return e == nil && permit == c.permit && stamp == c.grant && ctx.Err() == nil
}

// One invocation, one review and one durable handoff. The bridge itself
// supplies ApplyOpkg; local code cannot substitute an execution callback.
// Current only checks the independent journal, operator and approvals and
// never recursively takes either of the native/NIC locks.
func (c console24) operator() GuestOperator24 {
	var first Resolution
	var approved Review
	var j *journal24
	var marker Pending
	var reviewed, locked, ended bool
	probe := func(ctx context.Context, r Release) (Resolution, error) {
		if r != c.policy.release || !c.active(ctx) {
			return Resolution{}, ErrDeclined
		}
		s, e := c.sample(ctx, Pending{})
		if e != nil || s.read.Guest.Instance != c.permit.instance || s.read.Guest.Owner != c.permit.owner || s.read.Revision != c.permit.revision {
			return Resolution{}, ErrDeclined
		}
		result, e := resolve24(ctx, c.policy, s, c.media)
		if e != nil || !c.active(ctx) {
			return Resolution{}, ErrDeclined
		}
		return result, nil
	}
	var op GuestOperator24
	op.Local.Probe = func(ctx context.Context, r Release) (Resolution, error) {
		if first != (Resolution{}) || ended || !c.active(ctx) {
			return Resolution{}, ErrDeclined
		}
		check, e := c.loc.lock(c.permit.instance)
		if e != nil {
			return Resolution{}, ErrDeclined
		}
		defer check.close()
		first, e = probe(ctx, r)
		return first, e
	}
	op.Local.Confirm = func(ctx context.Context, r Review) (Consent, error) {
		if reviewed || ended || r.Guest != first.Guest || r.Revision != first.Revision || r.Release != c.policy.release || !c.active(ctx) {
			return Consent{}, ErrDeclined
		}
		reviewed = true
		if !challenge24(ctx, r, c.permit, c.exchange) || !c.active(ctx) {
			return Consent{}, ErrDeclined
		}
		approved = r
		return Consent{Item: r, Confirmed: true}, nil
	}
	op.Current = func(ctx context.Context, p Pending) error {
		if !locked || ended || p != marker || p.Ticket == [16]byte{} || !c.active(ctx) || !j.verify(ctx, p) {
			return ErrUnconfirmed
		}
		return nil
	}
	op.Local.TryLock = func(ctx context.Context, id Identity) (Locked, error) {
		if approved.Ticket == [16]byte{} || approved.Guest != id || j != nil || ended || !c.active(ctx) {
			return Locked{}, ErrDeclined
		}
		var e error
		j, e = c.loc.lock(id.Instance)
		if e != nil {
			return Locked{}, ErrDeclined
		}
		var l Locked
		l.Unlock = func() { ended = true; j.close() }
		l.Probe = func(ctx context.Context, r Release) (Resolution, error) {
			if locked || ended || !j.loc.same("journal", j.dir) {
				return Resolution{}, ErrDeclined
			}
			got, e := probe(ctx, r)
			if e != nil || got != first {
				return Resolution{}, ErrDeclined
			}
			locked = true
			return got, nil
		}
		l.Begin = func(ctx context.Context, r Review) (Pending, error) {
			if !locked || ended || r != approved || marker != (Pending{}) || !c.active(ctx) {
				return Pending{}, ErrDeclined
			}
			marker = Pending{Ticket: r.Ticket, Guest: id, Revision: r.Revision + 1, Set: c.permit.set}
			stamp, e := j.append(ctx, ".intent", intent24(marker))
			if e != nil {
				return Pending{}, ErrUnconfirmed
			}
			j.intent = stamp
			if op.Current(ctx, marker) != nil {
				return Pending{}, ErrUnconfirmed
			}
			return marker, nil
		}
		var last Read
		reads := 0
		l.Readback = func(ctx context.Context, p Pending) (Read, error) {
			if reads >= 2 || op.Current(ctx, p) != nil {
				return Read{}, ErrUnconfirmed
			}
			s, e := c.sample(ctx, p)
			if e != nil || s.read.Guest != id || s.read.Pending != p.Ticket || s.read.Revision != p.Revision ||
				reads == 1 && s.read != last || op.Current(ctx, p) != nil {
				return Read{}, ErrUnconfirmed
			}
			last = s.read
			reads++
			return last, nil
		}
		l.Commit = func(ctx context.Context, r Receipt) error {
			if reads != 2 || op.Current(ctx, r.Pending) != nil || r.InstalledDBSHA256 != sum([]byte(last.OpkgStatus)) ||
				r.CoreExecutableSHA256 != last.CoreHash || last.CoreHash != c.policy.release.CoreExecutableSHA256 {
				return ErrUnconfirmed
			}
			ended = true
			if _, e := j.append(ctx, ".receipt", receipt24(r)); e != nil || !c.active(ctx) {
				return ErrUnconfirmed
			}
			got, stamp, e := j.disk().text24(ctx, j.name+".intent", 0600, 2048)
			if e != nil || stamp != j.intent || got != intent24(marker) || ctx.Err() != nil {
				return ErrUnconfirmed
			}
			return nil
		}
		return l, nil
	}
	return op
}

// ProvisionConsoleLXC24 belongs solely to the foreground, independent
// openclash-check command. The inspector is lxcportable.IStoreSeed.Inspect;
// pass it here to avoid an import cycle with portable backup inventory.
// Its result is NOT authorization: both the independently enrolled target
// and ProvisionLXC24 must bind this recipe to the real isolated native guest.
func ProvisionConsoleLXC24(ctx context.Context, inspect func(context.Context, lxcseed.Request) (lxcseed.Recipe, error)) (Receipt, error) {
	p := pinned24()
	// An unapproved build cannot even open a terminal, media or a journal.
	if p.sourceKey == [32]byte{} || p.buildKey == [32]byte{} || p.sourceKey == p.buildKey ||
		!validDigest(p.release.AddonIndexSHA256) || !validDigest(p.release.CoreExecutableSHA256) {
		return Receipt{}, ErrTrust
	}
	if ctx == nil || ctx.Err() != nil || inspect == nil || syscall.Setrlimit(syscall.RLIMIT_CORE, &syscall.Rlimit{}) != nil {
		return Receipt{}, ErrDeclined
	}
	t, e := openTTY24()
	if e != nil {
		return Receipt{}, ErrDeclined
	}
	defer syscall.Close(t.fd)
	ctx, cancel := context.WithTimeout(ctx, 12*time.Minute)
	defer cancel()
	loc := adminRoot24{anchor: "/"}
	mediaDir, e := loc.open("media")
	if e != nil {
		return Receipt{}, ErrDeclined
	}
	defer mediaDir.Close()
	media := guestDisk24{mediaDir, loc.owner}
	permit, approvals, stamp, e := readGrant24(ctx, media, p)
	if e != nil {
		return Receipt{}, e
	}
	journal, e := loc.open("journal")
	if e != nil {
		return Receipt{}, ErrDeclined
	}
	defer journal.Close()
	for _, dir := range []*os.File{mediaDir, journal} {
		var fs syscall.Statfs_t
		if syscall.Fstatfs(int(dir.Fd()), &fs) != nil {
			return Receipt{}, ErrDeclined
		}
		switch uint32(fs.Type) {
		case 0xef53, 0x9123683e, 0x58465342:
		default:
			return Receipt{}, ErrDeclined
		}
	}
	// The manager never receives an operator path. Only the already-open,
	// root-administered cache can be used, never an application's live cache.
	dir, e := media.open("downloads", os.ModeDir|0700)
	if e != nil {
		return Receipt{}, ErrMedia
	}
	defer dir.Close()
	cache := downloads.New(fmt.Sprintf("/proc/self/fd/%d/.", dir.Fd()))
	core, e := media.open("mihomo.ipk", 0400)
	if e != nil {
		return Receipt{}, ErrMedia
	}
	defer core.Close()
	req, tag, e := lxcseed.IStore24.Manifest()
	if e != nil || tag == [32]byte{} {
		return Receipt{}, ErrDeclined
	}
	recipe, e := inspect(ctx, req)
	_, fresh, other := lxcseed.IStore24.Manifest()
	if e != nil || other != nil || fresh != tag || recipe.Fingerprint() != permit.recipe {
		return Receipt{}, ErrDeclined
	}
	var session [32]byte
	rand.Read(session[:])
	c := console24{loc: loc, media: media, policy: p, permit: permit, grant: stamp,
		live: func() bool { return t.live(true) && loc.same("journal", journal) }, exchange: t.exchange,
		sample: nativeSample24(lxclocal.New(), permit, p.release, lxclocal.Mapping{UIDBase: req.UIDBase, GIDBase: req.GIDBase}, session)}
	if !c.active(ctx) {
		return Receipt{}, ErrDeclined
	}
	return ProvisionLXC24(ctx, cache, core, approvals, recipe, c.operator())
}
