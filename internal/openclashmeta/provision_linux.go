package openclashmeta

import (
	"context"
	"crypto/rand"
	"errors"
	"maps"
	"os"
	"strings"
	"time"

	"fnos-router/internal/downloads"
)

// The control boundary in this file is local and synchronous. No manager,
// HTTP client or FPK service obtains this capability. The isolated console
// command requires a fresh independent local grant and explicit consent.
var (
	ErrDeclined    = errors.New("未获得本机独立确认，或离线来宾的归属、状态、信任条件已变化")
	ErrUnconfirmed = errors.New("来宾事务结果未确认，请人工核对记录，不自动重试")
)

// Identity is checked against an independent local enrollment and a live
// authenticated operator session. No configurable guest name or host path.
type Identity struct {
	Owner, Session [32]byte
	Instance, Boot [16]byte
	RootSHA256     string
}

func (Identity) String() string               { return "openclashmeta.Identity{redacted}" }
func (i Identity) GoString() string           { return i.String() }
func (Identity) MarshalJSON() ([]byte, error) { return nil, ErrDeclined }

// Read is a fresh, bounded read by the trusted local adapter. Key hashes are
// over all three original regular public-key files, no aliases or extras.
// CoreHash is over the checked regular executable at the fixed guest path;
// HasNoCore means verified absence (never "couldn't read"). Never print Read.
type Read struct {
	Guest                          Identity
	Revision                       uint64
	KeySHA256                      [3]string
	Running, Unprivileged          bool
	NoNIC, NoHostMounts            bool
	NoMaintenance, ServiceDisabled bool
	Pending                        [16]byte
	ReleaseFile, OpkgStatus        string
	HasNoCore                      bool
	CoreHash                       string
}

func (Read) String() string               { return "openclashmeta.Read{redacted}" }
func (x Read) GoString() string           { return x.String() }
func (Read) MarshalJSON() ([]byte, error) { return nil, ErrDeclined }

// Resolution must come from the guest's unmodified trusted feeds, native
// package verifier and offline dependency solver. Reject any script startup,
// upgrade, extra install, removal, key addition or network requirement.
// Preflight has no access to the installation payload.
type Resolution struct {
	Read
	Packages                                          [13]IPK
	RubyFeed, AddonFeed                               NativeFeed24
	NativeSignatures, ExactTransaction, CompatibleABI bool
}
type Review struct {
	Ticket   [16]byte
	Guest    Identity
	Revision uint64
	Release  Release
}
type Consent struct {
	Item      Review
	Confirmed bool
}
type Pending struct {
	Ticket   [16]byte
	Guest    Identity
	Revision uint64
	Set      [32]byte
}
type Receipt struct {
	Pending
	InstalledDBSHA256    string
	CoreExecutableSHA256 string
}

// Local and Locked must use a dedicated authenticated local administrator,
// not a browser report. TryLock must exclude other state changes against the
// same guest. Begin must durably persist the pending ticket before returning;
// every ambiguous result after that point stays pending until manual review.
// ApplyOpkg may perform one guest-only transaction, never shell out on fnOS.
// Readback is a new independent read, not the package operation response.
// Commit must durably record the exact receipt before clearing pending.
// All functions honor cancellation. See console24 for the local controller.
type Local struct {
	Probe   func(context.Context, Release) (Resolution, error)
	Confirm func(context.Context, Review) (Consent, error)
	TryLock func(context.Context, Identity) (Locked, error)
}
type Locked struct {
	Probe     func(context.Context, Release) (Resolution, error)
	Begin     func(context.Context, Review) (Pending, error)
	ApplyOpkg func(context.Context, Pending, Payload) (Pending, error)
	Readback  func(context.Context, Pending) (Read, error)
	Commit    func(context.Context, Receipt) error
	Unlock    func()
}

// Provision24 is restricted to an independently reviewed release and a
// pristine, matching iStoreOS guest. The current release has NO reviewed
// combination. Reject BEFORE touching cached bytes or calling any adapter.
func Provision24(ctx context.Context, cache *downloads.Manager, core *os.File, sigs Approvals, local Local) (Receipt, error) {
	p := pinned24()
	if !p.trusted(sigs) {
		return Receipt{}, ErrTrust
	}
	if cache == nil || ctx.Err() != nil {
		return Receipt{}, ErrMedia
	}
	report, err := check(ctx, cache, p.guest)
	if err != nil || report.OpenClashRecord || report.MihomoRecord ||
		strings.Join(report.MissingDeclared, " ") != "ruby ruby-yaml" || strings.Join(report.MissingFirewall4, " ") != "ruby ruby-yaml" {
		return Receipt{}, ErrMedia
	}
	return provision(ctx, p, sigs, cache.ReadPinnedIPK, core, local, time.Now)
}

func (r Read) matches(p releasePolicy) bool {
	return r.Guest.Owner != [32]byte{} && r.Guest.Session != [32]byte{} && r.Guest.Boot != [16]byte{} && r.Guest.Instance != [16]byte{} &&
		r.Guest.RootSHA256 == p.release.RootSHA256 && r.KeySHA256 == p.release.GuestKeySHA256 &&
		r.Revision > 0 && r.Running && r.Unprivileged && r.NoNIC && r.NoHostMounts && r.NoMaintenance && r.ServiceDisabled &&
		len(r.ReleaseFile) > 0 && len(r.ReleaseFile) <= 16<<10 && len(r.OpkgStatus) > 0 && len(r.OpkgStatus) <= 4<<20
}

// Preserve prior records byte-for-byte (allow record reordering). Native
// opkg version/status/architecture checks are separate from file readback.
func records(p releasePolicy, r Read) (map[string]string, bool) {
	if !r.matches(p) {
		return nil, false
	}
	var requested map[string]IPK
	if r.Pending != [16]byte{} && !r.HasNoCore && r.CoreHash == p.release.CoreExecutableSHA256 {
		requested = make(map[string]IPK, len(p.release.Packages))
		for _, pkg := range p.release.Packages {
			requested[pkg.Name] = pkg
		}
	}
	_, err := parseReceiptFiles(map[string][]byte{releasePath: []byte(r.ReleaseFile), opkgDB: []byte(r.OpkgStatus)}, p.guest, requested)
	if err != nil {
		return nil, false
	}
	m := map[string]string{}
	for rec := range strings.SplitSeq(strings.TrimSuffix(r.OpkgStatus, "\n\n"), "\n\n") {
		for line := range strings.SplitSeq(rec, "\n") {
			if name, ok := strings.CutPrefix(line, "Package: "); ok {
				m[name] = rec
				break
			}
		}
	}
	return m, true
}

func (r Resolution) before(p releasePolicy, media Payload) (map[string]string, bool) {
	if !r.matches(p) || !r.NativeSignatures || !r.ExactTransaction || !r.CompatibleABI ||
		r.Packages != p.release.Packages || r.Pending != [16]byte{} || r.Revision == ^uint64(0) ||
		!r.HasNoCore || r.CoreHash != "" || sum([]byte(r.OpkgStatus)) != p.release.InitialDBSHA256 {
		return nil, false
	}
	m, ok := records(p, r.Read)
	if !ok {
		return nil, false
	}
	for _, pkg := range r.Packages {
		if m[pkg.Name] != "" {
			return nil, false
		}
	}
	if !r.RubyFeed.verified(p.release.IndexSHA256, p.rubyKeySHA, r.KeySHA256) ||
		!r.AddonFeed.verified(p.release.AddonIndexSHA256, p.release.AddonKeySHA256, r.KeySHA256) {
		return nil, false
	}
	available := maps.Clone(m)
	for _, group := range []struct {
		feed                             NativeFeed24
		start, end, otherStart, otherEnd int
	}{{r.RubyFeed, 0, 11, 11, 13}, {r.AddonFeed, 11, 13, 0, 11}} {
		selected := r.Packages[group.start:group.end]
		deps, ok := signedDependencies(group.feed.Packages, selected, r.Packages[group.otherStart:group.otherEnd])
		if !ok || !matchIPKs(selected, deps, available, media.data[group.start:group.end]) {
			return nil, false
		}
	}
	return m, true
}

func installed(p releasePolicy, before map[string]string, want Pending, r Read) bool {
	if r.Pending != want.Ticket || r.Guest != want.Guest || r.Revision != want.Revision || r.HasNoCore || r.CoreHash != p.release.CoreExecutableSHA256 {
		return false
	}
	m, ok := records(p, r)
	if !ok || len(m) != len(before)+len(p.release.Packages) {
		return false
	}
	for name, rec := range before {
		if m[name] != rec {
			return false
		}
	}
	for _, pkg := range p.release.Packages {
		rec := "\n" + m[pkg.Name] + "\n"
		if !strings.Contains(rec, "\nVersion: "+pkg.Version+"\n") ||
			!strings.Contains(rec, "\nArchitecture: "+pkg.Arch+"\n") ||
			(!strings.Contains(rec, "\nStatus: install ok installed\n") && !strings.Contains(rec, "\nStatus: install user installed\n")) {
			return false
		}
	}
	return true
}

func provision(ctx context.Context, p releasePolicy, sigs Approvals, source func(context.Context, string) (string, error), core *os.File, local Local, now func() time.Time) (Receipt, error) {
	if !p.trusted(sigs) {
		return Receipt{}, ErrTrust
	}
	if local.Probe == nil || local.Confirm == nil || local.TryLock == nil || ctx.Err() != nil {
		return Receipt{}, ErrDeclined
	}
	payload, err := media(ctx, p, source, core)
	if err != nil {
		return Receipt{}, err
	}
	start := now()
	last := start
	review, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	fresh := func() bool {
		cur := now()
		if review.Err() != nil || cur.Before(last) || cur.Round(0).Before(last.Round(0)) ||
			max(cur.Sub(start), cur.Round(0).Sub(start.Round(0))) >= time.Minute {
			return false
		}
		last = cur
		return true
	}
	result, err := local.Probe(review, p.release)
	before, ok := result.before(p, payload)
	if err != nil || !ok || !fresh() {
		return Receipt{}, ErrDeclined
	}
	prompt := Review{Guest: result.Guest, Revision: result.Revision, Release: p.release}
	rand.Read(prompt.Ticket[:])
	if prompt.Ticket == [16]byte{} {
		return Receipt{}, ErrDeclined
	}
	answer, err := local.Confirm(review, prompt)
	if err != nil || !answer.Confirmed || answer.Item != prompt || !fresh() {
		return Receipt{}, ErrDeclined
	}
	lock, err := local.TryLock(review, result.Guest)
	if err != nil || lock.Unlock == nil {
		return Receipt{}, ErrDeclined
	}
	defer lock.Unlock()
	if lock.Probe == nil || lock.Begin == nil || lock.ApplyOpkg == nil || lock.Readback == nil || lock.Commit == nil || !fresh() {
		return Receipt{}, ErrDeclined
	}
	same, err := lock.Probe(review, p.release)
	if err != nil || same != result || !fresh() {
		return Receipt{}, ErrDeclined
	}
	want := Pending{Ticket: prompt.Ticket, Guest: prompt.Guest, Revision: prompt.Revision + 1, Set: p.release.digest()}
	marker, err := lock.Begin(review, prompt)
	if err != nil || marker != want || !fresh() {
		return Receipt{}, ErrUnconfirmed
	}
	tx, done := context.WithTimeout(ctx, 5*time.Minute)
	defer done()
	if !fresh() {
		return Receipt{}, ErrUnconfirmed
	}
	ack, err := lock.ApplyOpkg(tx, want, payload)
	if err != nil || ack != want || tx.Err() != nil {
		return Receipt{}, ErrUnconfirmed
	}
	first, err := lock.Readback(tx, want)
	if err != nil || first.ReleaseFile != result.ReleaseFile || !installed(p, before, want, first) || tx.Err() != nil {
		return Receipt{}, ErrUnconfirmed
	}
	second, err := lock.Readback(tx, want)
	if err != nil || second != first || tx.Err() != nil {
		return Receipt{}, ErrUnconfirmed
	}
	receipt := Receipt{Pending: want, InstalledDBSHA256: sum([]byte(first.OpkgStatus)), CoreExecutableSHA256: first.CoreHash}
	if lock.Commit(tx, receipt) != nil || tx.Err() != nil {
		return Receipt{}, ErrUnconfirmed
	}
	return receipt, nil
}
