package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"hash"
	"io"
	"os"
	"time"

	"fnos-router/internal/lxclocal"
	"fnos-router/internal/lxcportable"
	"fnos-router/internal/lxcportable/coldlan"
)

type job struct {
	v        *vault
	client   native
	codec    transfer
	now      func() time.Time
	pin      ed25519.PublicKey
	signer   ed25519.PrivateKey
	src      *input
	evidence lxclocal.Evidence
	receiver [32]byte
	plan     review
	change   lxcportable.LANChange
	derived  lxcportable.LANReview
}

func (j *job) ready(ctx context.Context) bool {
	if ctx.Err() != nil || !j.v.stable() {
		return false
	}
	if j.plan.Expires == 0 {
		return true
	}
	n := j.now().Unix()
	return n >= j.plan.Created && n < j.plan.Expires
}

func run(ctx context.Context, verb string, v *vault, c native, codec func(int64) transfer, now func() time.Time, output io.Writer) error {
	if ctx.Err() != nil || !known([]string{verb}) || !v.stable() || !v.absent(".pending") {
		return denied
	}
	b, err := v.read("request.json", 4096)
	var r request
	if err != nil || !decode(b, &r) || !r.valid(verb) {
		return denied
	}
	t := r.Ticket
	for _, suffix := range []string{".receipt", ".part", ".cold"} {
		if !v.absent(t + suffix) {
			return denied
		}
	}
	commit := verb == "export" || verb == "export-lan" || verb == "restore" || verb == "restore-lan"
	if !commit && (!v.absent(t+".review") || !v.absent(t+".allow")) {
		return denied
	}
	if commit && (v.absent(t+".review") || v.absent(t+".allow")) {
		return denied
	}
	if r.Action == "export-lan" {
		// Reject malformed source parameters before touching key material
		// or consulting the controller. Only the locked scan measures files.
		if _, _, err := coldlan.StaticPair(*r.OperatorSourceLAN); err != nil {
			return unsupportedSourceLAN
		}
	}
	var change lxcportable.LANChange
	if r.Action == "restore-lan" {
		change, err = r.LAN.preview()
		if err != nil {
			return err
		}
		if !v.stable() || ctx.Err() != nil {
			return denied
		}
		if verb == "preview-lan" {
			// Pure local parameter check: no codec, source key, archive,
			// temporary spool, receiver call or authorization record.
			return nil
		}
	}
	pub, err := public(v, r)
	if err != nil {
		return denied
	}
	j := job{v: v, client: c, codec: codec(r.Limit), now: now, pin: pub, plan: review{Request: r}, change: change}
	if r.exporting() {
		if verb != "measure-export" {
			j.signer, err = secret(v, pub)
			if err != nil {
				return denied
			}
			defer clear(j.signer)
		}
		j.evidence, err = c.Inspect(ctx, r.SourceID)
		e := j.evidence
		if err != nil || e.ID != r.SourceID || e.Identity == [32]byte{} || e.State != "stopped" || !e.NoNIC || e.PID != 0 || e.Revision < 2 || e.Revision%2 != 0 {
			return denied
		}
		if verb == "measure-export" {
			return j.measure(ctx, output)
		}
		j.plan.Source = sum(e.Identity[:])
		if !v.room(exportSpace(r.Limit), 0) {
			return noSpace
		}
	} else {
		j.src, err = v.open(r.Artifact+".incoming", 0400, r.Limit+maxFrame)
		if err != nil || j.src.before.Size() == 0 {
			return denied
		}
		if !v.room(j.src.before.Size(), 0) {
			if r.Action == "restore-lan" {
				return unavailableLAN
			}
			return noSpace
		}
		wire := newWire(j.src.f, j.src.before.Size(), r.Artifact)
		m, apps, err := j.verifyArchive(ctx, wire)
		if errors.Is(err, unsupportedApps) {
			return unsupportedApps
		}
		j.plan.Apps = apps
		if r.Action == "restore-lan" && errors.Is(err, lxcportable.ErrStage) {
			return unavailableLAN
		}
		if err != nil || !wire.done || !r.matches(m) || !j.ready(ctx) {
			return denied
		}
		j.plan.Manifest = m
		j.plan.Artifact = r.Artifact
		j.plan.Size = j.src.before.Size()
		if r.Action == "restore-lan" {
			if err := j.reviewLAN(ctx); err != nil {
				return err
			}
		}
		if r.Action == "restore" || r.Action == "restore-lan" {
			if r.Action == "restore" && !v.room(j.plan.Size+m.DataBytes, m.Entries) {
				return noSpace
			}
			j.receiver, err = c.FreshReceiver(ctx, j.destination(), r.UID, r.GID)
			if err != nil || j.receiver == [32]byte{} {
				if r.Action == "restore-lan" {
					return unavailableLAN
				}
				return denied
			}
			j.plan.Receiver = hex.EncodeToString(j.receiver[:])
		}
	}
	j.plan.Local, err = v.binding()
	if err != nil || !j.ready(ctx) {
		return denied
	}
	if commit {
		return j.confirm(ctx)
	}
	if r.exporting() {
		j.plan.archiveRecord, err = j.capture(ctx, io.Discard)
		if err != nil {
			return err
		}
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return denied
	}
	j.plan.Nonce = hex.EncodeToString(nonce[:])
	j.plan.Created = now().Unix()
	if !j.ready(ctx) || !v.absent(".pending") {
		return denied
	}
	if r.Action == "verify" {
		// No receiver was reviewed; this receipt cannot authorize a restore.
		return v.record(t+".receipt", encode(receipt{Result: "verified-only", Review: j.plan, Completed: now().Unix()}))
	}
	j.plan.Expires = j.plan.Created + ttl
	return v.record(t+".review", encode(j.plan))
}

// Aggregate sizes only, not an archive manifest or an approval. The workspace
// threshold assumes maxTarBytes is subsequently set to the measured size.
// room() requires strictly more than this number (whole filesystem blocks).
type capacity struct {
	Scope          string `json:"scope"`
	TarBytes       int64  `json:"tarBytes"`
	FreeBytesAbove int64  `json:"freeBytesAbove"`
}

func exportSpace(limit int64) int64 { return 2*limit + maxFrame }

func (j *job) measure(ctx context.Context, output io.Writer) error {
	if output == nil || !j.ready(ctx) {
		return denied
	}
	s := &pinnedSource{native: j.client, observed: j.evidence, ready: func() bool { return j.ready(ctx) }}
	r := j.plan.Request
	n, err := j.codec.MeasureStopped(ctx, s, r.SourceID)
	if errors.Is(err, lxcportable.ErrLimit) {
		return limitExceeded
	}
	if err != nil || !s.used || n < 1024 || n > r.Limit || n%512 != 0 || !j.ready(ctx) || !j.v.absent(".pending") {
		return denied
	}
	body := encode(capacity{"size-only", n, exportSpace(n) + workspaceReserve})
	if sent, err := output.Write(body); err != nil || sent != len(body) {
		return denied
	}
	return nil
}

// The approval is a second, separately written, root-only file. It cannot
// be supplied in a process argument or inferred from a stale receipt.
func (j *job) confirm(ctx context.Context) error {
	r := j.plan.Request
	b, err := j.v.read(r.Ticket+".review", maxRecord)
	var prior review
	if err != nil || !decode(b, &prior) || prior.Created <= 0 || prior.Expires != prior.Created+ttl || !hexValue(prior.Nonce, 32) {
		return denied
	}
	approved := sum(b)
	allow, err := j.v.read(r.Ticket+".allow", 128)
	if err != nil || string(allow) != "APPROVE "+r.Action+" "+approved+"\n" {
		return denied
	}
	j.plan.Nonce, j.plan.Created, j.plan.Expires = prior.Nonce, prior.Created, prior.Expires
	if r.exporting() {
		if !r.matchesSourceFiles(prior.SourceFiles) || !r.matchesApps(prior.Apps, prior.Manifest) || prior.Manifest.SourceID != r.SourceID || prior.Manifest.Revision != j.evidence.Revision ||
			!hexValue(prior.Artifact, 64) || prior.Size <= 0 || prior.Size > r.Limit+maxFrame {
			return denied
		}
		// The second export must reproduce these exact bytes. Nothing
		// receives the final filename until the independent readback agrees.
		j.plan.archiveRecord = prior.archiveRecord
	}
	// Compare the entire canonical record, including nested fields.
	// Receiver data is fresh here; exports remeasure the archive in publish.
	if !bytes.Equal(b, encode(j.plan)) || !j.ready(ctx) || !j.v.absent(".pending") {
		return denied
	}
	remaining := time.Unix(prior.Expires, 0).Sub(j.now())
	if remaining <= 0 || remaining > ttl*time.Second {
		return denied
	}
	ctx, cancel := context.WithTimeout(ctx, remaining)
	defer cancel()
	if !j.ready(ctx) {
		return denied
	}
	// Any uncertain outcome after this point leaves a durable global
	// barrier, including a failed fsync or a receiver changing mid-call.
	if j.v.record(".pending", b) != nil || !j.ready(ctx) {
		return pending
	}
	out := receipt{Review: prior, Approved: approved}
	switch r.Action {
	case "export", "export-lan":
		if j.publish(ctx) != nil {
			return pending
		}
		out.Result = "exported"
		if r.Action == "export-lan" {
			out.Result = "exported-with-lan-evidence"
		}
	case "restore", "restore-lan":
		id, err := j.prepare(ctx)
		if err != nil {
			return pending
		}
		out.Prepared = id
		out.Result = "prepared-only"
		if r.Action == "restore-lan" {
			out.Result = "prepared-lan-only"
		}
	default:
		return pending
	}
	out.Completed = j.now().Unix()
	if !j.ready(ctx) || j.v.record(r.Ticket+".receipt", encode(out)) != nil || !j.v.stable() {
		return pending
	}
	if syscallUnlink(j.v.dir, ".pending") != nil || j.v.dir.Sync() != nil {
		return pending
	}
	return nil
}

type measured struct {
	to   io.Writer
	size int64
}

func (w *measured) Write(p []byte) (int, error) {
	n, err := w.to.Write(p)
	w.size += int64(n)
	if err == nil && n != len(p) {
		err = io.ErrShortWrite
	}
	return n, err
}
func (j *job) capture(ctx context.Context, dst io.Writer) (archiveRecord, error) {
	h := sha256.New()
	out := &measured{to: io.MultiWriter(dst, h)}
	s := &pinnedSource{native: j.client, observed: j.evidence, ready: func() bool { return j.ready(ctx) }}
	r := j.plan.Request
	var a archiveRecord
	var err error
	if r.Version == 4 {
		var apps lxcportable.AppData
		a.Manifest, apps, a.SourceFiles, err = j.codec.ExportApps(ctx, s, r.SourceID, j.signer, out, r.OperatorSourceLAN)
		if errors.Is(err, lxcportable.ErrAppData) {
			return archiveRecord{}, unsupportedApps
		}
		if errors.Is(err, coldlan.ErrSource) || errors.Is(err, coldlan.ErrLayout) {
			return archiveRecord{}, unsupportedSourceLAN
		}
		a.Apps = &apps
	} else if r.Action == "export-lan" {
		var files lxcportable.LANFileDigests
		a.Manifest, files, err = j.codec.ExportLAN(ctx, s, r.SourceID, j.signer, out, *r.OperatorSourceLAN)
		if errors.Is(err, coldlan.ErrSource) || errors.Is(err, coldlan.ErrLayout) {
			return archiveRecord{}, unsupportedSourceLAN
		}
		a.SourceFiles = &files
	} else {
		a.Manifest, err = j.codec.Export(ctx, s, r.SourceID, j.signer, out)
	}
	if errors.Is(err, lxcportable.ErrLimit) {
		return archiveRecord{}, limitExceeded
	}
	m := a.Manifest
	if err != nil || !r.matchesSourceFiles(a.SourceFiles) || !r.matchesApps(a.Apps, a.Manifest) || !s.used || !j.ready(ctx) || m.SourceID != j.evidence.ID || m.Revision != j.evidence.Revision ||
		!hexValue(m.SourceBinding, 64) || !hexValue(m.SHA256, 64) || out.size <= m.TarBytes || out.size > j.plan.Request.Limit+maxFrame {
		return archiveRecord{}, denied
	}
	a.Artifact, a.Size = hex.EncodeToString(h.Sum(nil)), out.size
	return a, nil
}

// The pinned descriptor must reach EOF at the expected SHA-256. In restore,
// the controller callback independently requires done before any extraction.
type verifiedWire struct {
	r    *io.SectionReader
	h    hash.Hash
	want string
	done bool
}

func newWire(f *os.File, n int64, want string) *verifiedWire {
	return &verifiedWire{r: io.NewSectionReader(f, 0, n), h: sha256.New(), want: want}
}
func (w *verifiedWire) Read(p []byte) (int, error) {
	n, err := w.r.Read(p)
	if n > 0 {
		_, _ = w.h.Write(p[:n])
	}
	if err == io.EOF {
		w.done = hex.EncodeToString(w.h.Sum(nil)) == w.want
		if !w.done {
			return n, denied
		}
	}
	return n, err
}

func (j *job) publish(ctx context.Context) error {
	t := j.plan.Request.Ticket
	tmp, dest := t+".part", t+".cold"
	out, err := j.v.create(tmp)
	if err != nil {
		return denied
	}
	closed := false
	defer func() {
		if !closed {
			out.Close()
		}
	}()
	// Capture again under the stopped-source lock. Compare the full v1
	// manifest, stream digest, size and any measured source file hashes.
	gotArchive, err := j.capture(ctx, out)
	if err != nil || !bytes.Equal(encode(gotArchive), encode(j.plan.archiveRecord)) || out.Sync() != nil {
		return denied
	}
	m, h, n := gotArchive.Manifest, gotArchive.Artifact, gotArchive.Size
	st, err := out.Stat()
	if err != nil || st.Size() != n || !private(out, st, 0400) {
		return denied
	}
	wire := newWire(out, n, h)
	got, apps, err := j.verifyArchive(ctx, wire)
	if err != nil || !wire.done || got != m || !bytes.Equal(encode(apps), encode(gotArchive.Apps)) || !j.ready(ctx) {
		return denied
	}
	staged, err := os.Lstat(j.v.name(tmp))
	if err != nil || !unchanged(st, staged) {
		return denied
	}
	// link(2) is atomic no-replace. An uncertain publish keeps the barrier.
	if os.Link(j.v.name(tmp), j.v.name(dest)) != nil || j.v.dir.Sync() != nil {
		return denied
	}
	linked, err := os.Lstat(j.v.name(dest))
	if err != nil || !os.SameFile(st, linked) || syscallUnlink(j.v.dir, tmp) != nil || j.v.dir.Sync() != nil {
		return denied
	}
	check, err := j.v.open(dest, 0400, n)
	if err != nil || !os.SameFile(st, check.before) || check.before.Size() != n || !st.ModTime().Equal(check.before.ModTime()) {
		return denied
	}
	closed = true
	if out.Close() != nil {
		return denied
	}
	// Reopen and hash the final name as well. Its ctime changed legitimately
	// when linking; an inode and size check alone would miss a same-size edit.
	final := newWire(check.f, n, h)
	if _, err := io.Copy(io.Discard, checkedRead{ctx, final}); err != nil || !final.done || !j.ready(ctx) {
		return denied
	}
	return nil
}

type checkedRead struct {
	ctx context.Context
	r   io.Reader
}

func (r checkedRead) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(p)
}

func (j *job) prepare(ctx context.Context) (string, error) {
	r := j.plan.Request
	wire := newWire(j.src.f, j.plan.Size, r.Artifact)
	digest := j.destination()
	mp := lxcportable.Mapping{UIDBase: r.UID, GIDBase: r.GID}
	target := &pinnedReceiver{native: j.client, digest: digest, mapping: mp, location: j.receiver, ready: func() bool { return wire.done && j.ready(ctx) }}
	var err error
	if r.Action == "restore-lan" {
		err = j.codec.RestoreLAN(ctx, wire, j.pin, j.derived, j.change, target, mp)
	} else {
		err = j.codec.Restore(ctx, wire, j.pin, j.plan.Manifest, target, mp)
	}
	if err != nil || !target.used || !wire.done || !j.ready(ctx) {
		return "", denied
	}
	staged, err := j.client.CheckPrepared(ctx, digest, r.UID, r.GID)
	if err != nil || staged.RootfsSHA256 != digest || staged.Mapping != (lxclocal.Mapping{UIDBase: r.UID, GIDBase: r.GID}) ||
		staged.Receiver != j.receiver || staged.Identity == [32]byte{} || !j.ready(ctx) {
		return "", denied
	}
	return hex.EncodeToString(staged.Identity[:]), nil
}
