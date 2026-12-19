package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"strings"

	"fnos-router/internal/guest"
	"fnos-router/internal/lxclocal"
	"fnos-router/internal/lxcportable"
)

const (
	ttl      = 300
	maxTar   = 5 << 30
	maxFrame = 8192
)

type native interface {
	lxcportable.Source
	Inspect(context.Context, string) (lxclocal.Evidence, error)
	FreshReceiver(context.Context, string, uint32, uint32) ([32]byte, error)
	WithReviewedMapping(context.Context, string, uint32, uint32, [32]byte, func(string) error) error
	CheckPrepared(context.Context, string, uint32, uint32) (lxclocal.Prepared, error)
}
type transfer interface {
	ExportApps(context.Context, lxcportable.Source, string, ed25519.PrivateKey, io.Writer, *guest.Network) (lxcportable.Manifest, lxcportable.AppData, *lxcportable.LANFileDigests, error)
	VerifyApps(context.Context, io.Reader, ed25519.PublicKey) (lxcportable.Manifest, lxcportable.AppData, error)
	MeasureStopped(context.Context, lxcportable.Source, string) (int64, error)
	Export(context.Context, lxcportable.Source, string, ed25519.PrivateKey, io.Writer) (lxcportable.Manifest, error)
	ExportLAN(context.Context, lxcportable.Source, string, ed25519.PrivateKey, io.Writer, guest.Network) (lxcportable.Manifest, lxcportable.LANFileDigests, error)
	Verify(context.Context, io.Reader, ed25519.PublicKey) (lxcportable.Manifest, error)
	Restore(context.Context, io.Reader, ed25519.PublicKey, lxcportable.Manifest, lxcportable.Destination, lxcportable.Mapping) error
	ReviewLAN(context.Context, io.Reader, ed25519.PublicKey, lxcportable.Manifest, lxcportable.LANChange) (lxcportable.LANReview, error)
	RestoreLAN(context.Context, io.Reader, ed25519.PublicKey, lxcportable.LANReview, lxcportable.LANChange, lxcportable.Destination, lxcportable.Mapping) error
}

type request struct {
	Version       int    `json:"version"`
	Action        string `json:"action"`
	Ticket        string `json:"ticket"`
	Host          string `json:"hostSHA256"`
	Signer        string `json:"signerSHA256"`
	Limit         int64  `json:"maxTarBytes"`
	SourceID      string `json:"sourceId"`
	SourceBinding string `json:"sourceBinding,omitempty"`
	Revision      uint64 `json:"revision,omitempty"`
	Rootfs        string `json:"rootfsSHA256,omitempty"`
	Artifact      string `json:"artifactSHA256,omitempty"`
	UID           uint32 `json:"uidBase,omitempty"`
	GID           uint32 `json:"gidBase,omitempty"`

	LAN               *lanPlan       `json:"lan,omitempty"`
	OperatorSourceLAN *guest.Network `json:"operatorSourceLAN,omitempty"`
	SourceAppData     string         `json:"sourceAppDataSHA256,omitempty"`
}
type archiveRecord struct {
	Manifest    lxcportable.Manifest        `json:"manifest"`
	Artifact    string                      `json:"artifactSHA256"`
	Size        int64                       `json:"artifactBytes"`
	SourceFiles *lxcportable.LANFileDigests `json:"sourceFiles,omitempty"`
	Apps        *lxcportable.AppData        `json:"appData,omitempty"`
}

type review struct {
	Request  request `json:"request"`
	Local    string  `json:"localBinding"`
	Source   string  `json:"sourceObservation,omitempty"`
	Receiver string  `json:"receiver,omitempty"`
	archiveRecord
	Nonce   string       `json:"nonce"`
	Created int64        `json:"created"`
	Expires int64        `json:"expires"`
	Derived *lanEvidence `json:"unsignedLAN,omitempty"`
}
type receipt struct {
	Result    string `json:"result"`
	Review    review `json:"review"`
	Approved  string `json:"approvedReviewSHA256,omitempty"`
	Prepared  string `json:"preparedIdentity,omitempty"`
	Completed int64  `json:"completed"`
}

func encode(x any) []byte {
	b, err := json.Marshal(x)
	if err != nil {
		return nil
	}
	return append(b, '\n')
}
func decode(b []byte, x any) bool {
	return len(b) > 1 && json.Unmarshal(b, x) == nil && bytes.Equal(b, encode(x))
}
func sum(b []byte) string { d := sha256.Sum256(b); return hex.EncodeToString(d[:]) }
func hexValue(s string, n int) bool {
	if len(s) != n || s == strings.Repeat("0", n) || strings.ToLower(s) != s {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}
func (r request) exporting() bool {
	return r.Action == "export" || r.Action == "export-lan"
}

func (r request) valid(verb string) bool {
	version := 1
	switch r.Action {
	case "restore-lan":
		version = 2
	case "export-lan":
		version = 3
	}
	// v4 is an explicit strict file-inventory option, not a different
	// archive format. Never accept v4 evidence under older requests or
	// silently fall back to a capacity/parameter-only operation.
	if r.Version == 4 {
		if verb == "measure-export" || verb == "preview-lan" ||
			(r.exporting() && r.SourceAppData != "") || (!r.exporting() && !hexValue(r.SourceAppData, 64)) {
			return false
		}
	} else if r.Version != version || r.SourceAppData != "" {
		return false
	}
	if (r.LAN != nil) != (version == 2) || (r.OperatorSourceLAN != nil) != (version == 3) ||
		!hexValue(r.Ticket, 32) || !hexValue(r.Host, 64) || !hexValue(r.Signer, 64) || !hexValue(r.SourceID, 32) ||
		r.Limit < 1024 || r.Limit > maxTar || r.Limit%512 != 0 {
		return false
	}
	if r.exporting() {
		return (verb == "review-"+r.Action || verb == r.Action || (r.Action == "export" && verb == "measure-export")) && r.SourceBinding == "" && r.Revision == 0 && r.Rootfs == "" && r.Artifact == "" && r.UID == 0 && r.GID == 0
	}
	if !hexValue(r.SourceBinding, 64) || !hexValue(r.Rootfs, 64) || !hexValue(r.Artifact, 64) || r.Revision < 2 || r.Revision%2 != 0 {
		return false
	}
	if r.Action == "verify" {
		return verb == "verify" && r.UID == 0 && r.GID == 0
	}
	valid := func(n uint32) bool { return n >= 65536 && n <= ^uint32(0)-65536 }
	if !valid(r.UID) || !valid(r.GID) {
		return false
	}
	if r.Action == "restore-lan" {
		return verb == "preview-lan" || verb == "review-lan" || verb == "restore-lan"
	}
	return r.Action == "restore" && (verb == "verify" || verb == "restore")
}
func (r request) matches(m lxcportable.Manifest) bool {
	return r.SourceID == m.SourceID && r.SourceBinding == m.SourceBinding && r.Revision == m.Revision && r.Rootfs == m.SHA256 && m.TarBytes <= r.Limit
}

func onePEM(b []byte, kind string) ([]byte, error) {
	block, rest := pem.Decode(b)
	if block == nil || len(rest) != 0 || block.Type != kind || len(block.Headers) != 0 {
		return nil, denied
	}
	canonical := pem.EncodeToMemory(block)
	defer clear(canonical)
	if !bytes.Equal(b, canonical) {
		clear(block.Bytes)
		return nil, denied
	}
	return block.Bytes, nil
}
func public(v *vault, r request) (ed25519.PublicKey, error) {
	host, err := v.read("host.pin", 32)
	defer clear(host)
	if err != nil || len(host) != 32 || bytes.Equal(host, make([]byte, 32)) || sum(host) != r.Host {
		return nil, denied
	}
	b, err := v.read("source.pub", 4096)
	defer clear(b)
	if err != nil || sum(b) != r.Signer {
		return nil, denied
	}
	der, err := onePEM(b, "PUBLIC KEY")
	if err != nil {
		return nil, denied
	}
	raw, err := x509.ParsePKIXPublicKey(der)
	key, ok := raw.(ed25519.PublicKey)
	if err != nil || !ok || len(key) != ed25519.PublicKeySize || bytes.Equal(key, make([]byte, ed25519.PublicKeySize)) {
		return nil, denied
	}
	canonical, err := x509.MarshalPKIXPublicKey(key)
	if err != nil || !bytes.Equal(canonical, der) {
		return nil, denied
	}
	return key, nil
}
func secret(v *vault, pub ed25519.PublicKey) (ed25519.PrivateKey, error) {
	b, err := v.read("source.key", 4096)
	defer clear(b)
	if err != nil {
		return nil, denied
	}
	der, err := onePEM(b, "PRIVATE KEY")
	if err != nil {
		return nil, err
	}
	defer clear(der)
	raw, err := x509.ParsePKCS8PrivateKey(der)
	key, ok := raw.(ed25519.PrivateKey)
	if err != nil || !ok || len(key) != ed25519.PrivateKeySize || bytes.Equal(key[:ed25519.SeedSize], make([]byte, ed25519.SeedSize)) || !key.Public().(ed25519.PublicKey).Equal(pub) {
		clear(key)
		return nil, denied
	}
	canonical, err := x509.MarshalPKCS8PrivateKey(key)
	defer clear(canonical)
	if err != nil || !bytes.Equal(canonical, der) {
		clear(key)
		return nil, denied
	}
	return key, nil
}

// Never allow a changed runtime generation to enter the archive callback,
// even between a fresh Inspect and the actual LXC lifecycle lease.
type pinnedSource struct {
	native
	observed lxclocal.Evidence
	ready    func() bool
	used     bool
}

func (s *pinnedSource) WithStoppedIdentity(ctx context.Context, id string, fn func(string, [32]byte, uint64) error) error {
	if s.used || id != s.observed.ID || !s.ready() {
		return denied
	}
	return s.native.WithStoppedIdentity(ctx, id, func(root string, identity [32]byte, revision uint64) error {
		if s.used || identity != s.observed.Identity || revision != s.observed.Revision || !s.ready() {
			return denied
		}
		s.used = true
		return fn(root, identity, revision)
	})
}

type pinnedReceiver struct {
	native
	digest   string
	mapping  lxcportable.Mapping
	location [32]byte
	ready    func() bool
	used     bool
}

func (d *pinnedReceiver) WithPreparedMapping(ctx context.Context, digest string, uid, gid uint32, fn func(string) error) error {
	if d.used || digest != d.digest || uid != d.mapping.UIDBase || gid != d.mapping.GIDBase || !d.ready() {
		return denied
	}
	return d.native.WithReviewedMapping(ctx, digest, uid, gid, d.location, func(root string) error {
		if d.used || !d.ready() {
			return denied
		}
		d.used = true
		if err := fn(root); err != nil {
			return err
		}
		if !d.ready() {
			return denied
		}
		return nil
	})
}
