package openclashmeta

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"slices"
	"strings"

	"fnos-router/internal/downloads"
)

// These are *additional*, independent review attestations, not upstream
// package-manager signatures. There is deliberately no public key or pin
// override, no environment switch and no trust-on-first-use fallback.
var ErrTrust = errors.New("没有同时具备来宾源验证和独立来源证明的插件与核心组合；拒绝安装")
var ErrMedia = errors.New("安装介质与核准清单不一致，未提交来宾事务")

type IPK struct {
	Name, Version, Arch, SHA256 string
	Size                        int64
}

// The local operator must see the complete fixed set in the given order.
// No URL, shell fragments, command options, subscriptions or host paths.
type Release struct {
	RootSHA256, InitialDBSHA256, IndexSHA256 string
	AddonIndexSHA256, AddonKeySHA256         string
	GuestKeySHA256                           [3]string // SHA-256 of each current public-key file, sorted
	Packages                                 [13]IPK   // 11 dependencies, managed core IPK, LuCI plugin
	CoreExecutableSHA256                     string
}

type Approvals struct {
	SourceReview, BuildReview [ed25519.SignatureSize]byte
}

type releasePolicy struct {
	release                  Release
	rubyIndexSHA, rubyKeySHA string
	sourceKey, buildKey      [ed25519.PublicKeySize]byte
	guest                    profile
}

// Only a reviewed source change can populate these keys AND exact core
// package/file pins. The available publisher hashes are not approvals.
func pinned24() releasePolicy {
	p := profiles[0]
	r := Release{
		RootSHA256:      p.rootSHA,
		InitialDBSHA256: "47005cabd7257f588cae42be98d93de0666d529994fdcf71d10e6d1726988379",
		IndexSHA256:     downloads.Ruby24IndexSHA,
		GuestKeySHA256: [3]string{
			"1d1722a67025a160806e52a53ba630f249ea8c32a9c6031298d0445663cde4fa",
			"479ab7d7be89bd67093f4e3800bd201dd2dcb01d637bf1f052842a8cd0fb0434",
			"e3624aa9be785362a172595b4919b233268871c4365a9b8da2b42ac41745ad95",
		},
	}
	for i, a := range downloads.Ruby24Packages() {
		r.Packages[i] = IPK{a.Name, a.Version, a.Arch, a.SHA256, a.Size}
	}
	r.Packages[12] = IPK{pluginName, pluginVersion, p.arch, p.pluginSHA, p.pluginSize}
	return releasePolicy{release: r, guest: p, rubyIndexSHA: downloads.Ruby24IndexSHA, rubyKeySHA: rubyKeySHA}
}

func validDigest(v string) bool {
	if len(v) != 64 {
		return false
	}
	var h [32]byte
	n, err := hex.Decode(h[:], []byte(v))
	return err == nil && n == len(h) && h != [32]byte{} && hex.EncodeToString(h[:]) == v
}

func (r Release) digest() [32]byte {
	raw, err := json.Marshal(r)
	if err != nil {
		return [32]byte{}
	}
	return sha256.Sum256(raw)
}

func claim(role string, digest [32]byte) []byte {
	return append([]byte("fnos-router/guest-opkg-24/v2/"+role+"\x00"), digest[:]...)
}

func (p releasePolicy) trusted(s Approvals) bool {
	r := p.release
	if p.sourceKey == [32]byte{} || p.buildKey == [32]byte{} || p.sourceKey == p.buildKey ||
		!validDigest(r.RootSHA256) || !validDigest(r.InitialDBSHA256) || !validDigest(r.CoreExecutableSHA256) ||
		r.RootSHA256 != p.guest.rootSHA || r.IndexSHA256 != p.rubyIndexSHA || !validDigest(p.rubyIndexSHA) ||
		!validDigest(p.rubyKeySHA) || !slices.Contains(r.GuestKeySHA256[:], p.rubyKeySHA) ||
		!validDigest(r.AddonIndexSHA256) || r.IndexSHA256 == r.AddonIndexSHA256 ||
		!validDigest(r.AddonKeySHA256) || !slices.Contains(r.GuestKeySHA256[:], r.AddonKeySHA256) || p.guest.manager != "opkg" || p.guest.format != "ipk" ||
		r.Packages[11].Name != "mihomo" || r.Packages[12] != (IPK{pluginName, pluginVersion, p.guest.arch, p.guest.pluginSHA, p.guest.pluginSize}) {
		return false
	}
	for i, k := range r.GuestKeySHA256 {
		if !validDigest(k) || i > 0 && r.GuestKeySHA256[i-1] >= k {
			return false
		}
	}
	ruby := downloads.Ruby24Packages()
	seen := map[string]bool{}
	for i, pkg := range r.Packages {
		if i < len(ruby) && (pkg.Name != ruby[i].Name || pkg.Version != ruby[i].Version) {
			return false
		}
		if seen[pkg.Name] || !fieldValue.MatchString(pkg.Name) || !fieldValue.MatchString(pkg.Version) ||
			!validDigest(pkg.SHA256) || pkg.Size <= 0 || pkg.Size > 32<<20 || i != 12 && pkg.Arch != "x86_64" {
			return false
		}
		seen[pkg.Name] = true
	}
	h := r.digest()
	return h != [32]byte{} && ed25519.Verify(p.sourceKey[:], claim("source", h), s.SourceReview[:]) &&
		ed25519.Verify(p.buildKey[:], claim("build", h), s.BuildReview[:])
}

// Payload is handed only to the locked guest adapter, never serialized.
// A new reader for a specific reviewed slot has no access to other bytes.
type Payload struct{ data [13]string }

func (Payload) String() string     { return "openclashmeta.Payload{redacted}" }
func (p Payload) GoString() string { return p.String() }
func (p Payload) Open(i int) (io.Reader, error) {
	if i < 0 || i >= len(p.data) || p.data[i] == "" {
		return nil, ErrMedia
	}
	return strings.NewReader(p.data[i]), nil
}

func media(ctx context.Context, p releasePolicy, source func(context.Context, string) (string, error), core *os.File) (Payload, error) {
	var out Payload
	if source == nil || core == nil {
		return Payload{}, ErrMedia
	}
	ruby := downloads.Ruby24Packages()
	for i, pkg := range p.release.Packages {
		if ctx.Err() != nil {
			return Payload{}, ErrMedia
		}
		var b string
		var err error
		switch i {
		case 11:
			// The core must itself be an independently pinned IPK, not a bare
			// executable. Its descriptor is opened by the local trusted operator.
			st, e := core.Stat()
			if e != nil || !st.Mode().IsRegular() || st.Size() != pkg.Size {
				return Payload{}, ErrMedia
			}
			var buf strings.Builder
			buf.Grow(int(pkg.Size))
			n, e := io.Copy(&buf, cancellable{ctx, io.NewSectionReader(core, 0, pkg.Size+1)})
			if e != nil || n != pkg.Size {
				return Payload{}, ErrMedia
			}
			b = buf.String()
		case 12:
			b, err = source(ctx, "openclash-ipk")
		default:
			b, err = source(ctx, ruby[i].ID)
		}
		if err != nil || int64(len(b)) != pkg.Size || sum([]byte(b)) != pkg.SHA256 {
			return Payload{}, ErrMedia
		}
		if i == 11 && !checkedCoreIPK(ctx, b, p.release.CoreExecutableSHA256) {
			return Payload{}, ErrMedia
		}
		if i == 12 {
			if _, err := verifiedPlugin(strings.NewReader(b), p.guest); err != nil {
				return Payload{}, ErrMedia
			}
		} else {
			// Also reject a naked core executable, mislabeled package or
			// unsupported control format even if its bytes were reviewed.
			// Only accept a folded final Description for the exact full-file
			// Ruby pins above. Do not broaden the plugin or core parser.
			multiline := i < len(ruby) && pkg.SHA256 == ruby[i].SHA256 && pkg.Size == ruby[i].Size
			m, err := ipkControl([]byte(b), multiline)
			if err != nil || m.Name != pkg.Name || m.Version != pkg.Version || m.Arch != pkg.Arch {
				return Payload{}, ErrMedia
			}
		}
		out.data[i] = b
	}
	if ctx.Err() != nil {
		return Payload{}, ErrMedia
	}
	return out, nil
}
