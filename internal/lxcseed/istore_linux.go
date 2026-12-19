package lxcseed

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path"
	"slices"
	"strings"
	"syscall"
	"time"

	"fnos-router/internal/downloads"
	"fnos-router/internal/lxclinks"
)

// IStore is a distinct, opt-in profile. Neither the existing OpenWrt
// manifest nor any application download slot can select this route.
type IStore int

const (
	IStore24     IStore = 24
	IStore25     IStore = 25
	IStoreSchema        = "fnos-router/lxcseed/istore-x86-64/isolated/v1"
	authorityDir        = "fnos-router-lxc-authorities"
	IStoreSpool         = "/var/lib/fnos-router-lxc-istore-work"
)

// Layout describes the RAW, uncompressed sqfs2tar --no-skip --root-becomes .
// stream, not the stripped or gzip-compressed research tarball.
type Layout struct {
	Image          downloads.Artifact
	TarSHA256      string
	TarBytes       int64
	Entries        int
	ModifiedUnix   int64
	OmittedEntries int
	OmittedSHA256  string
}

func (v IStore) Layout() (Layout, error) {
	var id, version, digest string
	var p Layout
	switch v {
	case IStore24:
		id, version, digest = "istoreos-24-x86-64", "24.10.8-2026073111", "2ce609e2625f9ba67723ec29b0b509baa300c6b74f528596490d950909e09a9c"
		p = Layout{TarSHA256: "786230fd9cd90c2e6298e6a22247946448b2177513267cb318c89e376b59bf68", TarBytes: 804098048, Entries: 10131, ModifiedUnix: 1785303629,
			OmittedEntries: 786, OmittedSHA256: "5f073cd8c334b65005b504c8c81b6b313098549e939212c65748ddeb741f5d24"}
	case IStore25:
		id, version, digest = "istoreos-x86-64", "25.12.6-2026112721", "da562d907bd3fbbece1a9dc54eccec74031f81a3ce7ee73ac588f8223bfda32f"
		p = Layout{TarSHA256: "3ea8d1c8e0b6fa17145dc838ffc88aee511b2b597c36577b4f4d903f5977312b", TarBytes: 740765184, Entries: 8022, ModifiedUnix: 1793870336,
			OmittedEntries: 803, OmittedSHA256: "0819ff72713b0636a4212a241bcfbb4c42294bcb2feae9510f33a494d6838588"}
	default:
		return Layout{}, ErrRequest
	}
	a, err := downloads.PinnedFirmware(id)
	if err != nil || a.Version != version || a.SHA256 != digest || path.Base(a.URL) != "istoreos-"+version+"-x86-64-squashfs-combined.img.gz" {
		return Layout{}, ErrSeed
	}
	p.Image = a
	return p, nil
}

// IStoreReview contains no key material and no permissions. Include the
// independent issuer identities, approved input, changes and output hash in
// the offline review. Omitted for legacy OpenWrt recipes (no digest change).
type IStoreReview struct {
	Major                                         IStore
	SourceKeySHA256, BuildKeySHA256, PolicySHA256 string
	OmittedEntries, DemotedSetuid                 int
	OmittedSHA256                                 string
	CanonicalTarBytes                             int64
}

type issuerPolicy struct {
	Version   int    `json:"version"`
	Image     string `json:"imageSHA256"`
	Source    string `json:"sourceKey"`
	Build     string `json:"buildKey"`
	NotBefore int64  `json:"notBefore"`
	NotAfter  int64  `json:"notAfter"`
}

// The publisher's single-file binary-mode sha256sum and the independent
// layout review are different messages signed by different enrolled keys.
// Not a trust-on-first-use facility; neither public key accompanies the
// download. A same-site checksum alone, or the embedded FWx0 key, is useless.
func (p Layout) sourceMessage() []byte {
	return fmt.Appendf(nil, "%s *%s\n", p.Image.SHA256, path.Base(p.Image.URL))
}
func (p Layout) buildMessage(policyHash string) []byte {
	return fmt.Appendf(nil, "%s\n%s\n%s\n%s\n%d\n%s\n%d\n%s\n", IStoreSchema, policyHash, p.Image.ID, p.Image.Version, p.Image.Size, p.Image.SHA256, p.TarBytes, p.TarSHA256)
}

func issuerKey(s string) (ed25519.PublicKey, bool) {
	var k [32]byte
	if len(s) != 2*ed25519.PublicKeySize {
		return nil, false
	}
	n, e := hex.Decode(k[:], []byte(s))
	if e != nil || n != 32 || hex.EncodeToString(k[:]) != s {
		return nil, false
	}
	// Disallow both signs of small-order points, and y >= 2^255-19.
	// Compare the public y coordinate; actual verification is crypto/ed25519.
	y := k
	y[31] &= 0x7f
	h := hex.EncodeToString(y[:])
	if y == [32]byte{} || y == [32]byte{1} ||
		y[0] >= 0xec && h[2:] == strings.Repeat("ff", 30)+"7f" ||
		h == "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05" ||
		h == "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a" {
		return nil, false
	}
	return ed25519.PublicKey(k[:]), true
}

func (r Recipe) validIStore() bool {
	i := r.IStore
	p, err := i.Major.Layout()
	if err != nil || r.SourceSHA256 != p.Image.SHA256 || r.TarSHA256 != p.TarSHA256 ||
		r.Artifact != p.Image.ID || int64(r.CompressedBytes) != p.Image.Size || int64(r.TarBytes) != p.TarBytes ||
		r.ModifiedUnix != p.ModifiedUnix || i.OmittedEntries != p.OmittedEntries || i.OmittedSHA256 != p.OmittedSHA256 ||
		i.SourceKeySHA256 == i.BuildKeySHA256 || i.DemotedSetuid != 10 || i.CanonicalTarBytes < 1 || i.CanonicalTarBytes > 1<<30 || i.CanonicalTarBytes%512 != 0 {
		return false
	}
	for _, d := range []string{i.SourceKeySHA256, i.BuildKeySHA256, i.PolicySHA256, r.Derived.SHA256} {
		if len(d) != 64 || strings.Trim(d, "0") == "" || strings.ToLower(d) != d {
			return false
		}
		if _, err := hex.DecodeString(d); err != nil {
			return false
		}
	}
	return true
}

func (v IStore) authority(policy, sourceSig, buildSig []byte, now int64) (IStoreReview, error) {
	p, err := v.Layout()
	var a issuerPolicy
	if err != nil || len(policy) > manifestLimit || json.Unmarshal(policy, &a) != nil || a.Version != 1 || a.Image != p.Image.SHA256 ||
		a.NotBefore <= 0 || now < a.NotBefore || now >= a.NotAfter || a.NotAfter-a.NotBefore > 90*86400 {
		return IStoreReview{}, ErrApproval
	}
	canonical, err := json.Marshal(a)
	var compact bytes.Buffer
	if err != nil || json.Compact(&compact, policy) != nil || !bytes.Equal(canonical, compact.Bytes()) {
		return IStoreReview{}, ErrApproval
	}
	source, ok := issuerKey(a.Source)
	build, ok2 := issuerKey(a.Build)
	if !ok || !ok2 || bytes.Equal(source, build) || len(sourceSig) != ed25519.SignatureSize || len(buildSig) != ed25519.SignatureSize ||
		!ed25519.Verify(source, p.sourceMessage(), sourceSig) || !ed25519.Verify(build, p.buildMessage(checksum(canonical)), buildSig) {
		return IStoreReview{}, ErrApproval
	}
	return IStoreReview{Major: v, SourceKeySHA256: checksum(source), BuildKeySHA256: checksum(build), PolicySHA256: checksum(canonical)}, nil
}

type iStoreInput struct {
	req        Request
	review     IStoreReview
	stamp      [32]byte
	image, raw *os.File
}

func (s *iStoreInput) close() {
	if s.image != nil {
		s.image.Close()
	}
	if s.raw != nil {
		s.raw.Close()
	}
}

func (l locations) inputs(v IStore, now int64) (*iStoreInput, error) {
	p, err := v.Layout()
	if err != nil {
		return nil, err
	}
	d, err := l.directory(seedDir)
	if err != nil {
		return nil, ErrSeed
	}
	defer d.Close()
	a, err := l.directory(authorityDir)
	if err != nil {
		return nil, ErrApproval
	}
	defer a.Close()
	name := fmt.Sprintf("istore%d", v)
	h := sha256.New()
	enc := json.NewEncoder(h)
	if enc.Encode("fnos-router/istore-seed-input/v1") != nil {
		return nil, ErrSeed
	}
	for _, dir := range []*os.File{a, d} {
		st, e := dir.Stat()
		if e != nil || enc.Encode(identityOf(st)) != nil {
			return nil, ErrSeed
		}
	}
	// Pin metadata before open; never block on a pipe, accept a symlink,
	// follow a submount or permit multiple names for an authorization.
	open := func(dir *os.File, suffix string, exact int64) (*os.File, error) {
		alias, e := fdName(dir)
		if e != nil {
			return nil, ErrSeed
		}
		filename := name + suffix
		st, e := os.Lstat(alias + "/" + filename)
		if e != nil || !owned(st, l.admin) || st.Mode() != 0400 || st.Size() < 1 || st.Sys().(*syscall.Stat_t).Nlink != 1 ||
			(exact == 0 && st.Size() > manifestLimit) || (exact != 0 && st.Size() != exact) {
			return nil, ErrSeed
		}
		f, e := openAt(dir, filename, syscall.O_RDONLY|syscall.O_NONBLOCK, 0)
		if e != nil {
			return nil, ErrSeed
		}
		opened, e := f.Stat()
		m, ok := lxclinks.MountID(dir)
		actual, seen := lxclinks.MountID(f)
		if e != nil || !ok || !seen || m != actual || identityOf(opened) != identityOf(st) || enc.Encode(identityOf(st)) != nil {
			f.Close()
			return nil, ErrSeed
		}
		return f, nil
	}
	read := func(dir *os.File, suffix string, size int64) ([]byte, error) {
		f, e := open(dir, suffix, size)
		if e != nil {
			return nil, e
		}
		defer f.Close()
		raw, e := io.ReadAll(io.LimitReader(f, manifestLimit+1))
		after, statErr := f.Stat()
		if e != nil || statErr != nil || int64(len(raw)) != after.Size() || len(raw) > manifestLimit || enc.Encode(sha256.Sum256(raw)) != nil {
			return nil, ErrSeed
		}
		return raw, nil
	}
	policy, e := read(a, "-trust.json", 0)
	if e != nil {
		return nil, ErrApproval
	}
	src, e := read(d, "-source.sig", 64)
	if e != nil {
		return nil, ErrApproval
	}
	build, e := read(d, "-build.sig", 64)
	if e != nil {
		return nil, ErrApproval
	}
	review, e := v.authority(policy, src, build, now)
	if e != nil {
		return nil, e
	}
	b, e := read(d, "-request.json", 0)
	if e != nil {
		return nil, ErrRequest
	}
	req, e := parseSourceManifest(b, p.Image.SHA256)
	if e != nil {
		return nil, e
	}
	image, e := open(d, ".img.gz", p.Image.Size)
	if e != nil {
		return nil, e
	}
	raw, e := open(d, ".tar", p.TarBytes)
	if e != nil {
		image.Close()
		return nil, e
	}
	out := &iStoreInput{req: req, review: review, image: image, raw: raw}
	copy(out.stamp[:], h.Sum(nil))
	return out, nil
}

func (v IStore) Manifest() (Request, [32]byte, error) {
	l, e := local()
	if e != nil {
		return Request{}, [32]byte{}, e
	}
	s, e := l.inputs(v, time.Now().Unix())
	if e != nil {
		return Request{}, [32]byte{}, e
	}
	defer s.close()
	return s.req, s.stamp, nil
}

// The private scratch sibling shares the same protected /var/lib ancestors
// as the inputs. Do not use it for a signature, request or downloaded file.
func IStoreScratch() (string, error) {
	l, err := local()
	if err != nil {
		return "", err
	}
	d, err := l.directory(path.Base(IStoreSpool))
	if err != nil {
		return "", err
	}
	defer d.Close()
	return IStoreSpool, nil
}

// Stream from the same descriptors that were independently hashed, then
// authenticate the exact bytes used by the transformer. No staging lease
// may be acquired until the callback AND final checks both succeed.
func (v IStore) Read(ctx context.Context, req Request, transform func(Layout, IStoreReview, io.Reader) error) ([32]byte, error) {
	l, e := local()
	if e != nil {
		return [32]byte{}, e
	}
	return l.readIStore(ctx, v, req, transform)
}

type seedReader struct {
	ctx context.Context
	r   io.Reader
}

func (r seedReader) Read(p []byte) (int, error) {
	if e := r.ctx.Err(); e != nil {
		return 0, e
	}
	return r.r.Read(p)
}

func (l locations) readIStore(ctx context.Context, v IStore, req Request, transform func(Layout, IStoreReview, io.Reader) error) ([32]byte, error) {
	var empty [32]byte
	if ctx == nil || transform == nil {
		return empty, ErrRequest
	}
	if e := ctx.Err(); e != nil {
		return empty, e
	}
	s, e := l.inputs(v, time.Now().Unix())
	if e != nil {
		return empty, e
	}
	defer s.close()
	if req.UIDBase != s.req.UIDBase || req.GIDBase != s.req.GIDBase || req.Network.MAC != s.req.Network.MAC || req.Network.AddressMode != s.req.Network.AddressMode ||
		req.Network.Address != s.req.Network.Address || req.Network.Gateway != s.req.Network.Gateway || !slices.Equal(req.Network.DNS, s.req.Network.DNS) {
		return empty, ErrRequest
	}
	p, e := v.Layout()
	if e != nil {
		return empty, e
	}
	for _, check := range []struct {
		f    *os.File
		n    int64
		hash string
	}{{s.image, p.Image.Size, p.Image.SHA256}, {s.raw, p.TarBytes, p.TarSHA256}} {
		h := sha256.New()
		n, e := io.Copy(h, seedReader{ctx, io.NewSectionReader(check.f, 0, check.n+1)})
		if e != nil || n != check.n || hex.EncodeToString(h.Sum(nil)) != check.hash {
			return empty, ErrSeed
		}
	}
	fresh := func() bool {
		u, e := l.inputs(v, time.Now().Unix())
		if e != nil {
			return false
		}
		defer u.close()
		return u.stamp == s.stamp
	}
	if !fresh() {
		return empty, ErrSeed
	}
	h := sha256.New()
	body := io.TeeReader(seedReader{ctx, io.NewSectionReader(s.raw, 0, p.TarBytes+1)}, h)
	if e := transform(p, s.review, body); e != nil {
		return empty, e
	}
	if _, e := io.Copy(io.Discard, body); e != nil || hex.EncodeToString(h.Sum(nil)) != p.TarSHA256 || !fresh() {
		return empty, ErrSeed
	}
	if e := ctx.Err(); e != nil {
		return empty, e
	}
	return s.stamp, nil
}
