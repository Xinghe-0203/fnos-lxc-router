package lxcseed

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Ephemeral reviewers model only the mechanics. No production signer,
// test key, issuer enrolment or credential is provided by the command.
type sampleProof struct {
	p             Layout
	a             issuerPolicy
	source, build ed25519.PrivateKey
}

func proofFor(t *testing.T, v IStore) sampleProof {
	t.Helper()
	p, err := v.Layout()
	must(t, err)
	s, src, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	b, build, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	now := time.Now().Unix()
	return sampleProof{p, issuerPolicy{1, p.Image.SHA256, hex.EncodeToString(s), hex.EncodeToString(b), now - 30, now + 3600}, src, build}
}

func (s sampleProof) proofs(t *testing.T) ([]byte, []byte, []byte) {
	t.Helper()
	policy, err := json.Marshal(s.a)
	must(t, err)
	source := fmt.Sprintf("%s *istoreos-%s-x86-64-squashfs-combined.img.gz\n", s.p.Image.SHA256, s.p.Image.Version)
	build := fmt.Sprintf("fnos-router/lxcseed/istore-x86-64/isolated/v1\n%x\n%s\n%s\n%d\n%s\n%d\n%s\n", sha256.Sum256(policy), s.p.Image.ID, s.p.Image.Version, s.p.Image.Size, s.p.Image.SHA256, s.p.TarBytes, s.p.TarSHA256)
	return policy, ed25519.Sign(s.source, []byte(source)), ed25519.Sign(s.build, []byte(build))
}

func TestIStoreDualProof(t *testing.T) {
	if _, e := IStore(0).Layout(); e == nil {
		t.Fatal("unknown release")
	}
	for _, v := range []IStore{IStore24, IStore25} {
		t.Run(fmt.Sprint(v), func(t *testing.T) {
			s := proofFor(t, v)
			now := time.Now().Unix()
			p, source, build := s.proofs(t)
			review, e := v.authority(p, source, build, now)
			must(t, e)
			if review.Major != v || review.PolicySHA256 != checksum(p) || review.SourceKeySHA256 != checksum(s.source.Public().(ed25519.PublicKey)) || review.BuildKeySHA256 != checksum(s.build.Public().(ed25519.PublicKey)) {
				t.Fatal("missing signer binding")
			}
			pretty := append([]byte("\n "), p...)
			if x, e := v.authority(pretty, source, build, now); e != nil || x != review {
				t.Fatal("whitespace changed approval")
			}
			reject := func(policy, src, b []byte, timestamp int64) {
				t.Helper()
				if got, e := v.authority(policy, src, b, timestamp); e != ErrApproval || got != (IStoreReview{}) {
					t.Fatal("invalid proof accepted")
				}
			}
			reject(p, source, build, s.a.NotBefore-1)
			reject(p, source, build, s.a.NotAfter)
			reject(p, nil, build, now)
			reject(p, source, nil, now)
			reject(p, source[:63], build, now)
			reject(p, source, append(build, 0), now)
			reject(p, build, source, now)
			reject(p, source, source, now)
			reject(p, ed25519.Sign(s.source, []byte(s.p.Image.SHA256)), build, now)
			reject(p, source, ed25519.Sign(s.build, []byte(s.p.TarSHA256)), now)
			reject(append([]byte("{\"version\":1,"), p[1:]...), source, build, now)
			reject(append([]byte("{\"override\":true,"), p[1:]...), source, build, now)
			reject(append(bytes.Repeat([]byte(" "), manifestLimit), p...), source, build, now)
			if _, e := IStore(49-v).authority(p, source, build, now); e == nil {
				t.Fatal("cross-release authorization")
			}
			for _, bad := range []func(*sampleProof){
				func(x *sampleProof) { x.a.Build = x.a.Source; x.build = x.source },
				func(x *sampleProof) { x.a.Source += strings.Repeat("ab", 64) },
				func(x *sampleProof) { x.a.NotAfter = x.a.NotBefore + 90*86400 + 1 },
				func(x *sampleProof) { x.a.Version++ },
				func(x *sampleProof) { x.a.Image = SourceSHA256 },
				func(x *sampleProof) { x.p.TarBytes++ },
				func(x *sampleProof) { x.p.Image.Size++ },
				func(x *sampleProof) { x.p.TarSHA256 = strings.Repeat("c", 64) },
			} {
				other := s
				bad(&other)
				a, b, c := other.proofs(t)
				reject(a, b, c, now)
			}
			s.a.NotAfter--
			a, _, _ := s.proofs(t)
			reject(a, source, build, now)
		})
	}
}

func TestIStoreKeyFormats(t *testing.T) {
	for _, s := range []string{"", "00", strings.Repeat("1", 63), strings.Repeat("a", 66), strings.Repeat("G", 64), strings.Repeat("A", 64), strings.Repeat("0", 64),
		"01" + strings.Repeat("00", 30) + "80", "ed" + strings.Repeat("ff", 30) + "7f",
		"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
		"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"} {
		if _, ok := issuerKey(s); ok {
			t.Fatal("invalid public key accepted")
		}
	}
}

// Make exact private files in a disposable, unprivileged lab. No access to
// the machine's production authority or seed directories, even when skipped.
func stageProof(t *testing.T, v IStore, image, raw string) (locations, string, string) {
	t.Helper()
	s := proofFor(t, v)
	loc := sandbox(t)
	d := filepath.Dir(seedPath(loc))
	a := filepath.Join(loc.anchor, "var/lib", authorityDir)
	must(t, os.Mkdir(a, 0700))
	prefix := filepath.Join(d, fmt.Sprintf("istore%d", v))
	authority := filepath.Join(a, fmt.Sprintf("istore%d-trust.json", v))
	p, src, build := s.proofs(t)
	must(t, os.WriteFile(authority, p, 0400))
	must(t, os.WriteFile(prefix+"-source.sig", src, 0400))
	must(t, os.WriteFile(prefix+"-build.sig", build, 0400))
	data := strings.Replace(exampleManifest, SourceSHA256, s.p.Image.SHA256, 1)
	if _, e := parseManifest([]byte(data)); e == nil {
		t.Fatal("OpenWrt parser unexpectedly broadened")
	}
	must(t, os.WriteFile(prefix+"-request.json", []byte(data), 0400))
	for _, sample := range []struct {
		src, suffix string
		n           int64
	}{{image, ".img.gz", s.p.Image.Size}, {raw, ".tar", s.p.TarBytes}} {
		out, e := os.OpenFile(prefix+sample.suffix, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0400)
		must(t, e)
		if sample.src == "" {
			must(t, out.Truncate(sample.n))
		} else {
			in, e := os.OpenFile(sample.src, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
			must(t, e)
			st, e := in.Stat()
			must(t, e)
			if !st.Mode().IsRegular() || st.Size() != sample.n {
				t.Fatal("not the expected local file")
			}
			n, e := io.Copy(out, io.LimitReader(in, sample.n+1))
			must(t, e)
			must(t, in.Close())
			if n != sample.n {
				t.Fatal("short copy")
			}
		}
		must(t, out.Close())
	}
	return loc, prefix, authority
}

func TestIStoreInputCustody(t *testing.T) {
	now := time.Now().Unix()
	v := IStore24
	for _, fault := range []string{"missing-policy", "policy-in-media", "fifo", "hardlink", "symlink", "bad-mode", "open-policy", "short", "old-request", "same-size-bad-image"} {
		t.Run(fault, func(t *testing.T) {
			l, p, a := stageProof(t, v, "", "")
			s, e := l.inputs(v, now)
			must(t, e)
			s.close()
			req := p + "-request.json"
			src := p + "-source.sig"
			switch fault {
			case "missing-policy":
				must(t, os.Remove(a))
			case "policy-in-media":
				must(t, os.Rename(a, p+"-trust.json"))
			case "fifo":
				must(t, os.Remove(src))
				must(t, syscall.Mkfifo(src, 0400))
			case "hardlink":
				must(t, os.Link(src, src+".other"))
			case "symlink":
				must(t, os.Rename(src, src+".other"))
				must(t, os.Symlink(src+".other", src))
			case "bad-mode":
				must(t, os.Chmod(p+".tar", 0600))
			case "open-policy":
				must(t, os.Chmod(filepath.Dir(a), 0755))
			case "short":
				must(t, os.Remove(src))
				must(t, os.WriteFile(src, []byte("x"), 0400))
			case "old-request":
				must(t, os.Remove(req))
				must(t, os.WriteFile(req, []byte(exampleManifest), 0400))
			case "same-size-bad-image":
				transform := func(Layout, IStoreReview, io.Reader) error { t.Fatal("invalid media reached parser"); return nil }
				if _, e := l.readIStore(t.Context(), v, s.req, transform); e != ErrSeed {
					t.Fatalf("expected media rejection: %v", e)
				}
				ctx, cancel := context.WithCancel(t.Context())
				cancel()
				if _, e := l.readIStore(ctx, v, s.req, transform); e != context.Canceled {
					t.Fatal("cancelled operation")
				}
				s.req.UIDBase++
				if _, e := l.readIStore(t.Context(), v, s.req, transform); e != ErrRequest {
					t.Fatal("incorrect manifest")
				}
				return
			}
			if bad, e := l.inputs(v, now); e == nil {
				bad.close()
				t.Fatal("accepted invalid custody")
			}
		})
	}
}

func TestIStoreRealBytesWithSyntheticReview(t *testing.T) {
	for _, v := range []IStore{IStore24, IStore25} {
		t.Run(fmt.Sprint(v), func(t *testing.T) {
			key := fmt.Sprintf("ISTOREOS_%d_", v)
			image, raw := os.Getenv(key+"FIXTURE"), os.Getenv(key+"RAW_TAR")
			if image == "" || raw == "" {
				t.Skip("requires matching original firmware and uncompressed raw tar")
			}
			if os.Geteuid() == 0 {
				t.Fatal("use an unprivileged lab account")
			}
			l, p, _ := stageProof(t, v, image, raw)
			s, e := l.inputs(v, time.Now().Unix())
			must(t, e)
			s.close()
			calls := 0
			check := func(layout Layout, review IStoreReview, src io.Reader) error {
				calls++
				if review != s.review {
					t.Fatal("review identity drift")
				}
				h := sha256.New()
				n, e := io.Copy(h, src)
				must(t, e)
				if n != layout.TarBytes || hex.EncodeToString(h.Sum(nil)) != layout.TarSHA256 {
					t.Fatal("unbound stream")
				}
				return nil
			}
			stamp, e := l.readIStore(t.Context(), v, s.req, check)
			must(t, e)
			if stamp != s.stamp || calls != 1 {
				t.Fatal("wrong stream or generation")
			}
			stamp, e = l.readIStore(t.Context(), v, s.req, func(Layout, IStoreReview, io.Reader) error {
				file := p + "-request.json"
				data, e := os.ReadFile(file)
				must(t, e)
				must(t, os.Rename(file, file+".old"))
				must(t, os.WriteFile(file, data, 0400))
				return nil
			})
			if e != ErrSeed || stamp != [32]byte{} {
				t.Fatal("same-byte replacement accepted")
			}
		})
	}
}
