package lxcseed

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"io"
	"os"
	"syscall"

	"fnos-router/internal/guest"
)

// One independently prepared, bounded, private request next to the approved
// seed. No approval, paths, scripts, second artifact, runtime action or
// network attachment fields. Whitespace between JSON tokens is immaterial.
const (
	manifestFile  = "request.json"
	manifestLimit = 4096
)

type manifest struct {
	Version      int           `json:"version"`
	SourceSHA256 string        `json:"sourceSHA256"`
	UIDBase      uint32        `json:"uidBase"`
	GIDBase      uint32        `json:"gidBase"`
	Network      guest.Network `json:"network"`
}

func parseManifest(data []byte) (Request, error) {
	return parseSourceManifest(data, SourceSHA256)
}

func parseSourceManifest(data []byte, expected string) (Request, error) {
	if len(data) == 0 || len(data) > manifestLimit {
		return Request{}, ErrRequest
	}
	var m manifest
	if json.Unmarshal(data, &m) != nil || m.Version != 1 || m.SourceSHA256 != expected {
		return Request{}, ErrRequest
	}
	canonical, e := json.Marshal(m)
	var compact bytes.Buffer
	if e != nil || json.Compact(&compact, data) != nil || !bytes.Equal(canonical, compact.Bytes()) {
		// Reject unknown, repeated, case-folded, escaped and reordered keys,
		// plus nulls and noncanonical numbers, even if Unmarshal accepted them.
		return Request{}, ErrRequest
	}
	return (Request{UIDBase: m.UIDBase, GIDBase: m.GIDBase, Network: m.Network}).validated()
}

// Manifest reads only the fixed administrative request and returns a
// generation binding for that request, the seed and their private directory.
// Not a signature or approval. Re-read it around a separate human review.
// Inspect and Prepare still verify the complete seed independently.
func Manifest() (Request, [32]byte, error) {
	l, err := local()
	if err != nil {
		return Request{}, [32]byte{}, err
	}
	return l.manifest()
}

func (l locations) manifest() (Request, [32]byte, error) {
	var none [32]byte
	d, err := l.directory(seedDir)
	if err != nil {
		return Request{}, none, ErrSeed
	}
	defer d.Close()
	name, seed, err := l.sourceStat(d)
	if err != nil {
		return Request{}, none, ErrSeed
	}
	path := name + "/" + manifestFile
	st, err := os.Lstat(path)
	if err != nil || st.Mode() != 0400 || !owned(st, l.admin) || st.Size() < 1 || st.Size() > manifestLimit ||
		st.Sys().(*syscall.Stat_t).Nlink != 1 || identityOf(st).Dev != seed.dir.Dev {
		return Request{}, none, ErrRequest
	}
	f, err := openAt(d, manifestFile, syscall.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return Request{}, none, ErrRequest
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || identityOf(opened) != identityOf(st) {
		return Request{}, none, ErrRequest
	}
	data, err := io.ReadAll(io.LimitReader(f, manifestLimit+1))
	if err != nil || int64(len(data)) != st.Size() {
		return Request{}, none, ErrRequest
	}
	req, err := parseManifest(data)
	if err != nil {
		return Request{}, none, err
	}
	after, err := os.Lstat(path)
	if err != nil || identityOf(st) != identityOf(after) || !l.sameSeed(seed) {
		return Request{}, none, ErrRequest
	}
	// Bind the exact original bytes (including whitespace) and both inode
	// generations. These host-local values never enter the portable recipe.
	raw, err := json.Marshal(struct {
		Domain                    string
		Directory, Seed, Manifest identity
		Bytes                     [32]byte
	}{"fnos-router/seed-input/v1", seed.dir, seed.file, identityOf(st), sha256.Sum256(data)})
	if err != nil {
		return Request{}, none, ErrRequest
	}
	return req, sha256.Sum256(raw), nil
}
