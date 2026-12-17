package lxcportable

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"fnos-router/internal/guest"
	"fnos-router/internal/lxcseed"
)

// IStoreSeed is a first-disk importer, NOT a backup. It borrows only the
// canonical tree writer, fd-relative staging and independent readback.
// It cannot issue a source ID or a signed cold copy.
type IStoreSeed struct{ Major lxcseed.IStore }

// No named spool or guest files on the review path. The digest is over
// exactly the canonical bytes that a subsequent fresh preparation will use.
func (s IStoreSeed) Inspect(ctx context.Context, r lxcseed.Request) (lxcseed.Recipe, error) {
	result, _, err := s.build(ctx, r, io.Discard)
	return result, err
}

func (s IStoreSeed) build(ctx context.Context, r lxcseed.Request, dst io.Writer) (lxcseed.Recipe, [32]byte, error) {
	var recipe lxcseed.Recipe
	r.Network.DNS = slices.Clone(r.Network.DNS)
	stamp, err := s.Major.Read(ctx, r, func(p lxcseed.Layout, review lxcseed.IStoreReview, src io.Reader) error {
		var err error
		recipe, err = deriveIStore(ctx, r, p, review, src, dst)
		return err
	})
	if err != nil || recipe.Fingerprint() == "" || stamp == [32]byte{} {
		if err == nil {
			err = lxcseed.ErrSeed
		}
		return lxcseed.Recipe{}, [32]byte{}, err
	}
	return recipe, stamp, nil
}

func (s IStoreSeed) Prepare(ctx context.Context, native lxcseed.Native, r lxcseed.Request, approved string) (lxcseed.Recipe, error) {
	if ctx == nil || native == nil || !validHex(approved, 64) || !(Mapping{r.UIDBase, r.GIDBase}).valid() {
		return lxcseed.Recipe{}, lxcseed.ErrApproval
	}
	if ctx.Err() != nil {
		return lxcseed.Recipe{}, ctx.Err()
	}
	_, original, e := s.Major.Manifest()
	if e != nil {
		return lxcseed.Recipe{}, e
	}
	dir, e := lxcseed.IStoreScratch()
	if e != nil {
		return lxcseed.Recipe{}, e
	}
	f, e := (Store{Dir: dir}).spool()
	if e != nil {
		return lxcseed.Recipe{}, e
	}
	defer f.Close()
	recipe, stamp, e := s.build(ctx, r, f)
	if e != nil {
		return lxcseed.Recipe{}, e
	}
	if original != stamp || recipe.Fingerprint() != approved || f.Sync() != nil {
		return lxcseed.Recipe{}, lxcseed.ErrApproval
	}
	fresh := func() bool {
		_, now, err := s.Major.Manifest()
		return err == nil && now == stamp && ctx.Err() == nil
	}
	m := Mapping{r.UIDBase, r.GIDBase}
	if e := publishIStore(ctx, native, recipe, f, m, fresh); e != nil {
		return lxcseed.Recipe{}, e
	}
	return recipe, nil
}

func publishIStore(ctx context.Context, native lxcseed.Native, r lxcseed.Recipe, f *os.File, mapping Mapping, fresh func() bool) error {
	// No cold-backup identity is fabricated for an unsigned local derivation.
	m := Manifest{Entries: r.Derived.Files + r.Derived.Directories + r.Derived.Links, DataBytes: int64(r.Derived.FileBytes), TarBytes: r.IStore.CanonicalTarBytes, SHA256: r.Derived.SHA256}
	if r.Schema != lxcseed.IStoreSchema || r.Fingerprint() == "" || m.TarBytes < 1 || m.TarBytes > 1<<30 || !fresh() {
		return ErrOwner
	}
	if err := readTree(ctx, f, m, nil); err != nil {
		return err
	}
	if !fresh() {
		return ErrOwner
	}
	var mu sync.Mutex
	calls, complete, closed := 0, false, false
	err := native.WithPreparedMapping(ctx, r.Fingerprint(), mapping.UIDBase, mapping.GIDBase, func(root string) error {
		mu.Lock()
		defer mu.Unlock()
		calls++
		if closed || calls != 1 || !fresh() {
			return ErrOwner
		}
		if err := populate(ctx, root, f, m, mapping); err != nil {
			return err
		}
		if !fresh() {
			return ErrOwner
		}
		complete = true
		return nil
	})
	mu.Lock()
	defer mu.Unlock()
	closed = true
	if err != nil {
		return err
	}
	if calls != 1 || !complete || !fresh() {
		return ErrStage
	}
	return ctx.Err()
}

// A new disk stays offline. Do not run board setup, block-device or module
// management, updater hooks, a DHCP server, remote access or proxy services.
// Neither an archive edit nor a guest firewall is a host isolation boundary.
const isolatedBoot = `#!/bin/sh /etc/rc.common
START=10
boot() {
    mkdir -p /tmp/lock /tmp/log /tmp/run /tmp/state /tmp/tmp /tmp/.uci /tmp/resolv.conf.d || return 1
    chmod 0700 /tmp/.uci || return 1
    chmod 1777 /tmp/lock || return 1
    [ -e /run ] || ln -s /tmp/run /run || return 1
    touch /tmp/log/wtmp /tmp/log/lastlog /tmp/resolv.conf.d/resolv.conf.auto || return 1
    ln -sf /tmp/resolv.conf.d/resolv.conf.auto /tmp/resolv.conf
}
`
const isolatedFirewall = `config defaults
    option input 'REJECT'
    option output 'ACCEPT'
    option forward 'REJECT'
    option auto_includes '0'

config zone
    option name 'lan'
    list network 'lan'
    option input 'REJECT'
    option output 'ACCEPT'
    option forward 'REJECT'
`
const isolatedSystem = "config system\n    option hostname 'iStoreOS'\n    option timezone 'UTC'\n    option log_size '64'\n"
const isolatedInittab = "::sysinit:/etc/init.d/rcS S boot\n::shutdown:/etc/init.d/rcS K shutdown\n"

func autoOmit(name string, typ byte) bool {
	if typ == tar.TypeDir {
		return false
	}
	switch name {
	case "etc/rc.d/S10boot", "etc/rc.d/S12log", "etc/rc.d/S12rpcd", "etc/rc.d/S19firewall", "etc/rc.d/S20network", "etc/rc.d/K89log", "etc/rc.d/K90network",
		"etc/hotplug.d/iface/00-netstate", "etc/hotplug.d/iface/20-firewall", "lib/preinit/00_preinit.conf":
		return false
	}
	for _, prefix := range []string{"etc/rc.d/", "etc/uci-defaults/", "etc/hotplug.d/", "etc/board.d/", "etc/rc.button/", "etc/modules.d/", "etc/modules-boot.d/", "etc/modules-pending.d/", "lib/preinit/"} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

func fileMember(mode int64, b string) lxcseed.Member {
	h := sha256.Sum256([]byte(b))
	return lxcseed.Member{Kind: "file", Mode: uint32(mode), Size: len(b), SHA256: hex.EncodeToString(h[:])}
}

func deriveIStore(ctx context.Context, r lxcseed.Request, p lxcseed.Layout, review lxcseed.IStoreReview, src io.Reader, dst io.Writer) (lxcseed.Recipe, error) {
	var none lxcseed.Recipe
	want, err := review.Major.Layout()
	if err != nil || want != p || src == nil || dst == nil {
		return none, ErrOwner
	}
	network, dhcp, err := guest.InitialLAN(r.Network)
	if err != nil {
		return none, err
	}
	n := r.Network
	out := lxcseed.Recipe{Schema: lxcseed.IStoreSchema, Artifact: p.Image.ID, SourceSHA256: p.Image.SHA256, TarSHA256: p.TarSHA256, CompressedBytes: int(p.Image.Size), TarBytes: int(p.TarBytes), ModifiedUnix: p.ModifiedUnix,
		UIDBase: r.UIDBase, GIDBase: r.GIDBase, MAC: n.MAC, AddressMode: n.AddressMode, Address: n.Address, Gateway: n.Gateway, IStore: review}
	copy(out.DNS[:], n.DNS)
	out.Original.SHA256 = p.TarSHA256
	hash := sha256.New()
	removed := sha256.New()
	logChange := json.NewEncoder(removed)
	// Limit the largest possible output independently of firmware metadata.
	writer := &sink{ctx, io.MultiWriter(hash, dst), 1 << 30}
	tw := tar.NewWriter(writer)
	var tree inventory
	write := func(h *tar.Header, data io.Reader) error {
		if tree.observe(h) != nil || tw.WriteHeader(h) != nil {
			return ErrTree
		}
		if _, e := io.CopyN(tw, reader{ctx, data}, h.Size); e != nil {
			return fail(ctx, ErrTree)
		}
		switch h.Typeflag {
		case tar.TypeReg:
			out.Derived.Files++
			out.Derived.FileBytes += int(h.Size)
		case tar.TypeDir:
			out.Derived.Directories++
		case tar.TypeSymlink:
			out.Derived.Links++
		default:
			return ErrTree
		}
		return nil
	}
	addFile := func(name string, mode int64, b string) error {
		return write(entry(name, tar.TypeReg, int64(len(b)), mode, 0, 0, time.Unix(p.ModifiedUnix, 0), ""), strings.NewReader(b))
	}
	setuids := map[string]bool{}
	for _, bin := range strings.Fields("chage chfn chsh expiry gpasswd newgidmap newgrp newuidmap passwd su") {
		setuids["usr/bin/"+bin] = true
	}
	absent := lxcseed.Member{Kind: "absent"}
	console, addedNetwork, addedSystem := false, false, false
	var changes int
	// The complete stream is authenticated by lxcseed before parsing, and
	// rehashed on the exact transform pass before accepting this result.
	q := &quotaReader{r: reader{ctx, src}}
	tr := tar.NewReader(q)
	count := 0
	for {
		q.left = 32 << 10
		raw, e := tr.Next()
		if e == io.EOF {
			break
		}
		if e != nil || count >= p.Entries || raw.Uid != 0 || raw.Gid != 0 || raw.Size < 0 || raw.Size > 100<<20 || raw.ModTime.Unix() != p.ModifiedUnix || raw.ModTime.Nanosecond() != 0 {
			return none, fail(ctx, ErrTree)
		}
		count++
		q.left = raw.Size
		name := strings.TrimSuffix(strings.TrimPrefix(raw.Name, "./"), "/")
		if raw.Name == "./" {
			name = "."
		}
		if !validName(name) {
			return none, ErrTree
		}
		h := entry(name, raw.Typeflag, raw.Size, raw.Mode, raw.Uid, raw.Gid, raw.ModTime, raw.Linkname)
		switch h.Typeflag {
		case tar.TypeChar:
			if console || name != "dev/console" || raw.Devmajor != 5 || raw.Devminor != 1 || h.Size != 0 {
				return none, ErrTree
			}
			console = true
		case tar.TypeReg:
			out.Original.Files++
			out.Original.FileBytes += int(h.Size)
		case tar.TypeDir:
			out.Original.Directories++
		case tar.TypeSymlink:
			out.Original.Links++
		default:
			return none, ErrTree
		}
		if h.Mode&06000 != 0 {
			if !setuids[name] || h.Typeflag != tar.TypeReg || h.Mode != 04755 {
				return none, ErrTree
			}
			delete(setuids, name)
			h.Mode = 0755
			out.IStore.DemotedSetuid++
		}
		if h.Typeflag == tar.TypeChar || autoOmit(name, h.Typeflag) {
			if logChange.Encode(name) != nil {
				return none, ErrTree
			}
			out.IStore.OmittedEntries++
			if _, err := io.CopyN(io.Discard, tr, h.Size); err != nil {
				return none, ErrTree
			}
			continue
		}
		if name == networkFile || name == "etc/config/system" {
			return none, ErrTree
		}
		// Insert only at the exact audited positions to preserve canonical order.
		if name == "etc/config/nfs" {
			if addedNetwork || addFile(networkFile, 0600, network) != nil {
				return none, ErrTree
			}
			addedNetwork = true
			out.Changes[0] = lxcseed.Change{Path: networkFile, Before: absent, After: fileMember(0600, network)}
		}
		if name == "etc/config/trelay" {
			if addedSystem || addFile("etc/config/system", 0600, isolatedSystem) != nil {
				return none, ErrTree
			}
			addedSystem = true
		}
		var replacement string
		var index int
		switch name {
		case dhcpFile:
			replacement, index = dhcp, 1
		case "etc/config/firewall":
			replacement, index = isolatedFirewall, 2
		case "etc/init.d/boot":
			replacement, index = isolatedBoot, 3
		case "etc/inittab":
			replacement, index = isolatedInittab, -1
		case "etc/hotplug.json", "etc/hotplug-preinit.json":
			replacement, index = "[]\n", -1
		default:
			if e := write(h, tr); e != nil {
				return none, e
			}
			continue
		}
		if h.Typeflag != tar.TypeReg || h.Size <= 0 || h.Size > 8192 {
			return none, ErrTree
		}
		b, e := io.ReadAll(io.LimitReader(tr, h.Size+1))
		if e != nil || int64(len(b)) != h.Size {
			return none, ErrTree
		}
		if index >= 0 {
			out.Changes[index] = lxcseed.Change{Path: name, Before: fileMember(h.Mode, string(b)), After: fileMember(h.Mode, replacement)}
		}
		if addFile(name, h.Mode, replacement) != nil {
			return none, ErrTree
		}
		changes++
	}
	if count != p.Entries || !console || len(setuids) != 0 || !addedNetwork || !addedSystem || changes != 6 || tree.complete(ctx) != nil || tw.Close() != nil {
		return none, fail(ctx, ErrTree)
	}
	for name, link := range map[string]string{"S10boot": "boot", "S12log": "log", "S12rpcd": "rpcd", "S19firewall": "firewall", "S20network": "network", "K89log": "log", "K90network": "network"} {
		target := "etc/init.d/" + link
		if tree.nodes["etc/rc.d/"+name].link != target || !tree.nodes[target].executable {
			return none, ErrTree
		}
	}
	if len(tree.nodes) != p.Entries-out.IStore.OmittedEntries+2 || tree.hardlinks != 0 || tree.attrs.Count != 0 || tree.bytes != int64(out.Derived.FileBytes) {
		return none, ErrTree
	}
	out.IStore.OmittedSHA256 = hex.EncodeToString(removed.Sum(nil))
	out.IStore.CanonicalTarBytes = (1 << 30) - writer.left
	out.Derived.SHA256 = hex.EncodeToString(hash.Sum(nil))
	if out.Fingerprint() == "" {
		return none, ErrTree
	}
	return out, ctx.Err()
}
