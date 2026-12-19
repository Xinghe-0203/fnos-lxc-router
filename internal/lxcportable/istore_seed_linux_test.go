package lxcportable

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"fnos-router/internal/guest"
	"fnos-router/internal/lxcseed"
)

func TestIStoreSeedRawLayout(t *testing.T) {
	for _, item := range []struct {
		v  lxcseed.IStore
		id string
	}{{24, "24"}, {25, "25"}} {
		t.Run(item.id, func(t *testing.T) {
			src := os.Getenv("ISTOREOS_" + item.id + "_RAW_TAR")
			if src == "" {
				t.Skip("no fixed raw image fixture supplied")
			}
			if os.Geteuid() == 0 {
				t.Fatal("use a non-root account")
			}
			p, err := item.v.Layout()
			must(t, err)
			raw, err := os.OpenFile(src, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
			must(t, err)
			defer raw.Close()
			info, err := raw.Stat()
			must(t, err)
			if !info.Mode().IsRegular() || info.Size() != p.TarBytes {
				t.Fatal("unexpected lab file")
			}
			h := sha256.New()
			n, err := io.Copy(h, io.LimitReader(raw, p.TarBytes+1))
			must(t, err)
			if n != p.TarBytes || hex.EncodeToString(h.Sum(nil)) != p.TarSHA256 {
				t.Fatal("unreviewed sample")
			}
			req := lxcseed.Request{UIDBase: 131072, GIDBase: 262144, Network: guest.Network{MAC: "02:ab:cd:10:20:30", AddressMode: "static", Address: "192.168.50.2/24", Gateway: "192.168.50.1", DNS: []string{"192.168.50.1", "1.1.1.1"}}}
			review := lxcseed.IStoreReview{Major: item.v, SourceKeySHA256: strings.Repeat("a", 64), BuildKeySHA256: strings.Repeat("b", 64), PolicySHA256: strings.Repeat("c", 64)}
			x := fixture(t)
			f, e := x.store.spool()
			must(t, e)
			defer f.Close()
			r, e := deriveIStore(t.Context(), req, p, review, io.NewSectionReader(raw, 0, p.TarBytes), f)
			must(t, e)
			t.Logf("derived=%+v review=%+v recipe=%s", r.Derived, r.IStore, r.Fingerprint())
			want := "97f0fe2911797b611b0ccdfe87cb08b7473532296ab13ba6afb8ed1f23f22500"
			if item.v == 25 {
				want = "06c98e92b86dd11936c5afb5f07de961a17ee95cc19622f1cc74fadd9a0a5736"
			}
			if r.Derived.SHA256 != want || r.Fingerprint() == "" || r.Changes[0].Before.Kind != "absent" || r.Changes[1].Path != "etc/config/dhcp" || r.Changes[2].Path != "etc/config/firewall" || r.Changes[3].Path != "etc/init.d/boot" {
				t.Fatal("incomplete recipe")
			}
			if e := publishIStore(t.Context(), x.dst, r, f, x.mapping, func() bool { return false }); e == nil || x.dst.calls != 0 {
				t.Fatal("stale source reached guest")
			}
			must(t, publishIStore(t.Context(), x.dst, r, f, x.mapping, func() bool { return true }))
			root := filepath.Join(x.dst.private, r.Fingerprint(), "rootfs")
			network, dhcp, e := guest.InitialLAN(req.Network)
			must(t, e)
			for name, want := range map[string]string{networkFile: network, dhcpFile: dhcp, "etc/config/firewall": isolatedFirewall, "etc/config/system": isolatedSystem, "etc/inittab": isolatedInittab, "etc/init.d/boot": isolatedBoot, "etc/hotplug.json": "[]\n", "etc/hotplug-preinit.json": "[]\n"} {
				got, e := os.ReadFile(filepath.Join(root, name))
				must(t, e)
				if string(got) != want {
					t.Fatalf("changed %s", name)
				}
			}
			for _, name := range []string{"dev/console", "etc/rc.d/S19dnsmasq", "etc/rc.d/S35odhcpd", "etc/rc.d/S11fstab", "etc/rc.d/S99dockerd", "etc/rc.d/S99linkease", "etc/rc.d/S92quickstart", "etc/rc.d/S50uhttpd", "etc/rc.d/S19dropbear", "etc/uci-defaults/linkease", "etc/hotplug.d/iface/21-startdhns", "lib/preinit/80_mount_root"} {
				if _, e := os.Lstat(filepath.Join(root, name)); !os.IsNotExist(e) {
					t.Fatalf("not isolated: %s", name)
				}
			}
			for name, want := range map[string]int{"etc/rc.d": 7, "etc/modules.d": 0, "etc/modules-boot.d": 0, "etc/uci-defaults": 0, "lib/preinit": 1, "etc/hotplug.d/iface": 2} {
				items, e := os.ReadDir(filepath.Join(root, name))
				must(t, e)
				if len(items) != want {
					t.Fatalf("%s: got %d", name, len(items))
				}
			}
			db, digest := "usr/lib/opkg/status", "47005cabd7257f588cae42be98d93de0666d529994fdcf71d10e6d1726988379"
			if item.v == 25 {
				db, digest = "lib/apk/db/installed", "c0a892ad3928a8a8895bbece2fcd1e36039d31c3f256d2d31b07abcea8b7401c"
			}
			data, e := os.ReadFile(filepath.Join(root, db))
			must(t, e)
			sum := sha256.Sum256(data)
			if hex.EncodeToString(sum[:]) != digest {
				t.Fatal("guest package records changed")
			}
			if _, e := os.Lstat(filepath.Join(root, "etc/config/istore")); e != nil {
				t.Fatal("iStore data missing")
			}
			if e := publishIStore(t.Context(), x.dst, r, f, x.mapping, func() bool { return true }); e == nil {
				t.Fatal("overwrote existing disk")
			}
		})
	}
}

func TestIStoreRejectBeforePublication(t *testing.T) {
	ctx := context.Background()
	x := fixture(t)
	for _, v := range []lxcseed.IStore{0, 24, 25, 26} {
		tool := IStoreSeed{Major: v}
		req := lxcseed.Request{UIDBase: 131072, GIDBase: 262144, Network: guest.Network{MAC: "02:ab:cd:10:20:30", AddressMode: "dhcp"}}
		if os.Geteuid() != 0 {
			if _, e := tool.Inspect(ctx, req); e == nil {
				t.Fatal("non-admin read")
			}
			if _, e := tool.Prepare(ctx, x.dst, req, strings.Repeat("a", 64)); e == nil || x.dst.calls != 0 {
				t.Fatal("non-admin write")
			}
		}
		if _, e := tool.Prepare(ctx, x.dst, req, ""); e == nil || x.dst.calls != 0 {
			t.Fatal("missing approval")
		}
	}
}
