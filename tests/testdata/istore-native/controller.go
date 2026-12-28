package lxclocal

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	ng "fnos-router/internal/guest"
	"fnos-router/internal/lxcseed"
)

// Actual files belong to the lab account. Only the mock host sees shifted
// user IDs, supplies a receiver and simulates the call to lxc-create.
type labNative struct {
	c     *Client
	token [32]byte
	t     *testing.T
}

func (n labNative) WithPreparedMapping(ctx context.Context, d string, u, g uint32, pop func(string) error) error {
	if u != uint32(os.Geteuid()) || g != uint32(os.Getegid()) {
		return ErrInvalid
	}
	start := time.Now()
	defer func() { n.t.Logf("mapping and seal took %v", time.Since(start)) }()
	return n.c.WithReviewedMapping(ctx, d, shifted.UIDBase, shifted.GIDBase, n.token, func(root string) error {
		begin := time.Now()
		defer func() { n.t.Logf("staging and readback took %v", time.Since(begin)) }()
		return pop(root)
	})
}

// The external test wires in the portable writer. Importing lxcportable
// here would pull lxclocal back in through the OpenClash operator.
func RunIStoreNativeLab(t *testing.T, write func(context.Context, lxcseed.Request, lxcseed.Layout, lxcseed.IStoreReview, io.Reader, string, lxcseed.Native) (lxcseed.Recipe, error)) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Fatal("root forbidden")
	}
	for _, v := range []lxcseed.IStore{24, 25} {
		t.Run(fmt.Sprint(v), func(t *testing.T) {
			c, h, op := fixture(t)
			ctx := t.Context()
			token, e := c.Receiver(ctx, shifted.UIDBase, shifted.GIDBase)
			must(t, e)
			p, e := v.Layout()
			must(t, e)
			raw, e := os.OpenFile(os.Getenv(fmt.Sprintf("ISTOREOS_%d_RAW_TAR", v)), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
			must(t, e)
			defer raw.Close()
			info, e := raw.Stat()
			must(t, e)
			if !info.Mode().IsRegular() || info.Size() != p.TarBytes {
				t.Fatal("unexpected lab file")
			}
			sum := sha256.New()
			n, e := io.Copy(sum, io.LimitReader(raw, p.TarBytes+1))
			must(t, e)
			if n != p.TarBytes || hex.EncodeToString(sum.Sum(nil)) != p.TarSHA256 {
				t.Fatal("bad lab fixture")
			}
			req := lxcseed.Request{UIDBase: shifted.UIDBase, GIDBase: shifted.GIDBase, Network: ng.Network{MAC: "02:ab:cd:10:20:30", AddressMode: "dhcp"}}
			review := lxcseed.IStoreReview{Major: v, SourceKeySHA256: strings.Repeat("a", 64), BuildKeySHA256: strings.Repeat("b", 64), PolicySHA256: strings.Repeat("c", 64)}
			r, e := write(ctx, req, p, review, io.NewSectionReader(raw, 0, n), t.TempDir(), labNative{c, token, t})
			must(t, e)
			want := "9fb81e252fc53a3cf80d7d3e1fc1486dc05054035aea13be57e3c76e776bc59f"
			if v == 25 {
				want = "e2f0b89c26ee053cb0b606b7231976f662cb25188fd963960d802ec08b1e826c"
			}
			if r.Derived.SHA256 != want {
				t.Fatal("unexpected DHCP client disk")
			}
			op.RootfsSHA256 = r.Fingerprint()
			receipt, e := c.CheckPrepared(ctx, op.RootfsSHA256, shifted.UIDBase, shifted.GIDBase)
			must(t, e)
			if receipt.Receiver != token || receipt.Identity == [32]byte{} || len(h.calls) != 0 {
				t.Fatal("wrong handoff")
			}
			if st := run(t, c, op); st.State != "stopped" {
				t.Fatal("register failed")
			}
			if len(h.writes()) != 1 || h.writes()[0] != "create" {
				t.Fatal("unexpected action")
			}
			t.Logf("verified simulated disk enrollment: %d %d %s", v, r.Derived.FileBytes, r.Derived.SHA256)
		})
	}
}
