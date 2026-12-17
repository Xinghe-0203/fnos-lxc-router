package lxcportable

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// Source and destination leases and keys are synthetic, file trees are real.
func TestSignedSeedHandoff(t *testing.T) {
	for _, mode := range []string{"dhcp", "static"} {
		x := fixture(t)
		source := filepath.Join(os.Getenv("TMPDIR"), mode, "rootfs")
		x.src.root = source
		original, wire := x.export(t)
		m, e := x.store.Verify(t.Context(), bytes.NewReader(wire), x.pub)
		must(t, e)
		if original != m || m.Entries != 1088 {
			t.Fatal("wrong manifest", mode)
		}
		must(t, x.restore(t, m, wire))
		restored := filepath.Join(x.dst.private, m.SHA256, "rootfs")
		for _, p := range []string{"etc/rc.d/S98sysntpd", "etc/rc.d/S35odhcpd"} {
			if _, err := os.Lstat(filepath.Join(restored, p)); !os.IsNotExist(err) {
				t.Fatal("wrong startup state", mode, p)
			}
		}
		for _, root := range []string{restored, source} {
			x.src.root = root
			again, b := x.export(t)
			if m != again || !bytes.Equal(wire, b) {
				t.Fatal("round trip changed", mode)
			}
		}
		t.Logf("%s: %d member tar SHA-256 %s", mode, m.Entries, m.SHA256)
	}
}
