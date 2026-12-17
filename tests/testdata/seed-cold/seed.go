package lxcseed

import (
	"os"
	"path/filepath"
	"testing"
)

// Only in the optional test overlay. Do not publish an unprivileged seed API.
func TestSignedSeedHandoff(t *testing.T) {
	loc := sandbox(t)
	must(t, os.WriteFile(seedPath(loc), fixture(t), 0400))
	for _, mode := range []string{"dhcp", "static"} {
		req := testRequest()
		if mode == "static" {
			req.Network.AddressMode = mode
			req.Network.Address = "192.168.50.2/24"
			req.Network.Gateway = "192.168.50.1"
			req.Network.DNS = []string{"192.168.50.1", "1.1.1.1"}
		}
		p, e := loc.inspect(t.Context(), req)
		must(t, e)
		root := scratch(t, loc)
		must(t, loc.materialize(t.Context(), root, p.tree, loc.admin))
		dir := filepath.Join(os.Getenv("TMPDIR"), mode)
		must(t, os.Mkdir(dir, 0700))
		must(t, os.Rename(root, filepath.Join(dir, "rootfs")))
	}
}
