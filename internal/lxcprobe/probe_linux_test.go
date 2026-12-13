package lxcprobe

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
)

func gz(text string) *fstest.MapFile {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	_, _ = w.Write([]byte(text))
	_ = w.Close()
	return &fstest.MapFile{Data: b.Bytes()}
}
func fixture(t *testing.T) (source, fstest.MapFS) {
	t.Helper()
	files := fstest.MapFS{
		"proc/sys/kernel/osrelease":        {Data: []byte("6.12.1-test\n")},
		"proc/self/ns/user":                {},
		"proc/self/ns/net":                 {},
		"proc/config.gz":                   gz("CONFIG_VETH=y\nCONFIG_NF_TABLES=y\nCONFIG_NFT_TPROXY=m\nCONFIG_NFT_SOCKET=m\n"),
		"proc/modules":                     {Data: []byte("nft_tproxy 1000 0 - Live 0x0000000000\n")},
		"sys/module/nft_socket":            {Mode: fs.ModeDir},
		"sys/module/nft_socket/initstate":  {Data: []byte("live\n")},
		"sys/fs/cgroup/cgroup.controllers": {Data: []byte("cpu memory pids io\n")},
		"sys/class/net/lan0":               {Mode: fs.ModeDir},
		"sys/class/net/ovs-1":              {Mode: fs.ModeDir},
		"sys/class/net/br-local/bridge":    {Mode: fs.ModeDir},
		"dev/net/tun":                      {Mode: fs.ModeCharDevice | fs.ModeDevice},
	}
	for _, name := range []string{"lxc-start", "lxc-stop", "lxc-info", "lxc-attach", "ovs-vsctl"} {
		files["usr/bin/"+name] = &fstest.MapFile{Mode: 0755}
	}
	return source{root: files, incus: func(context.Context) error { return fs.ErrNotExist }, listOVS: func(ctx context.Context, path string) (string, error) {
		if path != "/usr/bin/ovs-vsctl" {
			t.Fatal("unexpected executable:", path)
		}
		return "ovs-1\nlan0\nlan0\nbr-local\n--other\nnot-visible\n../../etc\nlo\n", nil
	}, isTun: func(st fs.FileInfo) bool { return st.Mode()&fs.ModeCharDevice != 0 }}, files
}
func check(t *testing.T, r Report, id, state string) {
	t.Helper()
	for _, c := range r.Checks {
		if c.ID == id {
			if c.Status != state || c.OK != (state == available) {
				t.Fatalf("%s: want %s, got %+v", id, state, c)
			}
			return
		}
	}
	t.Fatal("missing check", id)
}

func TestPositiveReadOnlyEvidence(t *testing.T) {
	s, _ := fixture(t)
	r := s.probe(context.Background())
	if !r.Ready || r.Kernel != "6.12.1-test" || !slices.Equal(r.Bridges, []string{"lan0", "ovs-1"}) {
		t.Fatal(r)
	}
	for _, id := range []string{"lxc-start", "lxc-stop", "lxc-info", "lxc-attach", "netns", "cgroup2", "ovs", "tun", "veth", "nf_tables", "nft_tproxy", "nft_socket"} {
		check(t, r, id, available)
	}
}

func TestMissingAndInconclusiveDiffer(t *testing.T) {
	s, f := fixture(t)
	delete(f, "usr/bin/ovs-vsctl")
	delete(f, "usr/bin/lxc-start")
	delete(f, "sys/fs/cgroup/cgroup.controllers")
	delete(f, "proc/self/ns/net")
	delete(f, "proc/modules")
	delete(f, "dev/net/tun")
	delete(f, "sys/module/nft_socket")
	delete(f, "sys/module/nft_socket/initstate")
	f["proc/config.gz"] = gz("CONFIG_VETH=y\n# CONFIG_NFT_SOCKET is not set\nCONFIG_NFT_TPROXY=m\n")
	s.listOVS = func(context.Context, string) (string, error) { t.Fatal("ran missing tool"); return "", nil }
	r := s.probe(context.Background())
	if r.Ready || len(r.Bridges) != 0 {
		t.Fatal(r)
	}
	for _, id := range []string{"lxc-start", "ovs", "tun", "nft_socket"} {
		check(t, r, id, missing)
	}
	for _, id := range []string{"netns", "cgroup2", "nf_tables", "nft_tproxy"} {
		check(t, r, id, unknown)
	}
	check(t, r, "veth", available)
}

func TestDiskMetadataCannotProveActiveKernel(t *testing.T) {
	s, f := fixture(t)
	f["proc/config.gz"] = &fstest.MapFile{Data: []byte("corrupted")}
	f["boot/config-6.12.1-test"] = &fstest.MapFile{Data: []byte("CONFIG_VETH=y\nCONFIG_NFT_SOCKET=m")}
	f["lib/modules/6.12.1-test/modules.builtin"] = &fstest.MapFile{Data: []byte("kernel/net/netfilter/nf_tables.ko")}
	delete(f, "sys/module/nft_socket")
	delete(f, "sys/module/nft_socket/initstate")
	f["proc/modules"] = &fstest.MapFile{Data: []byte("nft_tproxy_extra 100 1 - Live 0x123\n")}
	f["sys/fs/cgroup/cgroup.controllers"] = &fstest.MapFile{Data: []byte("cpu io")}
	f["dev/net/tun"] = &fstest.MapFile{}
	s.listOVS = func(context.Context, string) (string, error) { return "", errors.New("raw service output") }
	r := s.probe(context.Background())
	for _, id := range []string{"ovs", "veth", "nf_tables", "nft_socket", "nft_tproxy"} {
		check(t, r, id, unknown)
	}
	check(t, r, "tun", missing)
	check(t, r, "cgroup2", missing)
	doc, _ := json.Marshal(r)
	if strings.Contains(string(doc), "raw service output") {
		t.Fatal("raw external error exposed")
	}
}

func TestOptInReadOnlyHostReport(t *testing.T) {
	if os.Getenv("LXC_PROBE_READONLY") != "1" {
		t.Skip("set LXC_PROBE_READONLY=1 for a host report")
	}
	r := Preflight(context.Background())
	b, e := json.MarshalIndent(r, "", "  ")
	if e != nil {
		t.Fatal(e)
	}
	t.Logf("Observed prerequisites (not a container launch test):\n%s", b)
}
