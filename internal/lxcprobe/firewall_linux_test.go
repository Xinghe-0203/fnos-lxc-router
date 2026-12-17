package lxcprobe

import (
	"context"
	"encoding/json"
	"io/fs"
	"strings"
	"testing"
	"testing/fstest"
)

const activeFixture = `CONFIG_VETH=y
CONFIG_NF_TABLES=y
CONFIG_NFT_TPROXY=m
CONFIG_NFT_SOCKET=m
CONFIG_NF_TABLES_INET=y
CONFIG_IP_MULTIPLE_TABLES=y
CONFIG_NF_CONNTRACK=y
CONFIG_NFT_CT=y
CONFIG_NF_NAT=y
CONFIG_NFT_NAT=y
CONFIG_NFT_REDIR=y
CONFIG_NFT_FIB_INET=y
`

func TestFirewall4FPKRequiresAllEvidence(t *testing.T) {
	for _, req := range []struct{ id, symbol string }{
		{"nf_tables_inet", "NF_TABLES_INET"}, {"ip_multiple_tables", "IP_MULTIPLE_TABLES"},
		{"nf_conntrack", "NF_CONNTRACK"}, {"nft_ct", "NFT_CT"},
		{"nf_nat", "NF_NAT"}, {"nft_chain_nat", "NFT_NAT"},
		{"nft_redir", "NFT_REDIR"}, {"nft_fib_inet", "NFT_FIB_INET"},
	} {
		t.Run(req.id, func(t *testing.T) {
			s, f := fixture(t)
			reader := s.forFPK()
			r := reader.Preflight(t.Context())
			check(t, r, req.id, available)
			if !r.Ready {
				t.Fatal(r)
			}
			key := "CONFIG_" + req.symbol
			for _, tc := range []struct{ replacement, want string }{
				{"# " + key + " is not set", missing},
				{key + "_OTHER=y", unknown},
				{key + "=y\n# " + key + " is not set", unknown},
				{key + "=y\n" + key + "=y", unknown},
				{key + "=m", unknown},
				{key + "=private-data", unknown},
				{key + "=off", unknown},
			} {
				f["proc/config.gz"] = gz(strings.Replace(activeFixture, key+"=y", tc.replacement, 1))
				report := reader.Preflight(t.Context())
				check(t, report, req.id, tc.want)
				if report.Ready {
					t.Fatalf("unexpected ready: %v", tc)
				}
				raw, err := json.Marshal(report)
				if err != nil || strings.Contains(string(raw), "private-data") {
					t.Fatal("disclosed config")
				}
			}
		})
	}
}

func TestFirewall4ExactModuleAndConfig(t *testing.T) {
	for _, tc := range []struct{ mod, phase, want string }{
		{"nft_chain_nat", "Live", available},
		{"nft_chain_nat", "Loading", unknown},
		{"nft_nat", "Live", unknown},
		{"nft_chain_nat_extra", "Live", unknown},
	} {
		s, f := fixture(t)
		f["proc/config.gz"] = gz(strings.Replace(activeFixture, "CONFIG_NFT_NAT=y", "CONFIG_NFT_NAT=m", 1))
		f["proc/modules"].Data = append(f["proc/modules"].Data, []byte(tc.mod+" 2000 0 - "+tc.phase+" 0x123\n")...)
		r := s.forFPK().Preflight(t.Context())
		check(t, r, "nft_chain_nat", tc.want)
		if r.Ready != (tc.want == available) {
			t.Fatal(tc, r)
		}
	}
	s, f := fixture(t)
	f["proc/config.gz"] = gz(strings.Replace(activeFixture, "CONFIG_NFT_CT=y", "CONFIG_NFT_CT=m", 1))
	f["sys/module/nft_ct"] = &fstest.MapFile{Mode: fs.ModeDir}
	f["sys/module/nft_ct/initstate"] = &fstest.MapFile{Data: []byte("live\n")}
	check(t, s.forFPK().Preflight(t.Context()), "nft_ct", available)
	delete(f, "sys/module/nft_ct/initstate")
	check(t, s.forFPK().Preflight(t.Context()), "nft_ct", unknown)
}

func TestFirewall4AmbiguousModuleRows(t *testing.T) {
	for _, rows := range []string{
		"nft_ct 2000 0 - Live\n",
		"nft_ct 2000 0 - Live 0x1\nnft_ct 2000 0 - Unloading 0x1\n",
		"nft_ct 2000 0 - Live 0x1\nnft_ct 2000 0 - Live 0x1\n",
	} {
		s, f := fixture(t)
		f["proc/config.gz"] = gz(strings.Replace(activeFixture, "CONFIG_NFT_CT=y", "CONFIG_NFT_CT=m", 1))
		f["proc/modules"].Data = append(f["proc/modules"].Data, []byte(rows)...)
		r := s.forFPK().Preflight(t.Context())
		check(t, r, "nft_ct", unknown)
		if r.Ready {
			t.Fatal("ambiguous module state")
		}
	}
}

func TestFirewall4ConfigIsNotInferredFromDiskOrModules(t *testing.T) {
	s, f := fixture(t)
	f["boot/config-6.12.1-test"] = &fstest.MapFile{Data: []byte(activeFixture)}
	f["lib/modules/6.12.1-test/modules.builtin"] = &fstest.MapFile{Data: []byte("kernel/net/netfilter/nft_redir.ko\n")}
	for _, id := range []string{"nf_tables_inet", "ip_multiple_tables", "nft_redir"} {
		f["proc/modules"].Data = append(f["proc/modules"].Data, []byte(id+" 2000 0 - Live 0x123\n")...)
	}
	delete(f, "proc/config.gz")
	r := s.forFPK().Preflight(t.Context())
	for _, id := range []string{"nf_tables_inet", "ip_multiple_tables", "nft_redir"} {
		check(t, r, id, unknown)
	}
	f["proc/config.gz"] = gz(strings.ReplaceAll(strings.ReplaceAll(activeFixture, "CONFIG_NF_TABLES_INET=y", "CONFIG_NF_TABLES_INET=m"), "CONFIG_IP_MULTIPLE_TABLES=y", "CONFIG_IP_MULTIPLE_TABLES=m"))
	r = s.forFPK().Preflight(t.Context())
	check(t, r, "nf_tables_inet", unknown)
	check(t, r, "ip_multiple_tables", unknown)
	if r.Ready {
		t.Fatal("bool accepted as kernel module")
	}
}

func TestFirewall4FPKPlanRepeatsPrerequisites(t *testing.T) {
	s, f := networkFixture(t)
	s.incus = func(context.Context) error { t.Fatal("unexpected daemon query"); return nil }
	reader := s.forFPK()
	if !reader.Preflight(t.Context()).Ready {
		t.Fatal("fixture should be complete")
	}
	// Prevent the preview from looking up a real user in this test.
	delete(f, "usr/bin/lxc-start")
	f["proc/config.gz"] = gz(strings.Replace(activeFixture, "CONFIG_NFT_REDIR=y", "# CONFIG_NFT_REDIR is not set", 1))
	plan, err := reader.PreviewNetwork(t.Context(), "lan0", candidate())
	if err != nil || !strings.Contains(strings.Join(plan.Warnings, " "), "nft_redir") {
		t.Fatal(plan, err)
	}
}

func TestFirewall4OptionalDiagnostics(t *testing.T) {
	for _, d := range []struct{ id, symbol string }{
		{"inet_diag", "CONFIG_INET_DIAG"}, {"tcp_diag", "CONFIG_INET_TCP_DIAG"},
		{"udp_diag", "CONFIG_INET_UDP_DIAG"}, {"raw_diag", "CONFIG_INET_RAW_DIAG"},
	} {
		t.Run(d.id, func(t *testing.T) {
			for _, tc := range []struct{ config, row, want string }{
				{d.symbol + "=y", "", available},
				{d.symbol + "=m", d.id + " 2000 0 - Live 0x123\n", available},
				{d.symbol + "=m", d.id + " 2000 0 - Loading 0x123\n", unknown},
				{d.symbol + "=m", d.id + "_extra 2000 0 - Live 0x123\n", unknown},
				{d.symbol + "=m", "", unknown},
				{"", d.id + " 2000 0 - Live 0x123\n", unknown},
				{d.symbol + "_DESTROY=y", "", unknown},
				{"# " + d.symbol + " is not set", "", missing},
				{d.symbol + "=y\n# " + d.symbol + " is not set", "", unknown},
			} {
				s, f := fixture(t)
				f["proc/config.gz"] = gz(activeFixture + tc.config + "\n")
				f["proc/modules"].Data = append(f["proc/modules"].Data, []byte(tc.row)...)
				r := s.forFPK().Preflight(t.Context())
				check(t, r, d.id, tc.want)
				if !r.Ready {
					t.Fatalf("optional diagnostics changed readiness: %v", tc)
				}
				for _, c := range r.Checks {
					if c.ID == d.id && (!c.Optional || c.OK != (c.Status == available)) {
						t.Fatal(c)
					}
				}
			}
		})
	}
}
