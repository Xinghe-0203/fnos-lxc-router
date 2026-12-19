package main

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"fnos-router/internal/lxcseed"
)

func simulateIStore(t *testing.T, v lxcseed.IStore, fault string) (*simulated, command) {
	t.Helper()
	s, c := newSim(t, fault)
	p, e := v.Layout()
	if e != nil {
		t.Fatal(e)
	}
	c.major = v
	r := &s.recipe
	r.Schema = lxcseed.IStoreSchema
	r.SourceSHA256, r.Artifact, r.TarSHA256 = p.Image.SHA256, p.Image.ID, p.TarSHA256
	r.CompressedBytes, r.TarBytes, r.ModifiedUnix = int(p.Image.Size), int(p.TarBytes), p.ModifiedUnix
	r.IStore = lxcseed.IStoreReview{Major: v, SourceKeySHA256: strings.Repeat("b", 64), BuildKeySHA256: strings.Repeat("c", 64), PolicySHA256: strings.Repeat("d", 64), OmittedEntries: p.OmittedEntries, OmittedSHA256: p.OmittedSHA256, DemotedSetuid: 10, CanonicalTarBytes: 1024}
	return s, c
}

func TestIStoreForeground(t *testing.T) {
	for _, v := range []lxcseed.IStore{24, 25} {
		for _, verb := range []string{"inspect", "prepare", "verify"} {
			arg := fmt.Sprintf("%s-istore%d", verb, v)
			t.Run(arg, func(t *testing.T) {
				args := []string{arg}
				if !known(args) || os.Geteuid() != 0 && execute(args) != denied {
					t.Fatal("bad verb or unprivileged access")
				}
				s, c := simulateIStore(t, v, "")
				if e := c.run(t.Context(), args); e != nil {
					t.Fatal(e)
				}
				if !strings.Contains(s.log.String(), "独立登记的来源与构建签名") || !strings.Contains(s.log.String(), s.recipe.Fingerprint()) || strings.Contains(s.log.String(), "新装 OpenWrt") {
					t.Fatal("incorrect product disclosure")
				}
				writes, checks := 0, 1
				if verb == "prepare" {
					writes = 1
					if !strings.Contains(s.log.String(), "完整隔离策略") {
						t.Fatal("missing review")
					}
				}
				if verb == "inspect" {
					checks = 0
				}
				if s.asked != writes || s.attempted != writes || s.leased != writes || s.written != writes || s.checked != checks {
					t.Fatal("wrong transaction")
				}
				for _, profile := range []lxcseed.IStore{0, 49 - v} {
					c.major = profile
					if c.run(t.Context(), args) != denied {
						t.Fatal("cross profile")
					}
				}
			})
		}
	}
	for _, a := range []string{"inspect-", "prepare-istore", "prepare-istore25-yes", "verify-istore26", "verify--istore25", "inspect-istore24/../istore25", "start-istore25", "create-istore24", "prepare-istore24\n"} {
		if known([]string{a}) {
			t.Fatal("unexpected action")
		}
	}
}

func TestIStoreNeverConfirmsWrongSource(t *testing.T) {
	for _, kind := range strings.Fields("seed manifest raw-pin missing-source-key same-key missing-policy missing-removal diff-count wrong-archive wrong-profile wrong-size late-dispatch before-lease receiver-drift wrong-digest raw-approval lease-expired stale-request stale-input") {
		t.Run(kind, func(t *testing.T) {
			s, c := simulateIStore(t, 24, kind)
			switch kind {
			case "missing-source-key":
				s.recipe.IStore.SourceKeySHA256 = ""
			case "same-key":
				s.recipe.IStore.SourceKeySHA256 = s.recipe.IStore.BuildKeySHA256
			case "missing-policy":
				s.recipe.IStore.PolicySHA256 = ""
			case "missing-removal":
				s.recipe.IStore.OmittedSHA256 = ""
			case "diff-count":
				s.recipe.IStore.OmittedEntries--
			case "wrong-archive":
				s.recipe.TarSHA256 = lxcseed.SourceSHA256
			case "wrong-profile":
				s.recipe.IStore.Major = 25
			case "wrong-size":
				s.recipe.CompressedBytes--
			}
			if e := c.run(t.Context(), []string{"prepare-istore24"}); e != denied || s.written != 0 || s.checked != 0 {
				t.Fatal("unverified source reached guest")
			}
		})
	}
}
