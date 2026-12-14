package lxcreview

import (
	"strings"
	"testing"
)

const managerStatus = "Name:\trouter-manager\nUid:\t901 901 901 901\nGid:\t802 802 802 802\nGroups:\t802 803\n" +
	"CapPrm:\t0000000000000000\nCapEff:\t0000000000000000\nCapAmb:\t0000000000000000\n"

func TestFullPackageIdentityRequiredForHandoff(t *testing.T) {
	if PackageAccount(managerStatus, 901, 802) != ReviewAccount ||
		PackageAccount(strings.Replace(managerStatus, "802 803", "", 1), 901, 802) != ReviewAccount {
		t.Fatal("normal unprivileged account rejected")
	}
	if PackageAccount(strings.Replace(managerStatus, "CapAmb:\t0000000000000000\n", "", 1), 901, 802) != DisplayOnly {
		t.Fatal("missing ambient-capability evidence must disable review")
	}
	for _, invalid := range []string{
		"", managerStatus + "Uid:\t901 901 901 901\n", managerStatus + "Groups:\n",
		strings.Replace(managerStatus, "901 901 901 901", "901 901 0 901", 1),
		strings.Replace(managerStatus, "802 802 802 802", "802 802 802 0", 1),
		strings.Replace(managerStatus, "802 803", "802 0", 1),
		strings.Replace(managerStatus, "802 803", "802 bad", 1),
		strings.Replace(managerStatus, "Groups:", "Unknown:", 1),
		strings.Replace(managerStatus, "CapPrm:", "Unknown:", 1),
		strings.Replace(managerStatus, "CapEff:", "Unknown:", 1),
		strings.Replace(managerStatus, "CapAmb:\t0000000000000000", "CapAmb:\t", 1),
	} {
		if PackageAccount(invalid, 901, 802) != UnsafeAccount {
			t.Fatal("unverified package credential permitted")
		}
	}
	for _, key := range []string{"CapPrm", "CapEff", "CapAmb"} {
		for _, s := range []string{managerStatus + key + ":\t0000000000000000\n",
			strings.Replace(managerStatus, key+":\t0", key+":\t1", 1)} {
			if PackageAccount(s, 901, 802) != UnsafeAccount {
				t.Fatalf("ambiguous or nonzero %s", key)
			}
		}
	}
	for _, pair := range [][2]uint32{{0, 802}, {901, 0}, {902, 802}, {901, 803}} {
		if PackageAccount(managerStatus, pair[0], pair[1]) != UnsafeAccount {
			t.Fatal("manager identity mismatch")
		}
	}
}

func TestLocalRootHasNoSwitchedIdentityOrAmbientCapabilities(t *testing.T) {
	const root = "Uid:\t0 0 0 0\nGid:\t0 0 0 0\nCapAmb:\t0000000000000000\n"
	if !RootAccount(root) || PackageAccount(root, 0, 0) != UnsafeAccount {
		t.Fatal("root must be limited to the local role")
	}
	for _, status := range []string{"", managerStatus, strings.Replace(root, "Uid:\t0 0 0 0", "Uid:\t0 0 1 0", 1),
		strings.Replace(root, "Gid:\t0 0 0 0", "Gid:\t0 0 0 1", 1),
		strings.Replace(root, "CapAmb:", "Unknown:", 1), strings.Replace(root, "CapAmb:\t0", "CapAmb:\t1", 1),
		root + "Uid:\t0 0 0 0\n"} {
		if RootAccount(status) {
			t.Fatal("indeterminate root identity")
		}
	}
}
