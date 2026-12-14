package lxcreview

import (
	"os"
	"strconv"
	"strings"
)

// Account is the minimum privilege posture established from Linux procfs.
// A missing CapAmb field on older kernels leaves an unprivileged display
// path, not a permission to participate in the root handoff.
type Account uint8

const (
	UnsafeAccount Account = iota
	DisplayOnly
	ReviewAccount
)

// These are kernel fields, not command line, environment or HTTP claims.
// Treat repeated fields as ambiguous, including an empty Groups line.
func credentials(status string) map[string][]string {
	fields := make(map[string][]string)
	for _, line := range strings.Split(status, "\n") {
		key, value, found := strings.Cut(line, ":")
		if !found {
			continue
		}
		switch key {
		case "Uid", "Gid", "Groups", "CapEff", "CapPrm", "CapAmb":
			if _, repeated := fields[key]; repeated {
				return nil
			}
			fields[key] = strings.Fields(value)
		}
	}
	return fields
}

func sameIDs(ids []string, want uint32) bool {
	s := strconv.FormatUint(uint64(want), 10)
	return len(ids) == 4 && ids[0] == s && ids[1] == s && ids[2] == s && ids[3] == s
}

func zeroCaps(values []string) bool {
	return len(values) == 1 && values[0] == "0000000000000000"
}

// PackageAccount verifies the real, effective, saved and filesystem IDs,
// supplementary groups and current privileges of the selected process.
func PackageAccount(status string, uid, gid uint32) Account {
	fields := credentials(status)
	groups, present := fields["Groups"]
	if uid == 0 || gid == 0 || uid == ^uint32(0) || gid == ^uint32(0) ||
		!sameIDs(fields["Uid"], uid) || !sameIDs(fields["Gid"], gid) || !present ||
		!zeroCaps(fields["CapPrm"]) || !zeroCaps(fields["CapEff"]) {
		return UnsafeAccount
	}
	for _, group := range groups {
		g, err := strconv.ParseUint(group, 10, 32)
		if err != nil || g == 0 || g == 1<<32-1 || strconv.FormatUint(g, 10) != group {
			return UnsafeAccount
		}
	}
	ambient, present := fields["CapAmb"]
	if !present {
		return DisplayOnly
	}
	if !zeroCaps(ambient) {
		return UnsafeAccount
	}
	return ReviewAccount
}

// SelfAccount is checked on FPK startup and again before each rendezvous.
func SelfAccount() Account {
	if os.Getuid() != os.Geteuid() || os.Getgid() != os.Getegid() {
		return UnsafeAccount
	}
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return UnsafeAccount
	}
	return PackageAccount(string(status), uint32(os.Geteuid()), uint32(os.Getegid()))
}

// RootAccount checks an already-privileged operator, not an elevation path.
// Real/effective IDs, executable provenance and host UID/GID maps are also
// verified independently by the terminal and the local controller.
func RootAccount(status string) bool {
	fields := credentials(status)
	return sameIDs(fields["Uid"], 0) && sameIDs(fields["Gid"], 0) && zeroCaps(fields["CapAmb"])
}
