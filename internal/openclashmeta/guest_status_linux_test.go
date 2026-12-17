package openclashmeta

import (
	"errors"
	"strings"
	"testing"
)

// opkg_install_by_name sets SF_USER and pkg_state_flag_to_str persists it.
// Compare the actual raw readbacks and hash; never rewrite the guest database.
func TestLXC24ExplicitStatus(t *testing.T) {
	for _, tc := range []string{"ok", "extra", "changed-baseline", "status", "repeated", "wrong-arch", "wrong-version"} {
		t.Run(tc, func(t *testing.T) {
			f := newProvisioning(t)
			original := f.initial.OpkgStatus
			added := strings.TrimPrefix(f.applied.OpkgStatus, original)
			if strings.Count(added, "Status: install ok installed") != 13 {
				t.Fatal("unexpected fixture")
			}
			added = strings.ReplaceAll(added, "Status: install ok installed", "Status: install user installed")
			switch tc {
			case "extra":
				added += "Package: other\nVersion: 1\nArchitecture: x86_64\nStatus: install user installed\n\n"
			case "changed-baseline":
				original = strings.Replace(original, "Status: install hold installed", "Status: install user installed", 1)
			case "status":
				added = strings.Replace(added, "install user installed", "install user unpacked", 1)
			case "repeated":
				added = strings.Replace(added, "Status: install user installed", "Status: install user installed\nStatus: install ok installed", 1)
			case "wrong-arch":
				added = strings.Replace(added, "Architecture: x86_64", "Architecture: all", 1)
			case "wrong-version":
				added = strings.Replace(added, "Version: ", "Version: 9", 1)
			}
			raw := original + added
			f.applied.OpkgStatus = raw
			if _, e := parseFiles(map[string][]byte{releasePath: []byte(f.applied.ReleaseFile), opkgDB: []byte(raw)}, f.p.guest); e == nil {
				t.Fatal("generic inventory loosened")
			}
			if _, ok := records(f.p, f.applied); ok {
				t.Fatal("missing ticket accepted")
			}
			r, err := f.run(t.Context())
			if tc == "ok" {
				if err != nil || f.commits != 1 || r.InstalledDBSHA256 != sum([]byte(raw)) {
					t.Fatal("explicit SF_USER receipt rejected", err)
				}
			} else if !errors.Is(err, ErrUnconfirmed) || f.commits != 0 {
				t.Fatal("invalid status committed", err)
			}
		})
	}
}
