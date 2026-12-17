package openclashmeta

import (
	"bytes"
	"testing"
)

func TestColdGuestUsesSingleKnownInstalledRecord(t *testing.T) {
	for _, p := range profiles {
		t.Run(p.manager, func(t *testing.T) {
			f := sampleFiles(p)
			db, record := opkgDB, "Package: luci-app-openclash\nVersion: 0.48.002\nArchitecture: all\nStatus: install ok installed\n\n"
			if p.manager == "apk" {
				db, record = apkDB, "P:luci-app-openclash\nV:0.48.002\nA:noarch\nf:S\n\n"
			}
			check := func(want bool) {
				t.Helper()
				v, m, ok := ColdGuest(f[releasePath], f[opkgDB], f[apkDB], f[apkArch])
				if ok != want || ok && (v != p.version || m != p.manager) || !ok && (v != "" || m != "") {
					t.Fatal("unexpected cold inventory result")
				}
			}
			check(false)
			f[db] = append(f[db], record...)
			check(true)
			good := f[db]
			f[db] = append(bytes.Clone(good), record...)
			check(false)
			f[db] = bytes.Replace(good, []byte("0.48.002"), []byte("0.48.999"), 1)
			check(false)
			f[db] = good
			f[releasePath] = append(f[releasePath], 0, '\n')
			check(false)
		})
	}
}
