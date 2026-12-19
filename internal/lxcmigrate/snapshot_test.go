package lxcmigrate

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"errors"
	"slices"
	"testing"
)

// Both snapshots have their own configuration history. A directory,
// metadata, a link or data in a different volume is no substitute for
// the missing guest filesystem. Custom data volumes may be empty.
func TestEachSystemSnapshotNeedsRootData(t *testing.T) {
	f := newFixture(t)
	c := capture()
	c.Instance.ReviewedSnapshots = []string{"snap00", "snap0"}
	items := slices.DeleteFunc(files(), func(v member) bool {
		return v.name == "backup/data/volume/core"
	})
	items = append(items,
		member{"backup/snapshots/snap00", tar.TypeDir, ""},
		member{"backup/snapshots/snap00/rootfs", tar.TypeDir, ""},
		member{"backup/snapshots/snap00/rootfs/etc", tar.TypeDir, ""},
		member{"backup/snapshots/snap00/rootfs/etc/config", tar.TypeDir, ""},
		member{"backup/snapshots/snap00/rootfs/etc/config/openclash", tar.TypeReg, "config openclash 'earlier'\n"},
		member{"backup/data/volume-snapshots/snap00", tar.TypeDir, ""},
		member{"backup/config/volume-snapshots/snap00", tar.TypeDir, ""},
	)
	for _, name := range c.Instance.ReviewedSnapshots {
		root := "backup/snapshots/" + name
		items = append(items,
			member{root + "/backup.yaml", tar.TypeReg, "type: container\n"},
			member{root + "/rootfs/etc/link", tar.TypeSymlink, "/etc/config/openclash"},
			member{"backup/config/volume-snapshots/" + name + "/rules.yaml", tar.TypeReg, "rules: []\n"},
		)
	}
	var wire bytes.Buffer
	complete := gzipData(t, tarData(t, items))
	manifest, err := f.store.Export(t.Context(), c, f.key, feed(complete), &wire)
	if err != nil {
		t.Fatal(err)
	}
	v, err := f.store.Verify(t.Context(), &wire, f.pub)
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Close(); err != nil {
		t.Fatal(err)
	}
	assertEmpty(t, f.store)
	for _, name := range c.Instance.ReviewedSnapshots {
		t.Run(name, func(t *testing.T) {
			partial := slices.DeleteFunc(slices.Clone(items), func(v member) bool {
				return v.name == "backup/snapshots/"+name+"/rootfs/etc/config/openclash"
			})
			raw := tarData(t, partial)
			native := gzipData(t, raw)
			var dst bytes.Buffer
			if _, err := f.store.Export(t.Context(), c, f.key, feed(native), &dst); !errors.Is(err, ErrEmptySnapshot) || dst.Len() != 0 {
				t.Error("published a system snapshot without ordinary root data")
			}
			// A previously signed archive has matching byte counts, hash
			// and signature: only the independent coverage check can reject it.
			m := manifest.clone()
			m.NativeBytes, m.ExpandedBytes, m.SHA256 = int64(len(native)), int64(len(raw)), digest(native)
			body, err := json.Marshal(m)
			if err != nil {
				t.Fatal(err)
			}
			legacy := f.wrap(t, body, native, nil)
			v, err := f.store.Verify(t.Context(), bytes.NewReader(legacy), f.pub)
			if !errors.Is(err, ErrEmptySnapshot) || v != nil {
				if v != nil {
					v.Close()
				}
				t.Error("verified a system snapshot without ordinary root data")
			}
			assertEmpty(t, f.store)
		})
	}
}
