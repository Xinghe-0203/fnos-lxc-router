package lxcmigrate

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"slices"
	"testing"

	"fnos-router/internal/guest"
)

// Incus has a distinct archive format. In this fixture /etc/openclash is a
// dependent volume, not part of the rootfs. No Incus executable is invoked.
func TestServicePolicyIncusSplitVolume(t *testing.T) {
	b, err := os.ReadFile("../testdata/service-policy.json")
	if err != nil {
		t.Fatal(err)
	}
	type site struct {
		Bridge string
		guest.Network
	}
	var lab struct {
		Source, Target  site
		Selector, Hosts string
		Profile         json.RawMessage
	}
	if err := json.Unmarshal(b, &lab); err != nil {
		t.Fatal(err)
	}
	lan, dhcp, err := guest.InitialLAN(lab.Source.Network)
	if err != nil {
		t.Fatal(err)
	}
	items := files()
	i := slices.IndexFunc(items, func(item member) bool {
		return item.name == "backup/container/rootfs/etc/config/openclash"
	})
	if i < 0 {
		t.Fatal("missing synthetic selector")
	}
	items[i].body = lab.Selector
	items = append(items,
		member{"backup/container/rootfs/etc/config/network", tar.TypeReg, lan},
		member{"backup/container/rootfs/etc/config/dhcp", tar.TypeReg, dhcp},
		member{"backup/container/rootfs/etc/hosts", tar.TypeReg, lab.Hosts},
		member{"backup/config/volume/config", tar.TypeDir, ""},
		member{"backup/config/volume/config/test.yaml", tar.TypeReg, string(lab.Profile)},
	)
	native := gzipData(t, tarData(t, items))
	f := newFixture(t)
	var wire bytes.Buffer
	m, err := f.store.Export(t.Context(), capture(), f.key, feed(native), &wire)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(m.Mounts, Mount{Device: "config", Volume: "config", Path: "/etc/openclash"}) {
		t.Fatal("missing managed policy volume")
	}
	v, err := f.store.Verify(t.Context(), bytes.NewReader(wire.Bytes()), f.pub)
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	review, err := v.Preflight(receiver())
	if err != nil || !review.OfflineOnly || review.Manifest.Instance.OriginalBridge != lab.Source.Bridge ||
		review.Bridge != lab.Target.Bridge || lab.Source.Bridge == lab.Target.Bridge {
		t.Fatal("unexpected offline bridge review", err)
	}
	id, err := v.Restore(t.Context(), Approval{review.Reference, true}, probe,
		func(_ context.Context, argv []string, in io.Reader) (Instance, error) {
			for _, flag := range []string{"--copy", "boot.autostart=false", "eth0,parent=" + lab.Target.Bridge,
				"eth0,attached=false", "eth0,connected=false", "eth0,hwaddr=", "eth0,ipv4.address=", "eth0,ipv6.address="} {
				if !slices.Contains(argv, flag) {
					t.Fatal("missing offline-copy constraint", flag)
				}
			}
			// The entire root + volume stream (including the OLD guest UCI)
			// reaches the fake importer unchanged even though the bridge differs.
			got, err := io.ReadAll(in)
			if err != nil || !bytes.Equal(got, native) {
				t.Fatal("native stream changed in transit", err)
			}
			return restored(), nil
		})
	if err != nil || id.UUID != newUUID {
		t.Fatal("unexpected synthetic restore outcome", err)
	}
	t.Logf("alternate path: synthetic native Incus stream to mock importer SHA-256 %s (%d bytes)", m.SHA256, m.NativeBytes)
	assertEmpty(t, f.store)
}
