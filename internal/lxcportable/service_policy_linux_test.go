package lxcportable

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"fnos-router/internal/guest"
	"fnos-router/internal/lxcportable/coldlan"
)

const (
	selectorPath = "etc/config/openclash"
	profilePath  = "etc/openclash/config/test.yaml"
	hostsPath    = "etc/hosts"
	lanPath      = "etc/config/network"
	dhcpPath     = "etc/config/dhcp"
)

type serviceSite struct {
	Bridge     string
	AccessVLAN uint16
	guest.Network
}

type serviceLab struct {
	Source, Target  serviceSite
	Selector, Hosts string
	Profile         json.RawMessage
}

func serviceFixture(t *testing.T) (serviceLab, map[string]string) {
	t.Helper()
	raw, err := os.ReadFile("../testdata/service-policy.json")
	must(t, err)
	var lab serviceLab
	must(t, json.Unmarshal(raw, &lab))
	if lab.Source.Bridge == lab.Target.Bridge || lab.Source.AccessVLAN == lab.Target.AccessVLAN ||
		lab.Source.Address == lab.Target.Address || lab.Source.MAC == lab.Target.MAC {
		t.Fatal("migration must use distinct synthetic sites")
	}
	net, dhcp, err := guest.InitialLAN(lab.Source.Network)
	must(t, err)
	return lab, map[string]string{
		selectorPath: lab.Selector, profilePath: string(lab.Profile), hostsPath: lab.Hosts,
		lanPath: net, dhcpPath: dhcp,
	}
}

// Only write the five synthetic inputs at source. R1 must use the real pipeline.
// Neither the archive nor the pristine restored tree is ever reconfigured.
func writeServiceFiles(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for name, value := range files {
		p := filepath.Join(root, name)
		must(t, os.MkdirAll(filepath.Dir(p), 0700))
		must(t, os.WriteFile(p, []byte(value), 0600))
	}
}

func readServiceFiles(t *testing.T, root string) map[string]string {
	t.Helper()
	got := make(map[string]string)
	for _, name := range []string{selectorPath, profilePath, hostsPath, lanPath, dhcpPath} {
		p := filepath.Join(root, name)
		st, err := os.Lstat(p)
		must(t, err)
		if !st.Mode().IsRegular() || st.Mode().Perm() != 0600 {
			t.Fatal("unexpected fixture type or mode", name)
		}
		b, err := os.ReadFile(p)
		must(t, err)
		got[name] = string(b)
	}
	return got
}

// A deliberately inert oracle, NOT an OpenClash parser or network test.
// Clients request both services in opposite order. Only the service name can
// select a group. The answer and expected member are independent test vectors.
func checkServiceModel(files map[string]string, down []string, video, sync string) error {
	if files[selectorPath] != "config openclash 'config'\n    option enable '0'\n    option config_path '/"+profilePath+"'\n" {
		return errors.New("wrong selected profile")
	}
	var p struct {
		Scope    string
		Services map[string]string
		Groups   map[string][]string
	}
	dec := json.NewDecoder(strings.NewReader(files[profilePath]))
	dec.DisallowUnknownFields()
	if !json.Valid([]byte(files[profilePath])) || dec.Decode(&p) != nil || p.Scope != "model-only" ||
		len(p.Services) != 2 || len(p.Groups) != 2 {
		return errors.New("unexpected model shape")
	}
	hosts := make(map[string]string)
	for _, line := range strings.Split(strings.TrimSpace(files[hostsPath]), "\n") {
		f := strings.Fields(line)
		if len(f) != 2 || hosts[f[1]] != "" {
			return errors.New("missing or ambiguous local override")
		}
		hosts[f[1]] = f[0]
	}
	if len(hosts) != 2 {
		return errors.New("wrong override count")
	}
	for _, q := range []struct{ client, name, answer, group, member string }{
		{"A", "video.policy.test", "192.0.2.11", "media", video},
		{"A", "sync.policy.test", "192.0.2.12", "files", sync},
		{"B", "sync.policy.test", "192.0.2.12", "files", sync},
		{"B", "video.policy.test", "192.0.2.11", "media", video},
	} {
		group := p.Services[q.name]
		member := "" // a group with no available member has no path
		for _, candidate := range p.Groups[group] {
			if !slices.Contains(down, candidate) {
				member = candidate
				break
			}
		}
		if hosts[q.name] != q.answer || group != q.group || member != q.member {
			return fmt.Errorf("fixture mismatch for client %s and service %s", q.client, q.name)
		}
	}
	return nil
}

func TestServicePolicyNativeColdCopy(t *testing.T) {
	x := fixture(t)
	lab, source := serviceFixture(t)
	// Independent synthetic S oracle. The migration must use the actual
	// source-side measurement, not a pin calculated from the receiver.
	wantPin := sha256.Sum256([]byte(source[lanPath]))
	writeServiceFiles(t, x.src.root, source)
	must(t, checkServiceModel(readServiceFiles(t, x.src.root), nil, "M1", "F1"))

	// A host-side NIC plan is not part of the guest's archival data.
	host, err := json.Marshal(lab.Source)
	must(t, err)
	must(t, os.WriteFile(filepath.Join(filepath.Dir(x.src.root), "config"), host, 0600))
	var output bytes.Buffer
	m, files, err := x.store.exportLAN(t.Context(), x.src, sampleID, x.key, &output, lab.Source.Network, x.local, privateRoot)
	must(t, err)
	wire := output.Bytes()
	var sourcePin [sha256.Size]byte
	_, err = hex.Decode(sourcePin[:], []byte(files.Network))
	must(t, err)
	if sourcePin != wantPin || files.DHCP != fmt.Sprintf("%x", sha256.Sum256([]byte(source[dhcpPath]))) {
		t.Fatal("source evidence not bound to both files")
	}
	plain, original := x.export(t)
	if plain != m || !bytes.Equal(original, wire) {
		t.Fatal("capturing LAN evidence changed the v1 signed stream")
	}
	if bytes.Contains(wire, []byte(lab.Source.Bridge)) || bytes.Contains(wire, []byte(lab.Source.MAC)) {
		t.Fatal("host-side NIC data leaked into native root archive")
	}
	review, err := x.store.Verify(t.Context(), bytes.NewReader(wire), x.pub)
	must(t, err)
	if review != m {
		t.Fatal("manifest changed")
	}
	bad := bytes.Clone(wire)
	at := bytes.Index(bad, []byte("video.policy.test"))
	if at < 0 {
		t.Fatal("service fixture missing")
	}
	bad[at] ^= 1
	if err := x.restore(t, review, bad); !errors.Is(err, ErrBundle) || x.dst.calls != 0 {
		t.Fatal("damaged data reached receiver", err)
	}
	must(t, x.restore(t, review, wire))
	restored := x
	restored.src.root = filepath.Join(x.dst.private, m.SHA256, "rootfs")
	got := readServiceFiles(t, restored.src.root)
	if !maps.Equal(got, source) {
		t.Fatal("restored policy, local overrides or original UCI changed")
	}

	// Compare to a reference for a DIFFERENT, synthetic site. Host mapping
	// alone must not silently replace guest IP, gateway or upstream DNS.
	targetLAN, targetDHCP, err := guest.InitialLAN(lab.Target.Network)
	must(t, err)
	if got[lanPath] == targetLAN || got[dhcpPath] != targetDHCP {
		t.Fatal("stale guest LAN not distinguishable from target")
	}
	plan, err := coldlan.Preview(coldlan.ColdCopy{
		Network: got[lanPath], DHCP: got[dhcpPath],
		ExpectedSHA256: sourcePin, Source: lab.Source.Network,
	}, lab.Target.Network)
	must(t, err)
	if plan.BeforeSHA256 != sourcePin || plan.AfterSHA256 != sha256.Sum256([]byte(targetLAN)) ||
		plan.Network != targetLAN || len(plan.Changes) != 3 ||
		plan.Changes[0].Line != 14 || plan.Changes[1].Line != 16 || plan.Changes[2].Line != 17 {
		t.Fatal("expected exactly the reviewed IP, gateway and DNS changes")
	}
	t.Logf("fixture LAN SHA-256: source=pristine-restore %x; target-preview %x", plan.BeforeSHA256, plan.AfterSHA256)
	projected := maps.Clone(got)
	projected[lanPath] = plan.Network
	change := LANChange{Source: lab.Source.Network, Target: lab.Target.Network, ExpectedSourceSHA256: sourcePin, Reviewed: plan}
	r1, err := x.store.ReviewLAN(t.Context(), bytes.NewReader(wire), x.pub, review, change)
	must(t, err)
	must(t, x.store.restoreLAN(t.Context(), bytes.NewReader(wire), x.pub, r1, change, x.dst, x.mapping))
	modelRoot := filepath.Join(x.dst.private, r1.UnsignedRootfsSHA256, "rootfs")
	t.Run("derived-disk-only-network-changed", func(t *testing.T) {
		checkLANDisk(t, x, wire, r1, change)
	})
	t.Logf("unsigned R1 tar SHA-256: %s; %d entries", r1.UnsignedRootfsSHA256, r1.Entries)
	for _, phase := range []struct {
		name, root  string
		down        []string
		video, sync string
	}{
		{"restored-old-LAN-offline", restored.src.root, nil, "M1", "F1"},
		{"new-site-model", modelRoot, nil, "M1", "F1"},
		{"reload-from-disk", modelRoot, nil, "M1", "F1"},
		{"media-primary-down", modelRoot, []string{"M1"}, "M2", "F1"},
		{"files-primary-down", modelRoot, []string{"F1"}, "M1", "F2"},
		{"media-unavailable", modelRoot, []string{"M1", "M2"}, "", "F1"},
		{"files-unavailable", modelRoot, []string{"F1", "F2"}, "M1", ""},
		{"recovered-model", modelRoot, nil, "M1", "F1"},
		{"rollback-source-readback", x.src.root, nil, "M1", "F1"},
	} {
		t.Run(phase.name, func(t *testing.T) {
			want := source
			if phase.root == modelRoot {
				want = projected
			}
			files := readServiceFiles(t, phase.root)
			if !maps.Equal(files, want) {
				t.Fatal("persisted fixture changed")
			}
			must(t, checkServiceModel(files, phase.down, phase.video, phase.sync))
		})
	}
	t.Run("failed-promotion-no-publication", func(t *testing.T) {
		// A separate empty target rejects the result after populating its
		// stage. Never retry a restore against an uncertain destination.
		failed := x
		failed.dst = &destination{t: t, private: t.TempDir(), mode: "rollback"}
		if err := failed.restore(t, review, wire); !errors.Is(err, errBusy) || failed.dst.calls != 1 {
			t.Fatal("unexpected simulated commit outcome", err)
		}
		noFiles(t, failed.dst.private)
	})
	for _, disk := range []sample{x, restored} {
		again, data := disk.export(t)
		if again != m || !bytes.Equal(data, wire) {
			t.Fatal("lost the source or pristine restore")
		}
	}
	t.Logf("fixture source=pristine-restore re-exports: tar SHA-256 %s; envelope SHA-256 %x (%d bytes)", m.SHA256, sha256.Sum256(wire), len(wire))
	noFiles(t, x.store.Dir)
}

// An authentic complete archive can contain an incomplete application policy.
func TestServicePolicySignatureIsNotAcceptance(t *testing.T) {
	for _, name := range []string{"wrong-selector", "missing-local-override", "merged-groups", "client-exception"} {
		t.Run(name, func(t *testing.T) {
			x := fixture(t)
			_, files := serviceFixture(t)
			switch name {
			case "wrong-selector":
				files[selectorPath] = strings.Replace(files[selectorPath], "test.yaml", "other.yaml", 1)
			case "missing-local-override":
				files[hostsPath] = "192.0.2.11 video.policy.test\n"
			case "merged-groups", "client-exception":
				var profile map[string]any
				must(t, json.Unmarshal([]byte(files[profilePath]), &profile))
				if name == "merged-groups" {
					profile["services"] = map[string]string{"video.policy.test": "media", "sync.policy.test": "media"}
				} else {
					profile["clientRules"] = map[string]string{"B": "files"}
				}
				data, err := json.Marshal(profile)
				must(t, err)
				files[profilePath] = string(data)
			}
			writeServiceFiles(t, x.src.root, files)
			m, wire := x.export(t)
			review, err := x.store.Verify(t.Context(), bytes.NewReader(wire), x.pub)
			must(t, err)
			must(t, x.restore(t, review, wire))
			got := readServiceFiles(t, filepath.Join(x.dst.private, m.SHA256, "rootfs"))
			if !maps.Equal(files, got) || checkServiceModel(got, nil, "M1", "F1") == nil {
				t.Fatal("archive integrity confused with policy equivalence")
			}
		})
	}
}
