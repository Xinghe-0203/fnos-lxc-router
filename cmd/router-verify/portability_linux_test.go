package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"fnos-router/internal/lxcmigrate"
)

// Keep guest settings distinct from Incus NIC properties. No routable URLs,
// real subscriptions, executable payloads or credentials are needed.
const (
	guestAddress  = "192.0.2.17"
	guestFeed     = "offline-fixture-feed"
	guestSecret   = "synthetic-controller-value"
	oldSecret     = "synthetic-snapshot-value"
	oldRootConfig = "synthetic-earlier-settings"
)

func guestArchive(t *testing.T) []byte {
	t.Helper()
	var b bytes.Buffer
	gz := gzip.NewWriter(&b)
	tw := tar.NewWriter(gz)
	for _, f := range []struct{ name, body string }{
		{"backup/index.yaml", "type: container\n"},
		{"backup/container", ""}, {"backup/container/backup.yaml", "test: synthetic\n"},
		{"backup/container/rootfs", ""}, {"backup/container/rootfs/etc", ""},
		{"backup/container/rootfs/etc/config", ""},
		{"backup/container/rootfs/etc/config/network", "config interface 'lan'\n option proto 'static'\n option ipaddr '" + guestAddress + "'\n"},
		{"backup/container/rootfs/etc/config/openclash", "config openclash 'config'\n option enable '0'\nconfig config_subscribe 'fixture'\n option address '" + guestFeed + "'\n"},
		{"backup/extra/volume", ""}, {"backup/extra/volume/config", ""},
		{"backup/extra/volume/config/router.yaml", "secret: " + guestSecret + "\nrules: []\n"},
		{"backup/snapshots/" + testSnapshot, ""}, {"backup/snapshots/" + testSnapshot + "/rootfs", ""},
		{"backup/snapshots/" + testSnapshot + "/rootfs/etc", ""},
		{"backup/snapshots/" + testSnapshot + "/rootfs/etc/config", ""},
		{"backup/snapshots/" + testSnapshot + "/rootfs/etc/config/openclash", "config openclash 'config'\n option note '" + oldRootConfig + "'\n"},
		{"backup/extra/volume-snapshots/" + testSnapshot, ""},
		{"backup/extra/volume-snapshots/" + testSnapshot + "/config", ""},
		{"backup/extra/volume-snapshots/" + testSnapshot + "/config/router.yaml", "secret: " + oldSecret + "\n"},
	} {
		h := &tar.Header{Name: f.name, Mode: 0700, Typeflag: tar.TypeDir}
		if f.body != "" {
			h.Typeflag, h.Mode, h.Size = tar.TypeReg, 0600, int64(len(f.body))
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(tw, f.body); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func verifyTransfer(t *testing.T, s sample, pin, nativeDigest string) []byte {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	args := append(s.args(), "--expected-sha256", pin)
	cmd := exec.CommandContext(t.Context(), exe, append([]string{"-test.run=^TestEntryPoint$", "--"}, args...)...)
	cmd.Env = []string{"ROUTER_VERIFY_TEST_MAIN=1", "PATH=/nonexistent"}
	// A coverage-instrumented child needs its parent's counter directory;
	// otherwise the Go runtime itself writes a warning to stderr.
	if dir := os.Getenv("GOCOVERDIR"); dir != "" {
		cmd.Env = append(cmd.Env, "GOCOVERDIR="+dir)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil || stderr.Len() != 0 {
		t.Fatal("offline verifier did not succeed quietly", err)
	}
	s.private(t, stdout.String())
	var summary report
	if json.Unmarshal(stdout.Bytes(), &summary) != nil || summary.Scope != "archive-only" ||
		!summary.ExpectedSHA256Matched || summary.ArchiveSHA256 != pin || summary.NativeSHA256 != nativeDigest ||
		!summary.HasNIC || !summary.HasTUN || !summary.NetworkReviewRequired || summary.DependentVolumes != 1 || summary.Snapshots != 1 {
		t.Fatal("incorrect scope or transfer summary")
	}
	s.clean(t)
	return stdout.Bytes()
}

// One signed package crosses two local workspaces. Run the CLI and library
// preflight on the same copy. Both Incus adapters and host observations are
// synthetic: no Incus, network, guest, or extraction is involved.
func TestGuestDataAndOfflineIdentityAcrossTransfer(t *testing.T) {
	src, dst := t.TempDir(), t.TempDir()
	for _, d := range []string{src, dst} {
		if err := os.Mkdir(filepath.Join(d, "work"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s := sample{archive: filepath.Join(dst, "received.tar"), key: filepath.Join(t.TempDir(), "pin.pem"), work: filepath.Join(dst, "work")}
	write(t, s.key, publicPEM(t, pub)) // independent of the archive
	c := sampleInstance()
	nic := c.Instance.ExpandedDevices["eth0"]
	nic["hwaddr"], nic["ipv4.address"], nic["ipv6.address"] = "02:00:00:00:00:04", "192.0.2.4", "2001:db8::4"
	native := guestArchive(t)
	var wire bytes.Buffer
	source := lxcmigrate.Store{Dir: filepath.Join(src, "work")}
	s.native, err = source.Export(t.Context(), c, priv, func(_ context.Context, _ []string, out io.Writer) error {
		_, err := out.Write(native)
		return err
	}, &wire)
	if err != nil {
		t.Fatal(err)
	}
	pin := sha(wire.Bytes())
	original := filepath.Join(src, "source.tar")
	write(t, original, wire.Bytes())
	transfer, err := os.ReadFile(original)
	if err != nil {
		t.Fatal(err)
	}
	write(t, s.archive, transfer)

	stdout := verifyTransfer(t, s, pin, sha(native))
	received, err := os.Open(s.archive)
	if err != nil {
		t.Fatal(err)
	}
	defer received.Close()
	v, err := (lxcmigrate.Store{Dir: s.work}).Verify(t.Context(), received, pub)
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	r := lxcmigrate.Receiver{
		Candidate: lxcmigrate.Identity{ID: strings.Repeat("d", 32), Pool: testPool, Marker: strings.Repeat("e", 64), Fingerprint: c.Identity.Fingerprint},
		Project:   "fnos-router", Arch: "x86_64", Bridge: "ovs-stage",
		OVS:       []lxcmigrate.Bridge{{Name: "ovs-stage", UUID: "c056e526-f647-47ac-81f4-11b47c204c54"}},
		Instances: []string{}, Volumes: []string{}, Pools: []string{testPool}, FreeBytes: 1 << 30,
		Caps:            lxcmigrate.Capabilities{Export: true, ImportCopy: true, Dependent: true, NICDisconnect: true},
		RuntimeVerified: true, PolicyVerified: true, TUNAllowed: true, DisconnectedNICAllowed: true,
	}
	review, err := v.Preflight(r)
	if err != nil || !review.OfflineOnly || !review.Manifest.Instance.RequiresNetworkReview || review.Manifest.SHA256 != sha(native) ||
		review.Manifest.Instance.OriginalBridge != testBridge || review.Bridge != r.Bridge || review.Destination != "fnos-router-"+r.Candidate.ID {
		t.Fatal("incomplete offline preflight", err)
	}
	preview, err := json.Marshal(review)
	if err != nil {
		t.Fatal(err)
	}
	// The private review includes volume names and bridges, not guest data
	// or owner markers. The signed archive itself is NOT encrypted.
	private := []string{guestAddress, guestFeed, guestSecret, oldSecret, oldRootConfig, nic["hwaddr"], nic["ipv4.address"], nic["ipv6.address"], c.Identity.Marker}
	for _, field := range append(private, r.Candidate.Marker) {
		if bytes.Contains(preview, []byte(field)) || bytes.Contains(stdout, []byte(field)) {
			t.Fatal("guest settings or private identity leaked into a summary")
		}
	}

	const freshUUID = "be60fa85-86ca-456c-a2c1-7d789fb5834a"
	approval := lxcmigrate.Approval{Reference: review.Reference, ApproveOffline: true}
	calls := 0
	id, err := v.Restore(t.Context(), approval, func(context.Context) (lxcmigrate.Receiver, error) { return r, nil },
		func(_ context.Context, argv []string, in io.Reader) (lxcmigrate.Instance, error) {
			calls++
			plan := strings.Join(argv, "\x00")
			for _, field := range private {
				if strings.Contains(plan, field) {
					t.Fatal("unexpected guest or source identity in import plan")
				}
			}
			for _, arg := range []string{"--copy", "boot.autostart=false", "eth0,parent=" + r.Bridge, "eth0,attached=false", "eth0,connected=false",
				"eth0,hwaddr=", "eth0,ipv4.address=", "eth0,ipv6.address=", "user.fnos-router.owner=" + r.Candidate.Marker} {
				if !slices.Contains(argv, arg) {
					t.Fatal("missing offline import constraint")
				}
			}
			// Clearing the host NIC must not rewrite the guest's static IP,
			// OpenClash configuration, dependent volume or historical snapshot.
			got, err := io.ReadAll(in)
			if err != nil || !bytes.Equal(got, native) {
				t.Fatal("native stream changed", err)
			}
			i := sampleInstance().Instance
			i.Name = review.Destination
			i.ExpandedConfig["volatile.uuid"], i.ExpandedConfig["user.fnos-router.owner"] = freshUUID, r.Candidate.Marker
			target := i.ExpandedDevices["eth0"]
			target["parent"], target["attached"], target["connected"] = r.Bridge, "false", "false"
			return i, nil
		})
	if err != nil || calls != 1 || id.UUID != freshUUID || id.Marker != r.Candidate.Marker || id.ID != r.Candidate.ID {
		t.Fatal("fresh identity not confirmed", err)
	}
	s.clean(t)
	(sample{work: source.Dir}).clean(t)
}
