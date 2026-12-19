package runtimevm

import (
	"context"
	"encoding/xml"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// A hermetic, deny-by-default virsh/ovs-vsctl stand-in. No test contacts
// libvirt, a switch, or a real device (even on a host with KVM installed).
type fakeHost struct {
	t                                      *testing.T
	bridges, state, names, saved, conflict string
	domain                                 domainXML
	mutations                              []string
	badPreview                             bool
}

func fixture(t *testing.T) (*Manager, *fakeHost, Spec) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "data & test")
	instance := filepath.Join(dir, "instances", "router-abcd")
	if err := os.MkdirAll(instance, 0700); err != nil {
		t.Fatal(err)
	}
	s := Spec{ID: "router-abcd", Bridge: "ovs-lan", Disk: filepath.Join(instance, "disk0.raw"), MemoryMiB: 256, VCPUs: 1}
	if err := os.WriteFile(s.Disk, make([]byte, 4096), 0600); err != nil {
		t.Fatal(err)
	}
	h := &fakeHost{t: t, bridges: "ovs-lan\novs-a\n--bad\nx;rm\novs-lan\nlo", state: "shut off", names: "unrelated guest"}
	m := New(dir)
	m.run = h.run
	m.kvm = func() bool { return true }
	m.interfaces = func() ([]net.Interface, error) { return nil, nil }
	return m, h, s
}
func (h *fakeHost) run(ctx context.Context, bin string, a ...string) (string, error) {
	h.t.Helper()
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	if bin == "ovs-vsctl" && slices.Equal(a, []string{"--timeout=4", "--dry-run", "--no-wait", "--real", "list-br"}) {
		return h.bridges, nil
	}
	if bin != "virsh" || len(a) < 3 || a[0] != "--connect" || a[1] != "qemu:///system" {
		h.t.Fatalf("unexpected invocation %s %q", bin, a)
	}
	a = a[2:]
	if a[0] == "--readonly" {
		a = a[1:]
		switch strings.Join(a, " ") {
		case "list --all --name":
			return h.names, nil
		case "domcapabilities --virttype kvm --arch x86_64":
			return "<domainCapabilities><domain>kvm</domain><arch>x86_64</arch></domainCapabilities>", nil
		case "list --uuid", "list --uuid --all --persistent":
			return "11111111-1111-1111-1111-111111111111\n" + h.domain.UUID, nil
		case "domiflist 11111111-1111-1111-1111-111111111111", "domiflist 11111111-1111-1111-1111-111111111111 --inactive":
			return "vnet0 bridge ovs-a virtio " + h.conflict, nil
		case "list --all --with-managed-save --uuid":
			return h.saved, nil
		case "dumpxml " + h.domain.UUID:
			raw, e := xml.Marshal(h.domain)
			return string(raw), e
		case "domstate " + h.domain.UUID:
			return h.state, nil
		}
		if len(a) == 5 && a[0] == "domif-setlink" && a[1] == h.domain.UUID && a[2] == h.domain.NICs[0].MAC.Address && a[4] == "--print-xml" {
			n := h.domain.NICs[0]
			n.Link.State = a[3]
			if h.badPreview {
				n.Source.Bridge = "other"
			}
			raw, e := xml.Marshal(n)
			return string(raw), e
		}
	} else {
		h.mutations = append(h.mutations, a[0])
		if a[0] != "define" && a[1] != h.domain.UUID {
			h.t.Fatal("not using exact domain UUID")
		}
		switch a[0] {
		case "define":
			if len(a) != 3 || a[2] != "--validate" || h.domain.UUID != "" {
				h.t.Fatal("unsafe define")
			}
			doc, e := os.ReadFile(a[1])
			if e != nil {
				h.t.Fatal(e)
			}
			if e = xml.Unmarshal(doc, &h.domain); e != nil {
				h.t.Fatal(e)
			}
			if !strings.Contains(string(doc), "data &amp; test") || !strings.Contains(string(doc), `xmlns="urn:fnos-router:v1"`) {
				h.t.Fatalf("invalid XML: %s", doc)
			}
			h.names += "\n" + h.domain.Name
			return "", nil
		case "start":
			if len(a) != 2 || h.domain.NICs[0].Link.State != "down" {
				h.t.Fatal("unsafe startup")
			}
			h.state = "running"
			return "", nil
		case "shutdown":
			if len(a) != 4 || a[2] != "--mode" || a[3] != "acpi" {
				h.t.Fatal("not an ACPI shutdown")
			}
			h.state = "in shutdown"
			return "", nil
		case "update-device":
			if len(a) != 4 || a[3] != "--live" {
				h.t.Fatal("non-live update")
			}
			doc, e := os.ReadFile(a[2])
			if e != nil {
				h.t.Fatal(e)
			}
			if e = xml.Unmarshal(doc, &h.domain.NICs[0]); e != nil {
				h.t.Fatal(e)
			}
			return "", nil
		}
	}
	h.t.Fatalf("unexpected command %q", a)
	return "", errors.New("unexpected command")
}

func TestBridgeQueryDoesNotRetryWithoutDryRun(t *testing.T) {
	m, _, _ := fixture(t)
	calls := 0
	m.run = func(_ context.Context, bin string, args ...string) (string, error) {
		calls++
		if bin != "ovs-vsctl" || !slices.Equal(args, []string{"--timeout=4", "--dry-run", "--no-wait", "--real", "list-br"}) {
			t.Fatalf("unexpected query: %q %q", bin, args)
		}
		return "ovs-lan\n", errors.New("unsupported option")
	}
	if names, err := m.Bridges(context.Background()); calls != 1 || err == nil || len(names) != 0 {
		t.Fatalf("calls=%d names=%v err=%v", calls, names, err)
	}
}

func TestDisconnectedLifecycle(t *testing.T) {
	m, h, s := fixture(t)
	ctx := context.Background()
	extra := filepath.Join(filepath.Dir(s.Disk), "disk1.raw")
	if e := os.WriteFile(extra, make([]byte, 512), 0600); e != nil {
		t.Fatal(e)
	}
	s.ExtraDisks = []string{extra}
	if report := m.Preflight(ctx); !report.Ready || len(report.Checks) != 5 {
		t.Fatal(report)
	}
	if b, e := m.Bridges(ctx); e != nil || !slices.Equal(b, []string{"ovs-a", "ovs-lan"}) {
		t.Fatal(b, e)
	}
	r, e := m.Create(ctx, s)
	if e != nil {
		t.Fatal(e)
	}
	mac, err := net.ParseMAC(r.MAC)
	if err != nil || mac[0]&3 != 2 {
		t.Fatal("not local unicast")
	}
	if h.domain.Owner.ID != s.ID || h.domain.Serial.Target.Type != "isa-serial" || h.domain.OS.Loader != nil || len(h.domain.Disks) != 2 || h.domain.Disks[1].Source.File != extra || h.domain.NICs[0].Port.Type != "openvswitch" {
		t.Fatal("wrong domain shape", h.domain)
	}
	assertState := func(state string, connected bool) {
		t.Helper()
		list, e := m.List(ctx)
		if e != nil || len(list) != 1 || list[0].State != state || list[0].Connected != connected || list[0].ID != s.ID {
			t.Fatal(state, connected, list, e)
		}
	}
	assertState("stopped", false)
	if e = m.Connect(ctx, s.ID); e == nil {
		t.Fatal("connected stopped VM")
	}
	if e = m.Start(ctx, s.ID); e != nil {
		t.Fatal(e)
	}
	assertState("running", false)
	h.badPreview = true
	if e = m.Connect(ctx, s.ID); e == nil {
		t.Fatal("accepted a different interface")
	}
	h.badPreview = false
	h.bridges = "ovs-other"
	if e = m.Connect(ctx, s.ID); e == nil {
		t.Fatal("used missing bridge")
	}
	h.bridges = s.Bridge
	if e = m.Connect(ctx, s.ID); e != nil {
		t.Fatal(e)
	}
	assertState("running", true)
	h.bridges = ""
	if e = m.Disconnect(ctx, s.ID); e != nil {
		t.Fatal(e)
	}
	assertState("running", false)
	if e = m.Stop(ctx, s.ID); e != nil {
		t.Fatal(e)
	}
	assertState("stopping", false)
	if !slices.Equal(h.mutations, []string{"define", "start", "update-device", "update-device", "shutdown"}) {
		t.Fatal(h.mutations)
	}
	files, _ := filepath.Glob(filepath.Join(m.dataDir, "*.xml"))
	if len(files) != 0 {
		t.Fatal("temporary files not removed")
	}
}

func TestFailuresNeverMutate(t *testing.T) {
	ctx := context.Background()
	m, h, s := fixture(t)
	invalid := []func(*Spec){
		func(x *Spec) { x.ID = "../other" },
		func(x *Spec) { x.Bridge = "ovs-lan;false" },
		func(x *Spec) { x.Bridge = "missing" },
		func(x *Spec) { x.Disk = "/tmp/disk0.raw" },
		func(x *Spec) { x.MAC = "ff:ff:ff:ff:ff:ff" },
		func(x *Spec) { x.MAC = "00:11:22:33:44:55" },
		func(x *Spec) { x.VCPUs = 0 },
		func(x *Spec) { x.MemoryMiB = 1 << 20 },
	}
	for i, f := range invalid {
		x := s
		f(&x)
		if _, e := m.Create(ctx, x); e == nil {
			t.Fatal(i, x)
		}
	}
	s.MAC = "02:01:02:03:04:05"
	h.conflict = s.MAC
	if _, e := m.Create(ctx, s); e == nil {
		t.Fatal("MAC reuse")
	}
	h.conflict = ""
	h.names = prefix + s.ID
	if _, e := m.Create(ctx, s); e == nil {
		t.Fatal("would overwrite unrelated VM")
	}
	if list, e := m.List(ctx); e != nil || len(list) != 0 {
		t.Fatal("foreign VM leaked")
	}
	if e := m.Stop(ctx, s.ID); e == nil {
		t.Fatal("foreign control")
	}
	h.names = ""
	m.kvm = func() bool { return false }
	if m.Preflight(ctx).Ready {
		t.Fatal("missing KVM")
	}
	if _, e := m.Create(ctx, s); e == nil {
		t.Fatal("ignored KVM")
	}
	m.kvm = func() bool { return true }
	src := filepath.Join(m.dataDir, "other")
	if e := os.Rename(s.Disk, src); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink(src, s.Disk); e != nil {
		t.Fatal(e)
	}
	if _, e := m.Create(ctx, s); e == nil {
		t.Fatal("symlink")
	}
	if len(h.mutations) != 0 {
		t.Fatal(h.mutations)
	}
}

func TestSavedOrChangedDomainFailsClosed(t *testing.T) {
	m, h, s := fixture(t)
	ctx := context.Background()
	if _, e := m.Create(ctx, s); e != nil {
		t.Fatal(e)
	}
	h.saved = h.domain.UUID
	list, e := m.List(ctx)
	if e != nil || len(list) != 1 || list[0].State != "saved" {
		t.Fatal(list, e)
	}
	if m.Start(ctx, s.ID) == nil {
		t.Fatal("managed-save resumed")
	}
	h.saved = ""
	h.domain.NICs[0].Link.State = "up"
	if m.Start(ctx, s.ID) == nil {
		t.Fatal("configured cable up")
	}
	h.domain.NICs[0].Link.State = "down"
	h.domain.Disks[0].Source.File = "/not-managed"
	if _, e = m.List(ctx); e == nil {
		t.Fatal("disk drift not detected")
	}
	if m.Start(ctx, s.ID) == nil {
		t.Fatal("replaced disk")
	}
	if len(h.mutations) != 1 {
		t.Fatal(h.mutations)
	}
}

func TestBoundedOutputAndRejectedTool(t *testing.T) {
	if _, e := runCommand(context.Background(), "not-a-supported-tool"); e == nil {
		t.Fatal("unknown executable accepted")
	}
	var b output
	if _, e := b.Write(make([]byte, 2<<20)); e != nil {
		t.Fatal(e)
	}
	if _, e := b.Write([]byte{1}); e == nil {
		t.Fatal("unbounded output")
	}
}

func TestHostMACAndCancelledChecks(t *testing.T) {
	m, h, s := fixture(t)
	s.MAC = "02:01:02:03:04:05"
	addr, _ := net.ParseMAC(s.MAC)
	m.interfaces = func() ([]net.Interface, error) { return []net.Interface{{HardwareAddr: addr}}, nil }
	if _, e := m.Create(context.Background(), s); e == nil {
		t.Fatal("host conflict allowed")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if m.Preflight(ctx).Ready {
		t.Fatal("cancelled probes treated as available")
	}
	if len(h.mutations) != 0 {
		t.Fatal(h.mutations)
	}
}
