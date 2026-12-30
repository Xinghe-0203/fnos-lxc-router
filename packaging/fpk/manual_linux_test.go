package main

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"fnos-router/internal/lxcroot"
)

func fixture() identity {
	return identity{"1234", "2345", "/var/apps/fnos-router/target", "/vol1/@appdata/fnos-router", "0.1.8", strings.Repeat("a", 64), strings.Repeat("b", 64)}
}

func TestManualInput(t *testing.T) {
	f := fixture()
	managerDigest, serviceDigest, version = f.Manager, f.Service, f.Version
	defer func() { managerDigest, serviceDigest, version = "", "", "" }()
	args := []string{"setup", f.UID, f.GID, "fnos-router", "fnos-router", f.Dest, f.Data, ""}
	if c, e := parse(args); e != nil || c.identity != f {
		t.Fatal("valid enrollment rejected")
	}
	for _, tc := range []struct {
		slot  int
		value string
	}{{1, "0"}, {2, "4294967295"}, {1, "0123"}, {2, "1;id"}, {3, "root"}, {4, "users"}, {5, "/tmp/fnos-router/target"}, {6, "/vol1/@appdata/../fnos-router"}, {7, "0;id"}, {0, "exec"}} {
		edited := slices.Clone(args)
		edited[tc.slot] = tc.value
		if _, err := parse(edited); err == nil {
			t.Errorf("accepted noncanonical field %v", tc)
		}
	}
	for _, bad := range [][]string{args[:7], append(args, "extra")} {
		if _, err := parse(bad); err == nil {
			t.Error("accepted wrong argument count")
		}
	}
	if os.Getuid() != 0 && run() == nil {
		t.Error("controller accepted a nonroot process")
	}
}

func TestRepairDataBoundary(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("unprivileged owner fixture only")
	}
	c := call{identity: fixture()}
	c.UID, c.GID = strconv.Itoa(os.Geteuid()), strconv.Itoa(os.Getegid())
	c.Data = t.TempDir()
	if err := os.WriteFile(filepath.Join(c.Data, "owned"), []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := c.repairData(); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("owned", filepath.Join(c.Data, "link")); err != nil {
		t.Fatal(err)
	}
	if c.repairData() == nil {
		t.Fatal("accepted a data symlink")
	}
}

func TestManualSeparation(t *testing.T) {
	t.Setenv("TRIM_API_TOKEN", "secret-api-value")
	t.Setenv("BASH_ENV", "do-not-load")
	c := call{identity: fixture()}
	for _, action := range []string{"setup", "stop", "start", "manager-pid"} {
		cmd, err := c.managerCommand(context.Background(), action)
		if err != nil {
			t.Fatal(err)
		}
		prefix := []string{"/usr/bin/setpriv", "--reuid=1234", "--regid=2345", "--clear-groups", "--bounding-set=-all", "--inh-caps=-all", "--ambient-caps=-all", "--no-new-privs", "/bin/bash", "-p", "-c"}
		if !slices.Equal(cmd.Args[:len(prefix)], prefix) {
			t.Fatal("privilege drop changed")
		}
		args, env := strings.Join(cmd.Args, " "), strings.Join(cmd.Env, " ")
		if strings.Contains(env, "secret-api-value") || strings.Contains(env, "BASH_ENV") || strings.Contains(env, "wizard_control_key") {
			t.Fatal("secret or environment crossed privilege boundary")
		}
		for _, word := range []string{"FNOS_MANAGER_PROFILE=manual-admin", "--runtime lxc --socket", "--gateway-prefix /app/fnos-router", c.Manager} {
			if !strings.Contains(args, word) {
				t.Fatalf("missing %s", word)
			}
		}
		if strings.Contains(args, "--listen") || strings.Contains(args, "--enable-live") {
			t.Fatal("unsafe manager options")
		}
	}
	if _, e := c.managerCommand(context.Background(), "exec"); e == nil {
		t.Fatal("unknown action accepted")
	}
	s := (machine{call: c}).serviceCommand("5678")
	if !slices.Equal(s.Args, []string{binary, "serve", c.UID, c.GID, "5678", c.Manager}) || !slices.Equal(s.Env, []string{safePath, "LC_ALL=C"}) || s.Dir != "/" || len(s.ExtraFiles) > 0 {
		t.Fatal("noncanonical service launch")
	}
}

// The package-user portion executes as this test account, with a disposable
// fake target. It checks setup/stop and refuses an unpinned executable. No
// listener, setpriv, host installation or privileged invocation is used.
func TestPackageLifecycleFixture(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("unprivileged fixture only")
	}
	root := filepath.Join(t.TempDir(), "fnos-router")
	dest, store := root+"/target", root+"/var"
	for _, d := range []string{dest + "/server", store} {
		if err := os.MkdirAll(d, 0700); err != nil {
			t.Fatal(err)
		}
	}
	script, err := managerScript(fixture().Manager)
	if err != nil {
		t.Fatal(err)
	}
	simulate := func(action string, want bool) {
		cmd := exec.Command("/bin/bash", "-p", "-c", script, "fixture", action)
		cmd.Env = []string{safePath, "LC_ALL=C", "TRIM_APPNAME=fnos-router", "TRIM_APPDEST=" + dest, "TRIM_PKGVAR=" + store, "TRIM_APP_STATUS=INSTALL", "wizard_control_key=ignored"}
		log, err := cmd.CombinedOutput()
		if (err == nil) != want {
			t.Fatalf("fixture %s: %v (%s)", action, err, log)
		}
	}
	simulate("setup", true)
	simulate("stop", true)
	simulate("manager-pid", false)
	stub := dest + "/server/router-manager"
	if e := os.WriteFile(stub, []byte("#!/bin/bash\nexit 0\n"), 0755); e != nil {
		t.Fatal(e)
	}
	simulate("start", false)
	if !missing(dest+"/app.sock") || !missing(store+"/.manager/pid") {
		t.Fatal("unexpected launch")
	}
	if _, e := os.Lstat(store + "/management.key"); !os.IsNotExist(e) {
		t.Error("management key file should not be created")
	}
	raw, e := os.ReadFile(store + "/.manager/lifecycle")
	if e != nil || string(raw) != "fresh\n" {
		t.Error("failed start modified lifecycle")
	}
}

type model struct {
	saved  record
	events []string
	fail   string
}

func (m *model) event(e string) bool { m.events = append(m.events, e); return m.fail != e }
func (m *model) manager(a string) (string, error) {
	if !m.event(a) {
		return "", refused
	}
	if m.fail == "bad-pid" {
		return "1", nil
	}
	return "5678", nil
}
func (m *model) containers() error {
	if !m.event("containers") {
		return refused
	}
	return nil
}
func (m *model) containersStopped() bool { return m.event("rescan") }
func (m *model) quiet() bool             { return m.event("quiet") }
func (m *model) save(s record) error {
	if !m.event("write:" + s.Phase) {
		return refused
	}
	m.saved = s
	return nil
}
func (m *model) launch(s record) (record, error) {
	if !m.event("spawn") {
		return record{}, refused
	}
	s.Receipt, s.PID = "reply.23456", 4567
	return s, nil
}
func (m *model) running(record) bool { return m.event("ready") }
func (m *model) drained(record) bool { return m.event("drain") }
func (m *model) release(record) error {
	if !m.event("release") {
		return refused
	}
	return nil
}

func TestManualLifecycle(t *testing.T) {
	f := fixture()
	c := call{identity: f}
	m := new(model)
	for _, step := range []struct{ action, phase string }{{"setup", "idle"}, {"start", "active"}, {"status", "active"}, {"start", "active"}, {"restart", "active"}, {"stop", "idle"}, {"stop", "idle"}, {"start", "active"}, {"seal-upgrade", "upgrade"}, {"seal-upgrade", "upgrade"}, {"stop", "upgrade"}, {"upgrade_callback", "idle"}, {"start", "active"}, {"retire", "retired"}} {
		c.action = step.action
		if c.action == "upgrade_callback" {
			c.previous = c.Version
			c.Version = "1.1.7"
			c.Service = strings.Repeat("e", 64)
		}
		if transition(c, m.saved, m) != nil || m.saved.Phase != step.phase {
			t.Fatalf("failed %v; calls %q", step, m.events)
		}
		b, _ := json.Marshal(m.saved)
		if got, e := decode(b); e != nil || got != m.saved {
			t.Fatal("invalid durable record")
		}
	}
	if strings.Count(strings.Join(m.events, " "), "spawn") != 4 {
		t.Fatal("repeated start respawned service")
	}
	c.action = "start"
	if transition(c, m.saved, m) == nil {
		t.Fatal("retired enrollment reused")
	}
}

func TestManualFailureSeals(t *testing.T) {
	f := fixture()
	idle := record{identity: f, Phase: "idle"}
	active := record{identity: f, Phase: "active", Peer: "5678", PID: 4567, Receipt: "reply.23456"}
	for _, a := range []string{"stop", "restart", "seal-upgrade", "retire"} {
		for _, fail := range []string{"containers", "stop", "drain", "rescan", "quiet", "write:drained", "write:idle", "release"} {
			m := &model{saved: active, fail: fail}
			if transition(call{identity: f, action: a}, active, m) == nil || m.saved.Phase == "retired" || m.saved.Phase == "upgrade" || slices.Contains(m.events, "spawn") {
				t.Fatalf("action %s accepted failure %s", a, fail)
			}
		}
	}
	for _, fail := range []string{"quiet", "start", "manager-pid", "bad-pid", "write:launching", "spawn", "ready", "write:active"} {
		m := &model{saved: idle, fail: fail}
		if transition(call{identity: f, action: "start"}, idle, m) == nil || m.saved.Phase == "active" {
			t.Fatalf("accepted %s", fail)
		}
		if slices.Contains(m.events, "spawn") && (m.saved.Phase != "launching" || !slices.Contains(m.events, "stop")) {
			t.Fatal("ambiguous launch not held and manager stop not attempted")
		}
	}
	for _, action := range []string{"setup", "start", "restart", "stop", "retire", "seal-upgrade", "upgrade_callback", "status", "custom"} {
		h := &model{}
		if transition(call{identity: f, action: action}, record{identity: f, Phase: "launching"}, h) == nil || len(h.events) != 0 {
			t.Fatal("unknown launch reused: " + action)
		}
	}
	bad := f
	bad.GID = "2346"
	if transition(call{identity: bad, action: "start"}, idle, &model{}) == nil {
		t.Fatal("identity can drift")
	}
	if transition(call{identity: bad, action: "upgrade_callback", previous: f.Version}, record{identity: f, Phase: "upgrade"}, &model{}) == nil {
		t.Fatal("upgrade changed account")
	}
}

func TestCleanupFailureSealsNextHook(t *testing.T) {
	f := fixture()
	m := &model{saved: record{identity: f, Phase: "active", Peer: "5678", PID: 4567, Receipt: "reply.23456"}, fail: "release"}
	if transition(call{identity: f, action: "seal-upgrade"}, m.saved, m) == nil || m.saved.Phase != "drained" {
		t.Fatal("cleanup failure looked idle")
	}
	m.fail = ""
	for _, op := range []string{"start", "restart", "retire", "seal-upgrade", "upgrade_callback", "setup", "status"} {
		if transition(call{identity: f, action: op}, m.saved, m) == nil {
			t.Fatal("pending cleanup allowed " + op)
		}
	}
	if transition(call{identity: f, action: "stop"}, m.saved, m) != nil || m.saved.Phase != "idle" {
		t.Fatal("explicit double-checked stop did not recover")
	}
}

func TestManualRecordCanonical(t *testing.T) {
	s := record{identity: fixture(), Phase: "active", Peer: "5678", PID: 4567, Receipt: "reply.1234"}
	raw, _ := json.Marshal(s)
	for _, bad := range []string{string(raw) + "\n", string(raw[:len(raw)-1]) + `,"Phase":"active"}`,
		strings.Replace(string(raw), "reply.1234", "../../key", 1), strings.Replace(string(raw), "active", "idle", 1),
		strings.Replace(string(raw), "5678", "0", 1), strings.Replace(string(raw), "active", "unlocked", 1)} {
		if _, e := decode([]byte(bad)); e == nil {
			t.Error("accepted an ambiguous or unsafe record")
		}
	}
}

func (m *model) installationStopped() bool { return m.event("stopped") }
func (m *model) prepareHost() error {
	if !m.event("prepare") {
		return refused
	}
	return nil
}

func TestReinstallAfterInterruptedUpgrade(t *testing.T) {
	old := record{identity: fixture(), Phase: "upgrade"}
	c := call{identity: old.identity, action: "setup"}
	c.Version = "1.1.7"
	c.Manager = strings.Repeat("e", 64)
	c.Service = strings.Repeat("f", 64)
	m := &model{saved: old}
	if err := transition(c, old, m); err != nil || m.saved != (record{identity: c.identity, Phase: "idle"}) ||
		!slices.Equal(m.events, []string{"quiet", "stopped", "prepare", "setup", "write:idle"}) {
		t.Fatalf("failed recovery %v %q", err, m.events)
	}
	for _, fail := range []string{"quiet", "stopped", "prepare", "setup", "write:idle"} {
		m := &model{saved: old, fail: fail}
		if transition(c, old, m) == nil || m.saved != old || slices.Contains(m.events, "containers") || slices.Contains(m.events, "spawn") {
			t.Fatalf("unsafe recovery on %q: %v", fail, m.events)
		}
	}
	for _, change := range []func(*call){
		func(b *call) { b.UID = "3210" }, func(b *call) { b.GID = "3210" },
		func(b *call) { b.Dest = "/vol2/@appcenter/fnos-router" }, func(b *call) { b.Data = "/vol2/@appdata/fnos-router" },
		func(b *call) { b.previous = old.Version }, func(b *call) { b.Version = old.Version }, func(b *call) { b.Version = "0.1.7" },
	} {
		bad := c
		change(&bad)
		m := &model{saved: old}
		if transition(bad, old, m) == nil || len(m.events) > 0 {
			t.Fatal("accepted incompatible reinstall")
		}
	}
	for _, phase := range []string{"active", "drained", "idle", "launching"} {
		stale := old
		stale.Phase = phase
		m := &model{saved: stale}
		if transition(c, stale, m) == nil || len(m.events) != 0 {
			t.Fatal("accepted " + phase)
		}
	}
}

func TestRetireSealedUpgrade(t *testing.T) {
	s := record{identity: fixture(), Phase: "upgrade"}
	c := call{identity: s.identity, action: "retire"}
	for _, fail := range []string{"quiet", "stopped", "write:retired", ""} {
		m := &model{saved: s, fail: fail}
		err := transition(c, s, m)
		if fail == "" && (err != nil || m.saved.Phase != "retired") || fail != "" && (err == nil || m.saved != s) {
			t.Errorf("retire %q: %v, phase %s", fail, err, m.saved.Phase)
		}
	}
}

func TestSealedUpgradeCallback(t *testing.T) {
	old := fixture()
	old.Version = "1.1.6"
	sealed := record{identity: old, Phase: "upgrade"}
	c := call{identity: old, action: "upgrade_callback", previous: old.Version}
	c.Version = "1.1.7"
	c.Manager = strings.Repeat("e", 64)
	c.Service = strings.Repeat("f", 64)
	for _, fail := range []string{"quiet", "stopped", "prepare", "write:idle", ""} {
		m := &model{saved: sealed, fail: fail}
		err := transition(c, sealed, m)
		if fail == "" {
			if err != nil || m.saved != (record{identity: c.identity, Phase: "idle"}) || !slices.Equal(m.events, []string{"quiet", "stopped", "prepare", "write:idle"}) {
				t.Fatalf("upgrade did not complete: %v %v", err, m.events)
			}
		} else if err == nil || m.saved != sealed {
			t.Fatalf("lost seal at %s", fail)
		}
	}
	for _, prev := range []string{"", "1.0.2"} {
		bad := c
		bad.previous = prev
		m := &model{saved: sealed}
		if transition(bad, sealed, m) == nil || len(m.events) > 0 {
			t.Fatal("accepted wrong source version")
		}
	}
}

func TestConcurrentStatusLocks(t *testing.T) {
	dir := t.TempDir()
	open := func() *os.File {
		f, err := os.Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.Close() })
		return f
	}
	first, second, writer := open(), open(), open()
	if lifecycleLock(first, "status", 0) != nil || lifecycleLock(second, "status", 0) != nil {
		t.Fatal("concurrent probes must both acquire read locks")
	}
	for _, op := range []string{"start", "stop", "restart", "seal-upgrade", "upgrade_callback", "setup", "retire"} {
		if lifecycleLock(writer, op, 0) != syscall.EWOULDBLOCK {
			t.Fatal("writer overlapped active probes", op)
		}
	}
	first.Close()
	second.Close()
	if lifecycleLock(writer, "start", 0) != nil || lifecycleLock(open(), "status", 0) != syscall.EWOULDBLOCK {
		t.Fatal("writer did not exclude a reader")
	}
}

func TestMaintenanceExcludesNewAndInFlightCommands(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	writer, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	inflight, err := lxcroot.BeginOperation(dir)
	if err != nil {
		t.Fatal(err)
	}
	if lifecycleLock(writer, "stop", 0) != syscall.EWOULDBLOCK {
		t.Fatal("maintenance accepted an in-flight command")
	}
	inflight.Close()
	if err := lifecycleLock(writer, "seal-upgrade", 0); err != nil {
		t.Fatal(err)
	}
	if op, err := lxcroot.BeginOperation(dir); err == nil {
		op.Close()
		t.Fatal("accepted start during upgrade")
	}
	writer.Close()
	op, err := lxcroot.BeginOperation(dir)
	if err != nil {
		t.Fatal("stuck gate", err)
	}
	op.Close()
}

func TestStatusRecheck(t *testing.T) {
	for _, tc := range []struct {
		stages  []string
		healthy bool
		log     string
	}{
		{[]string{""}, true, ""},
		{[]string{"manager-probe", ""}, true, "manager-probe recovered"},
		{[]string{"manager-probe", "manager-probe"}, false, "manager-probe unavailable"},
		{[]string{"manager-probe", "manager-identity"}, false, "manager-identity unavailable"},
		{[]string{"manager-identity"}, false, "manager-identity unavailable"},
		{[]string{"service-receipt"}, false, "service-receipt unavailable"},
		{[]string{"manager-timeout", ""}, true, "manager-timeout recovered"},
		{[]string{"gateway-transport", "gateway-transport", "gateway-transport"}, false, "gateway-transport unavailable"},
		{[]string{"gateway-connect", "gateway-timeout", ""}, true, "gateway-timeout recovered"},
		{[]string{"gateway-write", "gateway-response"}, false, "gateway-response unavailable"},
		{[]string{"gateway-transport", "manager-identity"}, false, "manager-identity unavailable"},
		{[]string{"manager-lease"}, false, "manager-lease unavailable"},
		{[]string{"manager-lock"}, false, "manager-lock unavailable"},
		{[]string{"manager-socket"}, false, "manager-socket unavailable"},
		{[]string{"gateway-response"}, false, "gateway-response unavailable"},
	} {
		i, logged := 0, ""
		got := checkStatus(func(context.Context) string { i++; return tc.stages[i-1] }, func(k, v string) { logged += k + " " + v })
		if got != tc.healthy || logged != tc.log || i != len(tc.stages) {
			t.Fatalf("unexpected probe result %v %q %d for %v", got, logged, i, tc.stages)
		}
	}
}
