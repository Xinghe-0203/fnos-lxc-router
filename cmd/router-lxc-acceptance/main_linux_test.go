// No network, installed application, real guest, control operation or VM.
// Substitute an in-memory RoundTripper and the read-only Inspect result.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"fnos-router/internal/lxclocal"
	"fnos-router/internal/lxcprobe"
)

var testPins = pins{digest([]byte("run")), digest([]byte("binary")), digest([]byte("source"))}

const guestID = "1234567890abcdef1234567890abcdef"
const fakeKey = "private-fixture-never-print-01234567"
const baseMS int64 = 1800000000000

func TestRolesAndLabMarker(t *testing.T) {
	if !permitted(true, 0, 0, 0, 0) || !permitted(false, 101, 101, 102, 102) {
		t.Fatal("valid role rejected")
	}
	for _, ids := range [][4]int{{0, 0, 1, 1}, {101, 0, 102, 102}, {101, 101, 0, 0}, {1, 1, 2, 3}} {
		for _, admin := range []bool{false, true} {
			if permitted(admin, ids[0], ids[1], ids[2], ids[3]) {
				t.Fatal("accepted mixed or elevated ids")
			}
		}
	}
	if permitted(false, 0, 0, 0, 0) || permitted(true, 101, 101, 102, 102) {
		t.Fatal("role crossover")
	}
	proc := "Uid:\t101 101 101 101\nGid:\t102 102 102 102\nGroups:\t102 103\nCapPrm:\t0000000000000000\nCapAmb:\t0000000000000000\nCapEff:\t0000000000000000\n"
	if !packageIDs(proc, 101, 102) {
		t.Fatal("package credentials rejected")
	}
	for _, s := range []string{"", strings.Replace(proc, "101 101", "101 0", 1), strings.Replace(proc, "102 102", "0 102", 1), strings.Replace(proc, "000", "010", 1), strings.Replace(proc, "103", "0", 1), proc + "Uid:\t0 0 0 0\n", strings.Replace(proc, "CapAmb:", "CapXXX:", 1)} {
		if packageIDs(s, 101, 102) {
			t.Fatal("privileged or ambiguous package manager")
		}
	}
	p := testPins
	line := fmt.Sprintf("%s %s %s %s 2000\n", markerSchema, p.launch, p.manager, p.rootfs)
	if got, e := parsePins(line, p.launch, 1000, 1500); e != nil || got != p {
		t.Fatal("valid pin rejected")
	}
	for _, s := range []string{line + "extra", strings.TrimSpace(line), strings.Replace(line, p.manager, p.rootfs, 1),
		strings.Replace(line, p.launch, p.rootfs, 1), strings.Replace(line, "2000", "1500", 1), strings.Replace(line, "2000", "5000", 1)} {
		if _, e := parsePins(s, p.launch, 1000, 1500); e == nil {
			t.Fatal("accepted stale or invalid marker")
		}
	}
	for _, args := range [][]string{{"probe", "off", p.launch}, {"probe", "--isolated-fnos-test-vm", "started", p.launch},
		{"runtime", "--isolated-fnos-test-vm", "off", p.launch}, {"runtime", "--live", "created", p.launch}, {"start", "--isolated-fnos-test-vm", "started", p.launch}} {
		if _, e := run(args, strings.NewReader("")); e != errUsage {
			t.Fatal("unexpected invocation")
		}
	}
}

func TestRejectLinkedOrOversizedSecret(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fixture")
	if err := os.WriteFile(path, []byte(fakeKey), 0600); err != nil {
		t.Fatal(err)
	}
	uid := uint32(os.Geteuid())
	b, _, err := private(path, uid, 0600, 129)
	if err != nil || !keyFormat.Match(b) {
		t.Fatal("private fixture rejected")
	}
	if _, _, err = private(path, uid, 0600, 5); err == nil {
		t.Fatal("oversized input")
	}
	if err = os.Symlink(path, path+".link"); err != nil {
		t.Fatal(err)
	}
	if _, _, err = private(path+".link", uid, 0600, 129); err == nil {
		t.Fatal("symlink accepted")
	}
	if err = os.Link(path, path+".other"); err != nil {
		t.Fatal(err)
	}
	if _, _, err = private(path, uid, 0600, 129); err == nil {
		t.Fatal("hard link accepted")
	}
}

type stub func(*http.Request) (*http.Response, error)

func (f stub) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestProbeIsReadOnlyAndCannotAssumeReadiness(t *testing.T) {
	network := []string{"ovs", "tun", "veth", "nf_tables", "nft_tproxy", "nft_socket",
		"nf_tables_inet", "ip_multiple_tables", "nf_conntrack", "nft_ct", "nf_nat", "nft_chain_nat", "nft_redir", "nft_fib_inet"}
	modes := []string{"off", "open", "ready", "known-missing", "missing-auth", "key-only", "partial-report", "wrong-key", "echo", "network-error", "incus", "missing-tool",
		"plain", "missing-protocol", "stale", "demo", "wrong-switch", "busy", "stale-guest", "incomplete", "direct-control", "unexpected-probe",
		"missing-client-check", "duplicate", "legacy-report"}
	for _, id := range network {
		modes = append(modes, "omit/"+id, "optional/"+id)
	}
	for _, mode := range modes {
		t.Run(mode, func(t *testing.T) {
			calls := 0
			rt := stub(func(r *http.Request) (*http.Response, error) {
				calls++
				path := strings.TrimPrefix(r.URL.String(), prefix)
				if r.Method != "GET" || r.Body != nil || path != "status" && path != "instances" && path != "lxc/review" {
					t.Fatal("unexpected target or mutation")
				}
				code := 200
				media := "application/json; charset=utf-8"
				var value any
				switch {
				case r.Header.Get("X-Trim-Isadmin") != "true":
					if r.Header.Get("Authorization") != "" && r.Header.Get("X-Trim-Isadmin") != "false" {
						t.Fatal("key sent with unspecified identity")
					}
					code = 403
					if mode == "missing-auth" || mode == "key-only" && r.Header.Get("Authorization") == "Bearer "+fakeKey {
						code = 200
					}
				case r.Header.Get("Authorization") != "Bearer "+fakeKey:
					code = 401
					if mode == "wrong-key" && r.Header.Get("Authorization") != "" {
						code = 200
					}
				case path == "status":
					if mode == "network-error" {
						return nil, errors.New(fakeKey)
					}
					when := time.Now()
					if mode == "stale" {
						when = when.Add(-31 * time.Second)
					}
					checks := []lxcprobe.Check{{ID: "incus-api", Optional: true, Status: "unknown"}}
					if mode != "missing-client-check" {
						checks = append(checks, lxcprobe.Check{ID: "incus-client", Optional: true, Status: "missing"})
					}
					for _, id := range []string{"lxc-start", "lxc-info", "lxc-stop", "lxc-attach", "userns", "netns", "cgroup2"} {
						if mode == "missing-tool" && id == "lxc-info" {
							continue
						}
						checks = append(checks, lxcprobe.Check{ID: id, Status: "available", OK: true})
					}
					positive := mode == "ready" || mode == "legacy-report" || strings.HasPrefix(mode, "omit/") || strings.HasPrefix(mode, "optional/")
					for _, id := range network {
						if mode == "legacy-report" && id == "nf_tables_inet" {
							break // Earlier reports ended before Firewall4.
						}
						if mode == "partial-report" || mode == "omit/"+id {
							continue
						}
						c := lxcprobe.Check{ID: id, Status: "available", OK: true, Optional: mode == "optional/"+id}
						if mode == "known-missing" && id == "nft_ct" {
							c.Status, c.OK = "missing", false
						} else if !positive && mode != "known-missing" {
							c.Status, c.OK = "unknown", false
						}
						checks = append(checks, c)
					}
					if mode == "duplicate" {
						checks = append(checks, checks[len(checks)-1])
					}
					if mode == "incus" {
						checks[0].OK = true
						checks[0].Status = "available"
					}
					if mode == "plain" {
						media = "text/plain"
					}
					if mode == "echo" {
						checks[1].Detail = fakeKey
					}
					value = map[string]any{"demo": mode == "demo", "live": false, "runtime": "lxc", "observedAt": when,
						"report": lxcprobe.Report{Arch: "amd64", Backend: "lxc", Ready: positive || mode == "incomplete", Checks: checks}}
				case path == "instances":
					i := map[string]any{"runtime": "lxc", "reviewProtocol": "local-once/v1", "instanceControl": "unavailable",
						"instances": []string{}, "guest": map[string]string{"source": "none", "state": "unknown"}}
					if mode == "missing-protocol" {
						delete(i, "reviewProtocol")
					}
					if mode == "stale-guest" {
						i["guest"] = map[string]string{"source": "operator-snapshot", "state": "running"}
					}
					if mode == "direct-control" {
						i["instanceControl"] = "available"
					}
					value = i
				default:
					enabled := mode == "open" || mode == "wrong-switch"
					reason := "not-configured"
					if enabled {
						reason = "local-review-required"
					}
					if mode == "busy" {
						reason = "busy"
					}
					if mode == "unexpected-probe" {
						code = 404
					}
					value = map[string]any{"available": enabled, "reason": reason}
				}
				if value == nil {
					value = map[string]string{"error": "denied"}
				}
				b, _ := json.Marshal(value)
				headers := http.Header{"Content-Type": {media}, "Cache-Control": {"no-store"}, "X-Content-Type-Options": {"nosniff"}}
				return &http.Response{StatusCode: code, Header: headers, Body: io.NopCloser(bytes.NewReader(b))}, nil
			})
			ready, err := checkManager(t.Context(), rt, []byte(fakeKey), mode == "open")
			good := mode == "open" || mode == "off" || mode == "ready" || mode == "known-missing"
			if (err == nil) != good || ready != (mode == "ready") || good && calls != 18 || err != nil && strings.Contains(err.Error(), fakeKey) {
				t.Fatalf("wrong probe result (%d requests)", calls)
			}
		})
	}
}

func sample(phase string, now int64) (lxclocal.Evidence, receipt) {
	a := actions[phase]
	s := lxclocal.Status{ID: guestID, Identity: sha256.Sum256([]byte("private identity")), State: a.state, Revision: a.revision}
	e := lxclocal.Evidence{Status: s, NoNIC: true, RootfsSHA256: testPins.rootfs, Mapping: lxclocal.Mapping{UIDBase: 100000, GIDBase: 200000}}
	if s.State == "running" {
		e.PID = 1234
		e.InitGeneration = sha256.Sum256([]byte("private init generation"))
	}
	return e, receipt{"native-lxc", a.action, a.state, hex.EncodeToString(s.Identity[:]), a.revision, now - 50, "root"}
}
func watch(phase string, e lxclocal.Evidence, a receipt, now int64) (record, error) {
	b := new(bytes.Buffer)
	fmt.Fprintln(b, guestID)
	if phase != "stable" {
		_ = json.NewEncoder(b).Encode(a)
	}
	return observe(context.Background(), testPins, phase, bufio.NewReader(b), func(_ context.Context, id string) (lxclocal.Evidence, error) {
		if id != guestID {
			return lxclocal.Evidence{}, errors.New("unexpected target")
		}
		return e, nil
	}, func() time.Time { return time.UnixMilli(now) })
}

func TestReceiptDoesNotReplaceReadback(t *testing.T) {
	for _, mode := range []string{"foreign-id", "rootfs", "wrong-role", "other-backend", "edited", "wrong-state", "no-pid", "no-generation", "nic", "mapping",
		"replayed", "future", "old", "different-action", "revision-jump"} {
		t.Run(mode, func(t *testing.T) {
			e, a := sample("started", baseMS)
			switch mode {
			case "foreign-id":
				e.ID = strings.Repeat("b", 32)
			case "rootfs":
				e.RootfsSHA256 = testPins.manager
			case "wrong-role":
				a.Operator = "package-user"
			case "other-backend":
				a.Source = "incus"
			case "edited":
				a.Identity = testPins.manager
			case "wrong-state":
				e.State = "stopped"
			case "no-pid":
				e.PID = 0
			case "no-generation":
				e.InitGeneration = [32]byte{}
			case "nic":
				e.NoNIC = false
			case "mapping":
				e.Mapping.GIDBase = 0
			case "replayed":
				a.Revision = 2
			case "future":
				a.At = baseMS + 1
			case "old":
				a.At = baseMS - 60000
			case "different-action":
				a.Action = "stop"
			case "revision-jump":
				e.Revision = 5
			}
			if _, err := watch("started", e, a, baseMS); err == nil {
				t.Fatal("accepted unconfirmed evidence")
			}
		})
	}
}

func trace(t *testing.T) []record {
	t.Helper()
	var rows []record
	at := baseMS
	for _, phase := range order {
		at += 1000
		if phase == "stable" {
			at += 30000
		}
		if isProbe(phase) {
			m := &managerProof{testPins.manager, digest([]byte("lease")), digest([]byte("inode")), "package-user", true,
				phase != "off" && phase != "closed", false}
			rows = append(rows, record{traceSchema, testPins.launch, phase, at, m, nil})
			continue
		}
		e, a := sample(phase, at)
		row, err := watch(phase, e, a, at)
		if err != nil {
			t.Fatal(err)
		}
		rows = append(rows, row)
	}
	return rows
}
func wire(rows []record) string {
	var b bytes.Buffer
	for _, r := range rows {
		_ = json.NewEncoder(&b).Encode(r)
	}
	return b.String()
}
func verify(t *testing.T, data string, want int) {
	t.Helper()
	var out, errOut bytes.Buffer
	p := testPins
	got := cli([]string{"verify", p.launch, p.manager, p.rootfs}, strings.NewReader(data), &out, &errOut)
	if got != want || errOut.Len() != 0 || !strings.Contains(out.String(), `"releaseAuthorized":false`) || strings.Contains(out.String(), guestID) || strings.Contains(out.String(), fakeKey) {
		t.Fatalf("unexpected exit or failure output (code %d)", got)
	}
	if got == 0 && (!strings.Contains(out.String(), "offline_records_consistent_only") || !strings.Contains(out.String(), `"hostPreflightAllSamples":false`)) {
		t.Fatal("overstated offline evidence")
	}
}
func TestTraceOrderingPinsAndPrivacy(t *testing.T) {
	good := trace(t)
	s := wire(good)
	if strings.Contains(s, guestID) || strings.Contains(s, "100000,") || strings.Contains(s, `"pid"`) {
		t.Fatal("private identifiers escaped")
	}
	verify(t, s, 0)
	for i := range good {
		verify(t, wire(good[:i]), 3)
	}
	for _, bad := range []string{s + "{}\n", s[:len(s)-1], strings.Replace(s, `{"schema"`, `{"schema":"wrong","schema"`, 1),
		strings.Replace(s, `{"schema"`, `{"extra":"`+fakeKey+`","schema"`, 1), strings.Repeat("x", 2049) + "\n"} {
		verify(t, bad, 3)
	}
	for _, mutate := range []func([]record){
		func(r []record) { r[8].Manager.Account = "root" },
		func(r []record) { r[4].Native.Operator = "package-user" },
		func(r []record) { r[3].Manager.Lease = testPins.manager },
		func(r []record) { r[1].Manager.Key = testPins.launch },
		func(r []record) { r[0].Manager.Visible = true },
		func(r []record) { r[8].Manager.Auth = false },
		func(r []record) { r[2].Native.Subject = testPins.manager },
		func(r []record) { r[2].Native.Receipt = r[4].Native.Receipt },
		func(r []record) { r[2].Native.ReceiptAt = r[1].At },
		func(r []record) { r[4].Native.Rootfs = testPins.manager },
		func(r []record) { r[5].Native.Process = testPins.manager },
		func(r []record) { r[5].At = r[4].At + 29999 },
		func(r []record) { r[7].Native.NoNIC = false },
		func(r []record) { r[7].Native.State = "unknown" },
		func(r []record) { r[7].Native.Revision = 6 },
		func(r []record) { r[8].Launch = testPins.rootfs },
		func(r []record) { r[8].At = r[0].At + 3600001 },
		func(r []record) { r[0], r[1] = r[1], r[0] },
	} {
		rows := trace(t)
		mutate(rows)
		verify(t, wire(rows), 3)
	}
}

func TestTraceRequiresSameInitGenerationAndRejectsOldSchema(t *testing.T) {
	rows := trace(t)
	verify(t, wire(rows), 0)
	started, _ := sample("started", rows[4].At)
	stable, receipt := sample("stable", rows[5].At)
	if started.InitGeneration != stable.InitGeneration || started.PID != stable.PID ||
		rows[4].Native.Process != rows[5].Native.Process {
		t.Fatal("the same checked generation must yield the same trace tag")
	}
	if strings.Contains(wire(rows), hex.EncodeToString(started.InitGeneration[:])) {
		t.Fatal("exposed the unscoped native token")
	}

	stable.InitGeneration = sha256.Sum256([]byte("different init, same host PID and guest identity"))
	reused, err := watch("stable", stable, receipt, rows[5].At)
	if err != nil || reused.Native.Subject != rows[5].Native.Subject ||
		reused.Native.Process == rows[4].Native.Process {
		t.Fatal("a different verified generation behind the same PID needs a different tag")
	}
	rows[5] = reused
	verify(t, wire(rows), 3)

	for _, onlyOld := range []bool{false, true} {
		rows = trace(t)
		for i := range rows {
			if onlyOld || i == 5 {
				rows[i].Schema = "fnos-lxc-lab/v1"
			}
		}
		verify(t, wire(rows), 3)
	}

	stopped, receipt := sample("stopped", baseMS)
	stopped.InitGeneration = started.InitGeneration
	if _, err := watch("stopped", stopped, receipt, baseMS); err == nil {
		t.Fatal("accepted stale running token on stopped evidence")
	}
}

func TestPrivateRuntimeInputAndCancellation(t *testing.T) {
	idLine := guestID + "\n"
	owner := uint32(os.Geteuid())
	if _, err := operatorInput(strings.NewReader(idLine), owner); err == nil {
		t.Fatal("loose input reader accepted")
	}
	path := filepath.Join(t.TempDir(), "input")
	if err := os.WriteFile(path, []byte(idLine), 0600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err = operatorInput(f, owner+1); err == nil {
		t.Fatal("wrong owner accepted")
	}
	r, err := operatorInput(f, owner)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	fail := func(context.Context, string) (lxclocal.Evidence, error) {
		t.Fatal("inspected after cancel or invalid receipt")
		return lxclocal.Evidence{}, nil
	}
	if _, err = observe(ctx, testPins, "stable", r, fail, time.Now); err == nil {
		t.Fatal("canceled readback accepted")
	}
	for _, bad := range []string{"", "unexpected\n", idLine + "{}\n", idLine + idLine, idLine + "{\"action\":\"start\"}\n"} {
		if _, err = observe(t.Context(), testPins, "started", bufio.NewReader(strings.NewReader(bad)), fail, time.Now); err == nil {
			t.Fatal("malformed receipt accepted")
		}
	}
}
