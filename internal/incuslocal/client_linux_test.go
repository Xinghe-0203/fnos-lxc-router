package incuslocal

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
)

const (
	testUUID = "c0362aa3-ea55-4a96-b169-2b70b0b65dd4"
	opUUID   = "a5c0ffc0-8748-4d34-8e9b-169fed784b4e"
	opPath   = "/1.0/operations/" + opUUID
	testMap  = `[{"Isuid":true,"Isgid":false,"Hostid":165536,"Nsid":0,"Maprange":65536},{"Isuid":false,"Isgid":true,"Hostid":165536,"Nsid":0,"Maprange":65536}]`
)

func reservation() Record {
	return Record{Version: 1, ID: strings.Repeat("a", 32), Secret: strings.Repeat("b", 64), Fingerprint: strings.Repeat("c", 64), Pool: "local-1"}
}

func bound() Record { r := reservation(); r.UUID = testUUID; return r }

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

type object = map[string]any

// This model does not dial any socket. It deliberately emits independently
// assembled Incus wire objects rather than reflecting the client's structs.
type daemon struct {
	t                                  *testing.T
	exists, running, volume, tookStart bool
	requests                           int
	changes                            []string
	waits                              int
	hook                               func(path string, m object)
}

func setup(t *testing.T, exists bool) (*Client, *daemon) {
	d := &daemon{t: t, exists: exists}
	client := New()
	client.transport = roundTrip(d.serve)
	return client, d
}

func response(code int, body any) *http.Response {
	buf, err := json.Marshal(body)
	if err != nil {
		panic(err)
	}
	return &http.Response{StatusCode: code, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(string(buf)))}
}

func missing() *http.Response {
	return response(404, object{"type": "error", "error_code": 404, "error": "internal: must not leak"})
}

func projectConfig() map[string]string {
	return map[string]string{
		"restricted": "true", "features.images": "true", "features.profiles": "true", "features.storage.volumes": "true",
		"restricted.devices.nic": "block", "restricted.containers.privilege": "isolated",
	}
}

func fixtureConfig() map[string]string {
	return map[string]string{
		"user.fnos-router.owner": "9f75811b5cea6c6b40e89e26748bd36e50dd549c34fdc2679c8a11fb48384436",
		"boot.autostart":         "false", "security.privileged": "false", "security.nesting": "false",
		"security.idmap.isolated": "true", "security.guestapi": "false", "security.protection.delete": "true",
		"limits.memory": "512MiB", "limits.cpu": "1", "limits.processes": "256",
	}
}

func fixtureDevices() devices {
	return devices{"root": {"type": "disk", "path": "/", "pool": "local-1"}}
}

func (d *daemon) guest() object {
	cfg := fixtureConfig()
	cfg["volatile.base_image"] = reservation().Fingerprint
	cfg["volatile.uuid"], cfg["volatile.uuid.generation"] = testUUID, testUUID
	cfg["volatile.idmap.next"], cfg["volatile.idmap.base"] = testMap, "165536"
	cfg["volatile.last_state.idmap"] = "[]"
	cfg["image.os"] = "OpenWrt"
	cfg["volatile.apply_template"] = "create"
	if d.tookStart || d.running {
		cfg["volatile.idmap.current"] = testMap
		cfg["volatile.last_state.idmap"] = testMap
	}
	code := 102
	if d.running {
		code = 103
	}
	return object{"name": reservation().Name(), "type": "container", "project": "fnos-router", "architecture": "x86_64",
		"profiles": []string{}, "devices": fixtureDevices(), "expanded_devices": fixtureDevices(),
		"config": cfg, "expanded_config": maps.Clone(cfg), "ephemeral": false, "stateful": false, "status_code": code}
}

func (d *daemon) operation() object {
	return object{"id": opUUID, "class": "task", "status_code": 103,
		"resources": object{"instances": []string{"/1.0/instances/" + reservation().Name() + "?project=fnos-router"}}}
}

func (d *daemon) serve(req *http.Request) (*http.Response, error) {
	d.t.Helper()
	d.requests++
	r := reservation()
	path := req.URL.Path
	q := "project=fnos-router"
	if path == opPath+"/wait" {
		q += "&timeout=6"
	}
	if req.URL.Scheme != "http" || req.URL.Host != "unix.socket" || req.URL.RawQuery != q || req.GetBody != nil {
		d.t.Fatalf("unexpected local endpoint or replayable request: %s", req.URL)
	}
	if req.Method != http.MethodGet {
		return d.mutation(req)
	}
	var m object
	switch path {
	case "/1.0":
		m = object{"auth": "trusted", "api_version": "1.0", "api_extensions": []string{
			"instances", "projects", "projects_restrictions", "instance_all_projects", "id_map",
			"storage", "image_types", "restrict_dev_incus", "container_protection_delete"},
			"environment": object{"project": "fnos-router", "server": "incus", "server_clustered": false,
				"kernel": "Linux", "kernel_architecture": "x86_64", "architectures": []string{"x86_64", "i686"}}}
	case "/1.0/projects/fnos-router":
		m = object{"name": "fnos-router", "config": projectConfig()}
	case "/1.0/images/" + r.Fingerprint:
		m = object{"type": "container", "fingerprint": r.Fingerprint, "size": 128, "architecture": "x86_64",
			"cached": false, "auto_update": false, "properties": map[string]string{"os": "OpenWrt"}, "profiles": []string{"default"}}
	case "/1.0/storage-pools/local-1":
		m = object{"name": "local-1", "status": "Created", "driver": "btrfs"}
	case "/1.0/storage-pools/local-1/volumes/container/" + r.Name():
		if !d.volume {
			return missing(), nil
		}
		m = object{"name": r.Name()}
	case "/1.0/instances/" + r.Name():
		if !d.exists {
			return missing(), nil
		}
		m = d.guest()
	case "/1.0/instances/" + r.Name() + "/state":
		m = object{"pid": 0, "network": nil, "status_code": 102}
		if d.running {
			m = object{"pid": 1025, "network": object{"lo": object{"type": "loopback", "host_name": ""}}, "status_code": 103}
		}
	case opPath + "/wait":
		d.waits++
		m = d.operation()
		if d.waits%2 == 0 {
			m["status_code"] = 200
		}
	default:
		d.t.Fatalf("unexpected GET %s", req.URL)
	}
	if d.hook != nil {
		d.hook(path, m)
	}
	return response(200, object{"type": "sync", "status_code": 200, "metadata": m}), nil
}

func (d *daemon) mutation(req *http.Request) (*http.Response, error) {
	d.t.Helper()
	if req.Header.Get("Content-Type") != "application/json" {
		d.t.Fatal("not JSON")
	}
	data, err := io.ReadAll(req.Body)
	if err != nil || strings.Contains(string(data), reservation().Secret) {
		d.t.Fatal("invalid or non-private payload")
	}
	var got object
	if json.Unmarshal(data, &got) != nil {
		d.t.Fatal("bad body")
	}
	var want object
	switch {
	case req.Method == "POST" && req.URL.Path == "/1.0/instances":
		want = object{"name": reservation().Name(), "type": "container", "ephemeral": false, "stateful": false,
			"start": false, "profiles": []string{}, "devices": fixtureDevices(), "config": fixtureConfig(),
			"source": object{"type": "image", "fingerprint": reservation().Fingerprint}}
		d.changes = append(d.changes, "create")
		d.exists = true
	case req.Method == "PUT" && req.URL.Path == "/1.0/instances/"+reservation().Name()+"/state":
		action, _ := got["action"].(string)
		if action != "stop" && action != "start" {
			d.t.Fatalf("unexpected action: %s", action)
		}
		want = object{"action": action, "timeout": 30, "force": false, "stateful": false}
		d.changes = append(d.changes, action)
		d.running = action == "start"
		d.tookStart = d.tookStart || d.running
	default:
		d.t.Fatalf("unexpected mutation %s %s", req.Method, req.URL)
	}
	expected, _ := json.Marshal(want)
	var normalized object
	json.Unmarshal(expected, &normalized)
	if !reflect.DeepEqual(got, normalized) {
		d.t.Fatalf("unexpected %s payload", req.Method)
	}
	op := d.operation()
	if d.hook != nil {
		d.hook(req.URL.Path, op)
	}
	resp := response(202, object{"type": "async", "status_code": 100, "operation": opPath, "metadata": op})
	resp.Header.Set("Location", opPath)
	return resp, nil
}

func TestReservationAndMarker(t *testing.T) {
	r := reservation()
	if strings.Contains(fmt.Sprintf("%v %+v %#v", r, r, r), r.Secret) {
		t.Fatal("record formatting exposed the secret")
	}
	encoded, err := json.Marshal(r)
	var restored Record
	if err != nil || json.Unmarshal(encoded, &restored) != nil || restored != r {
		t.Fatal("private record did not survive a JSON round-trip")
	}
	if r.Validate() != nil || r.Name() != "fnos-router-"+strings.Repeat("a", 32) || r.Marker() != fixtureConfig()[ownerKey] || bound().Marker() != r.Marker() {
		t.Fatal("unstable ownership marker")
	}
	for _, key := range []string{"ID", "Secret", "Fingerprint", "Pool"} {
		changed := r
		reflect.ValueOf(&changed).Elem().FieldByName(key).SetString("d" + reflect.ValueOf(r).FieldByName(key).String()[1:])
		if changed.Marker() == r.Marker() {
			t.Fatalf("marker does not bind %s", key)
		}
	}
	fresh, err := Reserve(r.Fingerprint, r.Pool)
	if err != nil || fresh.Validate() != nil || fresh.UUID != "" {
		t.Fatal("fresh reservation failed")
	}
	other, err := Reserve(r.Fingerprint, r.Pool)
	if err != nil || fresh.ID == other.ID || fresh.Secret == other.Secret {
		t.Fatal("reused identity")
	}
	for _, input := range []string{"", "local/child", "..", "-test", strings.Repeat("a", 64), "test?x", "a\n"} {
		if _, err := Reserve(r.Fingerprint, input); !errors.Is(err, ErrRecord) {
			t.Fatalf("accepted pool %q", input)
		}
	}
	for _, input := range []string{"", strings.ToUpper(r.Fingerprint), r.Fingerprint[1:], "alias", strings.Repeat("0", 64)} {
		if _, err := Reserve(input, r.Pool); !errors.Is(err, ErrRecord) {
			t.Fatal("accepted noncanonical SHA-256")
		}
	}
}

func TestLifecycle(t *testing.T) {
	ctx := t.Context()
	c, d := setup(t, false)
	r := reservation()
	st, err := c.CreateOffline(ctx, r)
	if err != nil || st != (Status{ID: r.ID, Name: r.Name(), UUID: testUUID, Arch: "x86_64", State: "stopped"}) {
		t.Fatalf("create: %+v %v", st, err)
	}
	if got, err := c.Inspect(ctx, r); err != nil || got != st {
		t.Fatalf("unbound inspection: %+v %v", got, err)
	}
	if _, err := c.StartOffline(ctx, r); !errors.Is(err, ErrRecord) {
		t.Fatal("unbound start")
	}
	r.UUID = st.UUID
	if _, err := c.CreateOffline(ctx, r); !errors.Is(err, ErrRecord) {
		t.Fatal("reused bound record")
	}
	running, err := c.StartOffline(ctx, r)
	if err != nil || running.State != "running" {
		t.Fatalf("start: %+v %v", running, err)
	}
	if _, err := c.StartOffline(ctx, r); !errors.Is(err, ErrState) {
		t.Fatal("duplicate start")
	}
	if got, err := c.Inspect(ctx, r); err != nil || got != running {
		t.Fatalf("inspection: %+v %v", got, err)
	}
	for range 2 {
		if got, err := c.Stop(ctx, r); err != nil || got != st {
			t.Fatalf("stop: %+v %v", got, err)
		}
	}
	if !slices.Equal(d.changes, []string{"create", "start", "stop"}) || d.waits != 6 {
		t.Fatalf("mutations: %v; waits: %d", d.changes, d.waits)
	}
	out, _ := json.Marshal(running)
	for _, key := range []string{r.Secret, r.Marker(), r.Fingerprint, r.Pool} {
		if strings.Contains(string(out), key) {
			t.Fatal("private information in status")
		}
	}
}

func TestInvalidRecordAndCancellationAreLocal(t *testing.T) {
	c, d := setup(t, false)
	for _, bad := range []func(*Record){
		func(r *Record) { r.Version = 0 }, func(r *Record) { r.ID = "../x" }, func(r *Record) { r.Secret = "" },
		func(r *Record) { r.Pool = "local?project=default" }, func(r *Record) { r.UUID = "unexpected" },
		func(r *Record) { r.Fingerprint = "local:image" },
	} {
		r := reservation()
		bad(&r)
		if _, err := c.Inspect(t.Context(), r); !errors.Is(err, ErrRecord) || r.Marker() != "" {
			t.Fatal("invalid record accepted")
		}
	}
	if _, err := c.Stop(t.Context(), reservation()); !errors.Is(err, ErrRecord) {
		t.Fatal("unbound stop")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := c.CreateOffline(ctx, reservation()); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if d.requests != 0 {
		t.Fatalf("%d unexpected calls", d.requests)
	}
}

func TestPreviouslyReservedNamesAreNotAdopted(t *testing.T) {
	for _, volume := range []bool{false, true} {
		c, d := setup(t, !volume)
		d.volume = volume
		if _, err := c.CreateOffline(t.Context(), reservation()); !errors.Is(err, ErrConflict) || len(d.changes) > 0 {
			t.Fatalf("collision: %v changes=%v", err, d.changes)
		}
	}
}

func TestCheckCreateOnlyReadsAndCannotAuthorizeDrift(t *testing.T) {
	c, d := setup(t, false)
	if err := c.CheckCreate(t.Context(), bound()); !errors.Is(err, ErrRecord) || d.requests != 0 {
		t.Fatalf("bound reservation: %v, calls=%d", err, d.requests)
	}
	r := reservation()
	if err := c.CheckCreate(t.Context(), r); err != nil || d.requests != 6 || len(d.changes) != 0 || d.exists {
		t.Fatalf("invalid preflight: %v, calls=%d, changes=%v", err, d.requests, d.changes)
	}
	// The original availability result is stale. The actual creation must
	// independently detect the newly occupied managed root volume.
	d.volume = true
	if _, err := c.CreateOffline(t.Context(), r); !errors.Is(err, ErrConflict) || len(d.changes) != 0 {
		t.Fatalf("stale approval: %v, changes=%v", err, d.changes)
	}
	if err := c.CheckCreate(t.Context(), r); !errors.Is(err, ErrConflict) || len(d.changes) != 0 {
		t.Fatalf("collision was ignored: %v, changes=%v", err, d.changes)
	}
}
