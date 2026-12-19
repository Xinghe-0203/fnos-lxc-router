package incuslocal

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"strings"
	"testing"
	"time"
)

// No sockets. Use wire-shaped responses derived from Incus v6.0.6 and a
// throwaway local certificate, without adopting values from the reader.
const (
	labProjectPath = "/1.0/projects/fnos-router-lab"
	labPoolPath    = "/1.0/storage-pools/local-1"
	labNetworkPath = "/1.0/networks/frlc0362aa3ea55"
	labGuestPath   = "/1.0/instances/fr-lab"
	labLinkPath    = labNetworkPath + "/state"
	labStatePath   = labGuestPath + "/state"
)

func detachedIdentity(t *testing.T) (DetachedPin, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	cert := &x509.Certificate{SerialNumber: big.NewInt(9), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(der)
	return DetachedPin{hex.EncodeToString(sum[:]), testUUID, reservation().Fingerprint, "local-1"},
		string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func detachedWire(t *testing.T, p DetachedPin, cert string) map[string]object {
	t.Helper()
	guest := (&daemon{t: t}).guest()
	guest["name"], guest["project"], guest["status"] = "fr-lab", "fnos-router-lab", "Stopped"
	for _, key := range []string{"config", "expanded_config"} {
		delete(guest[key].(map[string]string), "user.fnos-router.owner")
	}
	for _, key := range []string{"devices", "expanded_devices"} {
		guest[key].(devices)["eth0"] = map[string]string{"type": "nic", "network": "frlc0362aa3ea55", "name": "eth0", "hwaddr": "06:c0:36:2a:a3:ea", "attached": "false"}
	}
	return map[string]object{
		"/1.0": {
			"auth": "trusted", "auth_user_name": "root", "auth_user_method": "unix", "public": false, "api_version": "1.0", "api_status": "stable",
			"api_extensions": []string{"auth_user", "network", "network_state_vlan", "network_state_bond_bridge", "network_state_ovn", "instances", "storage", "projects", "id_map", "container_protection_delete",
				"projects_networks", "projects_restrictions", "projects_networks_restricted_access", "projects_limits_instances",
				"restrict_dev_incus", "networks_all_projects", "instance_all_projects", "network_state", "nic_attached_connected"},
			"environment": object{"server": "incus", "server_version": "6.0.6", "project": "fnos-router-lab", "kernel": "Linux", "server_pid": 238,
				"kernel_architecture": "x86_64", "architectures": []string{"x86_64", "i686"}, "server_clustered": false,
				"certificate_fingerprint": p.ServerSHA256, "certificate": cert},
		},
		"/1.0/operations": {},
		labProjectPath: {"name": "fnos-router-lab", "config": object{"restricted": "true", "restricted.containers.privilege": "isolated",
			"restricted.devices.nic": "managed", "restricted.devices.disk": "managed", "restricted.networks.access": "frlc0362aa3ea55",
			"features.images": "true", "features.profiles": "true", "features.storage.volumes": "true", "features.storage.buckets": "true",
			"features.networks": "false", "features.networks.zones": "false", "limits.instances": "1"}},
		labPoolPath: {"name": "local-1", "driver": "dir", "status": "Created"},
		labNetworkPath: {"name": "frlc0362aa3ea55", "project": "default", "managed": true, "type": "bridge", "status": "Created",
			"locations": []string{"none"}, "used_by": []string{"/1.0/instances/fr-lab?project=fnos-router-lab"},
			"config": object{"bridge.driver": "openvswitch", "bridge.hwaddr": "02:c0:36:2a:a3:ea", "dns.mode": "none", "user.fnos-router.lab": testUUID,
				"ipv4.address": "none", "ipv6.address": "none", "ipv4.firewall": "false", "ipv6.firewall": "false", "ipv4.nat": "false", "ipv6.nat": "false",
				"ipv4.routing": "false", "ipv6.routing": "false", "ipv4.dhcp": "false", "ipv6.dhcp": "false"}},
		labLinkPath: {"state": "up", "type": "broadcast", "hwaddr": "02:c0:36:2a:a3:ea", "mtu": 1500, "addresses": []string{},
			"counters": object{"bytes_received": 0, "bytes_sent": 0, "packets_received": 0, "packets_sent": 0},
			"bond":     nil, "bridge": nil, "ovn": nil, "vlan": nil},
		labGuestPath: guest,
		labStatePath: {"status": "Stopped", "status_code": 102, "pid": 0, "network": nil},
	}
}

func labReader(t *testing.T, wire map[string]object, hook func(int, string, object)) (*Client, *int) {
	t.Helper()
	reads := 0
	c := New()
	c.pending[bound().ID] = true
	c.transport = roundTrip(func(req *http.Request) (*http.Response, error) {
		path := req.URL.Path
		m, ok := wire[path]
		if !ok || req.Method != "GET" || req.URL.String() != "http://unix.socket"+path+"?project=fnos-router-lab" ||
			req.ContentLength != 0 || req.GetBody != nil || (req.Body != nil && req.Body != http.NoBody) {
			t.Fatalf("request outside read-only scope: %v %v", req.Method, req.URL)
		}
		reads++
		if hook != nil {
			hook(reads, path, m)
		}
		return response(200, object{"type": "sync", "status": "Success", "status_code": 200, "metadata": m}), nil
	})
	return c, &reads
}

func TestDetachedLabReadsOnlyDedicatedScope(t *testing.T) {
	p, cert := detachedIdentity(t)
	wire := detachedWire(t, p, cert)
	c, reads := labReader(t, wire, nil)
	if err := c.CheckDetached(t.Context(), p); err != nil || *reads != 19 || !c.pending[bound().ID] {
		t.Fatalf("two quiet reads failed or changed offline journal: %v reads=%d", err, *reads)
	}
	for _, bad := range []DetachedPin{{}, {p.ServerSHA256, p.InstanceUUID, p.ImageSHA256, "../networks/eth0"},
		{p.ServerSHA256, "wrong", p.ImageSHA256, p.Pool}, {p.ServerSHA256, p.InstanceUUID, "alias", p.Pool}} {
		if !errors.Is(c.CheckDetached(t.Context(), bad), errLabPin) {
			t.Fatal("invalid pin reached transport")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if !errors.Is(c.CheckDetached(ctx, p), context.Canceled) {
		t.Fatal("cancelled read")
	}
	for _, method := range []string{"POST", "PUT", "DELETE", "PATCH"} {
		if _, err := c.exchangeLocal(t.Context(), labProject, method, "/instances/fr-lab/state", nil); !errors.Is(err, ErrPolicy) {
			t.Fatal(method)
		}
	}
	if _, err := c.exchangeLocal(t.Context(), labProject, "GET", "", object{}); !errors.Is(err, ErrPolicy) {
		t.Fatal("request body permitted")
	}
	if _, err := c.exchangeLocal(t.Context(), "default", "GET", "", nil); !errors.Is(err, ErrPolicy) {
		t.Fatal("alternate project accepted")
	}
	for _, path := range []string{"/networks/ovsbr0", "/networks/frlc0362aa3ea55?project=default", "/storage-pools/../eth0", "/instances/other", "/projects/fnos-router", opPath + "/wait"} {
		if _, err := c.exchangeLocal(t.Context(), labProject, "GET", path, nil); !errors.Is(err, ErrPolicy) {
			t.Fatal("outside scope", path)
		}
	}
	if *reads != 19 {
		t.Fatal("invalid requests reached transport")
	}
}

func TestDetachedLabRejectsDriftAndUnknownState(t *testing.T) {
	p, cert := detachedIdentity(t)
	cases := []struct {
		test, path, key string
		value           any
	}{
		{"no attached extension", "/1.0", "api_extensions", []string{"instances", "projects", "network_state"}},
		{"development API", "/1.0", "api_status", "devel"},
		{"remote user", "/1.0", "auth_user_method", "tls"},
		{"uid", "/1.0", "auth_user_name", "not-root"},
		{"other server", "/1.0", "environment.certificate_fingerprint", strings.Repeat("a", 64)},
		{"forged certificate", "/1.0", "environment.certificate", "secret"},
		{"server restarted", "/1.0", "environment.server_pid", 239},
		{"cluster", "/1.0", "environment.server_clustered", true},
		{"wrong context", "/1.0", "environment.project", "fnos-router"},
		{"operations", "/1.0/operations", "running", []string{"/1.0/operations/secret"}},
		{"old project", labProjectPath, "name", "fnos-router"},
		{"privileged", labProjectPath, "config.restricted.containers.privilege", "allow"},
		{"all devices", labProjectPath, "config.restricted.devices.nic", "allow"},
		{"more networks", labProjectPath, "config.restricted.networks.access", "frlc0362aa3ea55,br0"},
		{"managed inheritance", labProjectPath, "config.features.networks", "true"},
		{"pool", labPoolPath, "driver", "ceph"},
		{"native network", labNetworkPath, "config.bridge.driver", "native"},
		{"unmanaged", labNetworkPath, "managed", false},
		{"foreign project", labNetworkPath, "project", "other"},
		{"existing bridge", labNetworkPath, "name", "ovsbr0"},
		{"shared bridge", labNetworkPath, "used_by", []string{"/1.0/instances/fr-lab?project=fnos-router-lab", "/1.0/profiles/default"}},
		{"external interface", labNetworkPath, "config.bridge.external_interfaces", "eth0"},
		{"foreign marker", labNetworkPath, "config.user.fnos-router.lab", opUUID},
		{"auto subnet", labNetworkPath, "config.ipv4.address", "auto"},
		{"RA", labNetworkPath, "config.ipv6.address", "auto"},
		{"NAT", labNetworkPath, "config.ipv4.nat", "true"},
		{"routes", labNetworkPath, "config.ipv6.routes", "::/0"},
		{"DHCP", labNetworkPath, "config.ipv4.dhcp", "true"},
		{"raw", labNetworkPath, "config.raw.dnsmasq", "secret"},
		{"host native", labLinkPath, "bridge", object{}},
		{"addresses unknown", labLinkPath, "addresses", nil},
		{"host ip", labLinkPath, "addresses", []object{{"address": "192.0.2.1"}}},
		{"traffic", labLinkPath, "counters.packets_sent", 1},
		{"link state", labLinkPath, "state", "unknown"},
		{"wrong instance", labGuestPath, "name", "other"},
		{"running", labGuestPath, "status_code", 103},
		{"profile", labGuestPath, "profiles", []string{"default"}},
		{"pid", labStatePath, "pid", 1},
		{"missing PID", labStatePath, "pid", nil},
		{"state", labStatePath, "status", "Starting"},
		{"network", labStatePath, "network", object{"lo": object{}}},
	}
	for _, tc := range cases {
		t.Run(tc.test, func(t *testing.T) {
			c, _ := labReader(t, detachedWire(t, p, cert), func(n int, path string, m object) {
				if n <= 9 || path != tc.path {
					return
				}
				key := tc.key
				if parent, child, ok := strings.Cut(key, "."); ok {
					m = m[parent].(object)
					key = child
				}
				m[key] = tc.value
			})
			if err := c.CheckDetached(t.Context(), p); err == nil || strings.Contains(err.Error(), "secret") {
				t.Fatal("failed closed:", err)
			}
		})
	}
}

func TestDetachedLabRejectsUnsafeGuestPolicy(t *testing.T) {
	p, cert := detachedIdentity(t)
	js := []struct{ key, value string }{
		{"attached", "true"}, {"attached", ""}, {"attached", "False"}, {"connected", "false"},
		{"network", "br0"}, {"host_name", "vethother"}, {"parent", "ovsbr0"}, {"nictype", "bridged"},
		{"name", "wan"}, {"hwaddr", "00:00:00:00:00:00"}, {"ipv4.routes", "0.0.0.0/0"},
	}
	for _, tc := range js {
		t.Run(tc.key+"-"+tc.value, func(t *testing.T) {
			for _, side := range []string{"devices", "expanded_devices"} {
				wire := detachedWire(t, p, cert)
				nic := wire[labGuestPath][side].(devices)["eth0"]
				if tc.value == "" {
					delete(nic, tc.key)
					nic["connected"] = "false"
				} else {
					nic[tc.key] = tc.value
				}
				c, _ := labReader(t, wire, nil)
				if !errors.Is(c.CheckDetached(t.Context(), p), errLabGuest) {
					t.Fatal("unexpected device admitted:", side)
				}
			}
		})
	}
	for key, value := range map[string]string{"volatile.eth0.host_name": "veth_old", "volatile.uuid.generation": opUUID, "volatile.uuid": opUUID,
		"volatile.base_image": strings.Repeat("a", 64), "security.privileged": "true", "boot.autostart": "true",
		"volatile.last_state.power": "RUNNING", "volatile.last_state.ready": "true",
		"volatile.idmap.next": "[]", "raw.lxc": "untrusted", "user.fnos-router.owner": bound().Marker()} {
		wire := detachedWire(t, p, cert)
		for _, side := range []string{"config", "expanded_config"} {
			wire[labGuestPath][side].(map[string]string)[key] = value
		}
		c, _ := labReader(t, wire, nil)
		if !errors.Is(c.CheckDetached(t.Context(), p), errLabGuest) {
			t.Fatal("unexpected setting admitted:", key)
		}
	}
}

func TestDetachedLabRejectsAmbiguousReads(t *testing.T) {
	p, _ := detachedIdentity(t)
	for _, raw := range []string{`{"attached":"true","attached":"false"}`, `{"devices":{"eth0":{"attached":true,"a\u0074tached":false}}}`,
		`{"Metadata":{},"metadata":{}}`, `{}{}`, strings.Repeat("[", 30) + strings.Repeat("]", 30), string([]byte{0xff})} {
		if unambiguousLabJSON([]byte(raw)) {
			t.Fatal("malformed or ambiguous reply accepted")
		}
	}
	if !unambiguousLabJSON([]byte(`{"devices":{"eth0":{"attached":"false"}}}`)) {
		t.Fatal("valid JSON rejected")
	}
	for _, mode := range []string{"duplicate", "redirect", "reset", "missing-network", "late-operation", "no-extension-only", "late-restart"} {
		t.Run(mode, func(t *testing.T) {
			p, cert := detachedIdentity(t)
			wire := detachedWire(t, p, cert)
			if mode == "no-extension-only" {
				ext := wire["/1.0"]["api_extensions"].([]string)
				wire["/1.0"]["api_extensions"] = ext[:len(ext)-1]
			}
			c, reads := labReader(t, wire, func(n int, path string, m object) {
				if mode == "missing-network" && path == labStatePath {
					delete(m, "network")
				}
				if mode == "late-restart" && n == 19 {
					m["environment"].(object)["server_pid"] = 999
				}
				if mode == "late-operation" && n == 18 {
					m["running"] = []string{"bad"}
				}
			})
			base := c.transport
			c.transport = roundTrip(func(req *http.Request) (*http.Response, error) {
				resp, err := base.RoundTrip(req)
				if *reads == 1 {
					return resp, err
				}
				switch mode {
				case "duplicate":
					resp.Body = io.NopCloser(strings.NewReader(`{"metadata":{"bad":[]},"metadata":{},"type":"sync","status":"Success","status_code":200}`))
				case "redirect":
					resp.Header.Set("Location", "https://outside.invalid")
				case "reset":
					return nil, io.ErrUnexpectedEOF
				}
				return resp, err
			})
			if c.CheckDetached(t.Context(), p) == nil {
				t.Fatalf("accepted %s", mode)
			}
			if mode == "reset" && *reads != 2 || mode == "no-extension-only" && *reads != 1 {
				t.Fatal("unexpected retries")
			}
		})
	}
	c := New()
	c.mu.Lock()
	defer c.mu.Unlock()
	if !errors.Is(c.CheckDetached(t.Context(), p), ErrBusy) {
		t.Fatal("busy client accepted")
	}
}
