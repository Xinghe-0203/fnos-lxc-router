package incuslocal

import (
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"
)

func TestCreationRequiresTrustedLocalInputs(t *testing.T) {
	r := reservation()
	const serverPath = "/1.0"
	const projectPath = "/1.0/projects/fnos-router"
	const poolPath = "/1.0/storage-pools/local-1"
	imagePath := "/1.0/images/" + r.Fingerprint
	for _, tc := range []struct {
		name, path string
		edit       func(object)
	}{
		{"untrusted", serverPath, func(m object) { m["auth"] = "untrusted" }},
		{"version", serverPath, func(m object) { m["api_version"] = "2.0" }},
		{"incus-only", serverPath, func(m object) { m["environment"].(object)["server"] = "lxd" }},
		{"wrong-project", serverPath, func(m object) { m["environment"].(object)["project"] = "default" }},
		{"cluster", serverPath, func(m object) { m["environment"].(object)["server_clustered"] = true }},
		{"missing-cluster", serverPath, func(m object) { delete(m["environment"].(object), "server_clustered") }},
		{"unsupported-kernel", serverPath, func(m object) { m["environment"].(object)["kernel"] = "unknown" }},
		{"unsupported-arch", serverPath, func(m object) { m["environment"].(object)["kernel_architecture"] = "i686" }},
		{"compat-arch-only", serverPath, func(m object) { m["environment"].(object)["architectures"] = []string{"i686"} }},
		{"missing-extension", serverPath, func(m object) { m["api_extensions"] = []string{"instances"} }},
		{"wrong-project-name", projectPath, func(m object) { m["name"] = "default" }},
		{"no-profile-isolation", projectPath, func(m object) { delete(m["config"].(map[string]string), "features.profiles") }},
		{"no-image-isolation", projectPath, func(m object) { m["config"].(map[string]string)["features.images"] = "false" }},
		{"shared-volumes", projectPath, func(m object) { m["config"].(map[string]string)["features.storage.volumes"] = "false" }},
		{"not-restricted", projectPath, func(m object) { m["config"].(map[string]string)["restricted"] = "false" }},
		{"no-nic-block", projectPath, func(m object) { delete(m["config"].(map[string]string), "restricted.devices.nic") }},
		{"insecure-idmap", projectPath, func(m object) { m["config"].(map[string]string)["restricted.containers.privilege"] = "allow" }},
		{"low-level", projectPath, func(m object) { m["config"].(map[string]string)["restricted.containers.lowlevel"] = "allow" }},
		{"host-disk", projectPath, func(m object) { m["config"].(map[string]string)["restricted.devices.disk"] = "allow" }},
		{"host-char", projectPath, func(m object) { m["config"].(map[string]string)["restricted.devices.unix-char"] = "allow" }},
		{"wrong-digest", imagePath, func(m object) { m["fingerprint"] = r.Fingerprint[:12] }},
		{"wrong-image-kind", imagePath, func(m object) { m["type"] = "virtual-machine" }},
		{"empty-image", imagePath, func(m object) { m["size"] = 0 }},
		{"auto-update", imagePath, func(m object) { m["auto_update"] = true }},
		{"automatic-cache", imagePath, func(m object) { m["cached"] = true }},
		{"missing-cache-flag", imagePath, func(m object) { delete(m, "cached") }},
		{"external-source", imagePath, func(m object) { m["update_source"] = object{"server": "https://invalid.example"} }},
		{"cross-arch", imagePath, func(m object) { m["architecture"] = "aarch64" }},
		{"oci", imagePath, func(m object) { m["properties"].(map[string]string)["type"] = "oci" }},
		{"privilege-required", imagePath, func(m object) { m["properties"].(map[string]string)["requirements.privileged"] = "true" }},
		{"remote-pool", poolPath, func(m object) { m["driver"] = "ceph" }},
		{"wrong-pool", poolPath, func(m object) { m["name"] = "default" }},
		{"pool-not-ready", poolPath, func(m object) { m["status"] = "Pending" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, d := setup(t, false)
			d.hook = func(path string, m object) {
				if path == tc.path {
					tc.edit(m)
				}
			}
			_, err := c.CreateOffline(t.Context(), r)
			if err == nil || errors.Is(err, ErrUncertain) || len(d.changes) != 0 {
				t.Fatalf("precheck did not fail closed: %v %v", err, d.changes)
			}
		})
	}
}

func TestNativeARM64AndRestrictedManagedRoot(t *testing.T) {
	c, d := setup(t, false)
	d.hook = func(path string, m object) {
		switch path {
		case "/1.0":
			env := m["environment"].(object)
			env["kernel_architecture"] = "aarch64"
			env["architectures"] = []string{"aarch64"}
		case "/1.0/projects/fnos-router":
			m["config"].(map[string]string)["restricted.devices.disk"] = "managed"
		case "/1.0/images/" + reservation().Fingerprint, "/1.0/instances/" + reservation().Name():
			m["architecture"] = "aarch64"
		}
	}
	if s, err := c.CreateOffline(t.Context(), reservation()); err != nil || s.Arch != "aarch64" {
		t.Fatalf("arm fixture: %+v %v", s, err)
	}
}

func TestCanonicalInstanceRequired(t *testing.T) {
	r := bound()
	guestPath := "/1.0/instances/" + r.Name()
	for _, tc := range []struct {
		name string
		edit func(object)
	}{
		{"wrong-project", func(m object) { m["project"] = "default" }},
		{"replaced-name", func(m object) { m["name"] = "different" }},
		{"not-container", func(m object) { m["type"] = "virtual-machine" }},
		{"cross-arch", func(m object) { m["architecture"] = "aarch64" }},
		{"ephemeral", func(m object) { m["ephemeral"] = true }},
		{"missing-ephemeral", func(m object) { delete(m, "ephemeral") }},
		{"stateful", func(m object) { m["stateful"] = true }},
		{"missing-stateful", func(m object) { delete(m, "stateful") }},
		{"profile", func(m object) { m["profiles"] = []string{"default"} }},
		{"profiles-null", func(m object) { m["profiles"] = nil }},
		{"no-local-devices", func(m object) { delete(m, "devices") }},
		{"no-expanded-devices", func(m object) { delete(m, "expanded_devices") }},
		{"no-expanded-config", func(m object) { delete(m, "expanded_config") }},
		{"expanded-config-drift", func(m object) { m["expanded_config"].(map[string]string)["raw.idmap"] = "forbidden" }},
		{"inherited-nic", func(m object) {
			m["expanded_devices"].(devices)["eth0"] = map[string]string{"type": "nic", "parent": "ovs"}
		}},
		{"local-nic", func(m object) { m["devices"].(devices)["eth0"] = map[string]string{"type": "nic"} }},
		{"additional-volume", func(m object) { m["devices"].(devices)["data"] = map[string]string{"type": "disk", "path": "/data"} }},
		{"root-host-path", func(m object) { m["devices"].(devices)["root"]["source"] = "/" }},
		{"inherited-root-overrides", func(m object) { m["expanded_devices"].(devices)["root"]["raw.mount.options"] = "bind" }},
		{"different-root-pool", func(m object) { m["expanded_devices"].(devices)["root"]["pool"] = "other" }},
		{"proxy", func(m object) { m["expanded_devices"].(devices)["socket"] = map[string]string{"type": "proxy"} }},
		{"tun", func(m object) {
			m["expanded_devices"].(devices)["tun"] = map[string]string{"type": "unix-char", "path": "/dev/net/tun"}
		}},
		{"device-nil", func(m object) { m["expanded_devices"].(devices)["root"] = nil }},
		{"transitional-state", func(m object) { m["status_code"] = 107 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, d := setup(t, true)
			d.hook = func(path string, m object) {
				if path == guestPath {
					tc.edit(m)
				}
			}
			if _, err := c.StartOffline(t.Context(), r); err == nil || len(d.changes) != 0 {
				t.Fatalf("mutation allowed: %v %v", err, d.changes)
			}
		})
	}
	for key, value := range map[string]string{
		ownerKey: strings.Repeat("a", 64), "volatile.uuid": opUUID, "volatile.base_image": "wrong-image",
		"volatile.uuid.generation": opUUID, "volatile.container.oci": "true", "image.type": "oci",
		"security.privileged": "true", "security.nesting": "true", "security.guestapi": "true", "security.idmap.isolated": "false",
		"security.protection.delete": "false", "security.protection.start": "true", "security.protection.shift": "true",
		"security.syscalls.intercept.mount": "true", "security.idmap.base": "0", "raw.lxc": "not allowed", "raw.apparmor": "not allowed",
		"raw.idmap": "not allowed", "linux.kernel_modules": "not allowed", "boot.autostart": "true", "user.unrelated": "ignored?",
		"limits.memory": "8GiB", "limits.cpu": "8", "limits.processes": "unlimited", "volatile.eth0.host_name": "unexpected",
		"volatile.idmap.base": "0", "volatile.idmap.next": "[]", "volatile.idmap.current": "[]", "volatile.last_state.idmap": "invalid",
	} {
		t.Run("config-"+key, func(t *testing.T) {
			c, d := setup(t, true)
			d.hook = func(path string, m object) {
				if path == guestPath {
					cfg := m["config"].(map[string]string)
					cfg[key] = value
					m["expanded_config"] = maps.Clone(cfg)
				}
			}
			if _, err := c.StartOffline(t.Context(), r); err == nil || len(d.changes) != 0 {
				t.Fatalf("mutation allowed: %v %v", err, d.changes)
			}
		})
	}
}

func TestUIDAndGIDIsolation(t *testing.T) {
	if !isolatedMap(testMap, "165536") {
		t.Fatal("valid map rejected")
	}
	for _, bad := range []string{
		"[]", "{}", "not json",
		strings.Replace(testMap, "165536", "0", 1),
		strings.Replace(testMap, "65536}", "8192}", 1),
		strings.Replace(testMap, `"Nsid":0,`, "", 1),
		strings.Replace(testMap, `"Nsid":0`, `"Nsid":1`, 1),
		strings.Replace(testMap, `"Isuid":false`, `"Isuid":true`, 1),
		strings.Replace(testMap, `"Isuid":false,"Isgid":true`, `"Isuid":true,"Isgid":false`, 1),
	} {
		if isolatedMap(bad, "165536") {
			t.Fatal("unsafe mapping accepted")
		}
	}
	for _, base := range []string{"", "0", "65535", "4294967295", "-1", "99999999999999999999999"} {
		if isolatedMap(strings.ReplaceAll(testMap, "165536", base), base) {
			t.Fatal("invalid base accepted")
		}
	}
}

func TestLiveStateMustAgreeAndBeStable(t *testing.T) {
	for _, tc := range []struct {
		name    string
		running bool
		edit    func(object)
	}{
		{"missing-pid", false, func(m object) { delete(m, "pid") }},
		{"stopped-pid", false, func(m object) { m["pid"] = 500 }},
		{"stopped-network", false, func(m object) { m["network"] = object{"lo": object{}} }},
		{"transition", false, func(m object) { m["status_code"] = 107 }},
		{"running-pid", true, func(m object) { m["pid"] = 0 }},
		{"missing-netlink", true, func(m object) { m["network"] = nil }},
		{"not-loopback", true, func(m object) { m["network"] = object{"lo": object{"type": "broadcast"}} }},
		{"host-link", true, func(m object) { m["network"] = object{"lo": object{"type": "loopback", "host_name": "veth0"}} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, d := setup(t, true)
			d.running = tc.running
			d.hook = func(path string, m object) {
				if strings.HasSuffix(path, "/state") {
					tc.edit(m)
				}
			}
			if _, err := c.Inspect(t.Context(), bound()); err == nil || len(d.changes) != 0 {
				t.Fatalf("inspection should fail: %v", err)
			}
		})
	}
}

func TestGracefulRollbackOnlyAfterConfirmedStart(t *testing.T) {
	for _, tc := range []struct {
		name              string
		replace, failStop bool
		want              []string
	}{
		{"graceful", false, false, []string{"start", "stop"}},
		{"replacement-before-stop", true, false, []string{"start"}},
		{"failed-stop", false, true, []string{"start", "stop"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, d := setup(t, true)
			identified := false
			d.hook = func(path string, m object) {
				switch {
				case d.running && strings.HasSuffix(path, "/state") && m["pid"] != nil:
					m["network"].(object)["eth0"] = object{"type": "broadcast", "host_name": "host"}
					identified = true
				case tc.replace && identified && path == "/1.0/instances/"+bound().Name():
					m["config"].(map[string]string)["volatile.uuid"] = opUUID
				case tc.failStop && path == opPath+"/wait" && len(d.changes) == 2:
					m["status_code"] = 400
				}
			}
			st, err := c.StartOffline(t.Context(), bound())
			if !errors.Is(err, ErrIsolation) || !slices.Equal(d.changes, tc.want) {
				t.Fatalf("error=%v changes=%v", err, d.changes)
			}
			if tc.replace || tc.failStop {
				if !errors.Is(err, ErrUncertain) || errors.Is(err, ErrRolledBack) {
					t.Fatalf("false rollback success: %v", err)
				}
			} else if !errors.Is(err, ErrRolledBack) || errors.Is(err, ErrUncertain) || st.State != "stopped" || d.running {
				t.Fatalf("rollback: %+v %v", st, err)
			}
		})
	}
}

func TestManualStopWhenRuntimeIsolationIsUnverified(t *testing.T) {
	c, d := setup(t, true)
	d.running = true
	d.hook = func(path string, m object) {
		if strings.HasSuffix(path, "/state") && d.running {
			m["network"] = nil
		}
	}
	if st, err := c.Stop(t.Context(), bound()); err != nil || st.State != "stopped" || !slices.Equal(d.changes, []string{"stop"}) {
		t.Fatalf("manual stop: %v %v", st, err)
	}
}
