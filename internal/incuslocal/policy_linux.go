package incuslocal

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strconv"
	"strings"
)

const ownerKey = "user.fnos-router.owner"

type devices = map[string]map[string]string

func (r Record) devices() devices {
	return devices{"root": {"type": "disk", "path": "/", "pool": r.Pool}}
}

func (r Record) config() map[string]string {
	cfg := unprivilegedConfig()
	cfg[ownerKey] = r.Marker()
	return cfg
}

func unprivilegedConfig() map[string]string {
	return map[string]string{
		"boot.autostart":             "false",
		"security.privileged":        "false",
		"security.nesting":           "false",
		"security.guestapi":          "false",
		"security.idmap.isolated":    "true",
		"security.protection.delete": "true",
		"limits.cpu":                 "1",
		"limits.memory":              "512MiB",
		"limits.processes":           "256",
	}
}

func (r Record) createBody() map[string]any {
	return map[string]any{
		"name": r.Name(), "type": "container", "profiles": []string{},
		"start": false, "ephemeral": false, "stateful": false,
		"config": r.config(), "devices": r.devices(),
		"source": map[string]string{"type": "image", "fingerprint": r.Fingerprint},
	}
}

type server struct {
	Auth        string   `json:"auth"`
	Version     string   `json:"api_version"`
	Extensions  []string `json:"api_extensions"`
	Environment struct {
		Server    string   `json:"server"`
		Project   string   `json:"project"`
		Kernel    string   `json:"kernel"`
		Arch      string   `json:"kernel_architecture"`
		Clustered *bool    `json:"server_clustered"`
		Supported []string `json:"architectures"`
	} `json:"environment"`
}

type project struct {
	Name   string            `json:"name"`
	Config map[string]string `json:"config"`
}

func (p project) isolated() bool {
	cfg := p.Config
	if p.Name != Project || cfg["restricted"] != "true" || cfg["features.images"] != "true" ||
		cfg["features.profiles"] != "true" || cfg["features.storage.volumes"] != "true" ||
		cfg["restricted.devices.nic"] != "block" || cfg["restricted.containers.privilege"] != "isolated" {
		return false
	}
	// The defaults for low-level, nested, intercepted and device access
	// are block (managed for disks). Never accept an explicit relaxation.
	for key, value := range cfg {
		switch key {
		case "restricted.containers.privilege":
		case "restricted.devices.disk":
			if value != "block" && value != "managed" {
				return false
			}
		default:
			if (strings.HasPrefix(key, "restricted.devices.") || strings.HasPrefix(key, "restricted.containers.")) && value != "block" {
				return false
			}
		}
	}
	return true
}

func (c *Client) verifyBackend(ctx context.Context) (string, error) {
	var srv server
	if err := c.read(ctx, "", &srv); err != nil {
		return "", err
	}
	env := srv.Environment
	if srv.Auth != "trusted" || srv.Version != "1.0" || env.Server != "incus" || env.Project != Project ||
		env.Clustered == nil || *env.Clustered || env.Kernel != "Linux" ||
		(env.Arch != "x86_64" && env.Arch != "aarch64") || !slices.Contains(env.Supported, env.Arch) {
		return "", ErrUnavailable
	}
	for _, ext := range []string{"instances", "projects", "projects_restrictions", "instance_all_projects",
		"storage", "image_types", "id_map", "restrict_dev_incus", "container_protection_delete"} {
		if !slices.Contains(srv.Extensions, ext) {
			return "", ErrUnavailable
		}
	}
	var p project
	if err := c.read(ctx, "/projects/"+Project, &p); err != nil {
		return "", err
	}
	if !p.isolated() {
		return "", ErrPolicy
	}
	return env.Arch, nil
}

type imageInfo struct {
	Fingerprint string            `json:"fingerprint"`
	Type        string            `json:"type"`
	Arch        string            `json:"architecture"`
	Size        int64             `json:"size"`
	Cached      *bool             `json:"cached"`
	AutoUpdate  *bool             `json:"auto_update"`
	Source      *json.RawMessage  `json:"update_source"`
	Properties  map[string]string `json:"properties"`
}

func (c *Client) checkPool(ctx context.Context, r Record) error {
	var pool struct{ Name, Status, Driver string }
	if err := c.read(ctx, "/storage-pools/"+r.Pool, &pool); err != nil {
		return err
	}
	if pool.Name != r.Pool || pool.Status != "Created" || !slices.Contains([]string{"dir", "btrfs", "zfs", "lvm"}, pool.Driver) {
		return ErrPolicy
	}
	return nil
}

func (c *Client) checkCreate(ctx context.Context, r Record, arch string) error {
	var image imageInfo
	if err := c.read(ctx, "/images/"+r.Fingerprint, &image); err != nil {
		return err
	}
	if image.Type != "container" || image.Fingerprint != r.Fingerprint || image.Arch != arch || image.Size <= 0 ||
		image.Cached == nil || *image.Cached || image.AutoUpdate == nil || *image.AutoUpdate || image.Source != nil ||
		image.Properties["type"] == "oci" || !safePrivilege(image.Properties["requirements.privileged"]) {
		return ErrPolicy
	}
	if err := c.checkPool(ctx, r); err != nil {
		return err
	}
	// A plain 404 page or missing parent pool is not proof of a free name.
	for _, path := range []string{"/storage-pools/" + r.Pool + "/volumes/container/" + r.Name(), "/instances/" + r.Name()} {
		err := c.read(ctx, path, &struct{}{})
		if err == nil {
			return ErrConflict
		}
		if !errors.Is(err, ErrNotFound) {
			return err
		}
	}
	return nil
}

func safePrivilege(value string) bool { return value == "" || value == "false" }

// Isolated Incus containers get one unprivileged 65536-id range for each
// of uid/gid, never a raw mapping. Verify the daemon's allocation too.
func isolatedMap(value, base string) bool {
	var entries []struct {
		IsUID, IsGID     bool
		HostID, MapRange uint64
		NSID             *uint64
	}
	start, err := strconv.ParseUint(base, 10, 32)
	if err != nil || start < 65536 || start > (1<<32)-1-65536 ||
		json.Unmarshal([]byte(value), &entries) != nil || len(entries) != 2 {
		return false
	}
	for _, entry := range entries {
		if entry.IsUID == entry.IsGID || entry.NSID == nil || *entry.NSID != 0 ||
			entry.HostID != start || entry.MapRange != 65536 {
			return false
		}
	}
	return entries[0].IsUID != entries[1].IsUID
}

type instance struct {
	Name      string            `json:"name"`
	Project   string            `json:"project"`
	Type      string            `json:"type"`
	Arch      string            `json:"architecture"`
	Code      int               `json:"status_code"`
	Ephemeral *bool             `json:"ephemeral"`
	Stateful  *bool             `json:"stateful"`
	Profiles  []string          `json:"profiles"`
	Config    map[string]string `json:"config"`
	Effective map[string]string `json:"expanded_config"`
	Devices   devices           `json:"devices"`
	Expanded  devices           `json:"expanded_devices"`
}

func (i instance) verify(r Record, arch string) error {
	cfg := i.Config
	id := cfg["volatile.uuid"]
	if i.Name != r.Name() || i.Project != Project || i.Type != "container" || i.Arch != arch ||
		!uuidV4.MatchString(id) || (r.UUID != "" && id != r.UUID) ||
		cfg[ownerKey] != r.Marker() || cfg["volatile.base_image"] != r.Fingerprint {
		return ErrOwnership
	}
	root := r.devices()["root"]
	if i.Ephemeral == nil || *i.Ephemeral || i.Stateful == nil || *i.Stateful || i.Profiles == nil || len(i.Profiles) != 0 ||
		len(i.Devices) != 1 || !maps.Equal(i.Devices["root"], root) || len(i.Expanded) != 1 || !maps.Equal(i.Expanded["root"], root) ||
		!maps.Equal(cfg, i.Effective) || !safePrivilege(cfg["image.requirements.privileged"]) || cfg["image.type"] == "oci" {
		return ErrPolicy
	}
	return i.verifyConfig(r.config())
}

// Device and owner checks are intentionally separate for each project.
// Both require isolated ID maps, explicit limits and known volatile keys.
func (i instance) verifyConfig(required map[string]string) error {
	cfg := i.Config
	id := cfg["volatile.uuid"]
	for key, value := range required {
		if cfg[key] != value {
			return ErrPolicy
		}
	}
	base := cfg["volatile.idmap.base"]
	if !isolatedMap(cfg["volatile.idmap.next"], base) || (i.Code != 102 && cfg["volatile.idmap.current"] == "") {
		return ErrPolicy
	}
	for key, value := range cfg {
		if _, ok := required[key]; ok || strings.HasPrefix(key, "image.") {
			continue
		}
		switch key {
		case "volatile.uuid", "volatile.base_image", "volatile.apply_template", "volatile.cloud-init.instance-id",
			"volatile.cpu.nodes", "volatile.last_state.power", "volatile.last_state.ready",
			"volatile.idmap.base", "volatile.idmap.next", "volatile.selinux.context":
		case "volatile.uuid.generation":
			if value != id {
				return ErrPolicy
			}
		case "volatile.idmap.current":
			if !isolatedMap(value, base) {
				return ErrPolicy
			}
		case "volatile.last_state.idmap":
			if value != "[]" && !isolatedMap(value, base) {
				return ErrPolicy
			}
		default:
			return ErrPolicy
		}
	}
	return nil
}
