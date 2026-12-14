// Package lxcmigrate plans Incus backups and verifies portable signed bundles.
// It never shells out, extracts rootfs entries, or starts or connects guests.
// Native operations require local controller adapters; all observations and
// pairing keys must come from trusted sources. See README.md for the contract.
package lxcmigrate

import (
	"errors"
	"path"
	"regexp"
	"slices"
	"strings"
)

type Capabilities struct {
	NICDisconnect bool `json:"nicDisconnect"`
	Export        bool `json:"export"`
	ImportCopy    bool `json:"importCopy"`
	Dependent     bool `json:"dependent"`
}

const (
	backupAPI      = "container_backup"
	compressionAPI = "backup_compression_algorithm"
	dependentAPI   = "dependent"
	nicAPI         = "nic_attached_connected"
)

// Return fresh slices. A report consumer cannot change the live detector.
func copyNames() (extensions, importFlags []string) {
	return []string{backupAPI, "container_backup_override_pool", "backup_override_name", "backup_override_config", "backup_import_copy"},
		[]string{"--force-local", "--project", "--config", "--device", "--storage", "--copy"}
}

// CaptureRequirements lists only the API and import option names a static
// capture can compare. Receiver.plan also requires export support; the
// export CLI, host policy and actual runtime must be checked independently.
func (m Metadata) CaptureRequirements() (extensions, importFlags []string) {
	extensions, importFlags = copyNames()
	extensions = append(extensions, compressionAPI)
	if len(m.Volumes) > 0 {
		extensions = append(extensions, dependentAPI)
	}
	if m.NIC != "" {
		extensions = append(extensions, nicAPI)
	}
	return extensions, importFlags
}

// Detect compares local Incus /1.0 api_extensions with the installed CLI
// flags. Never guess support from a version, binary name or LXC presence.
func Detect(apiExtensions []string, exportHelp, importHelp string) Capabilities {
	ext := func(k string) bool { return slices.Contains(apiExtensions, k) }
	copyAPI, copyFlags := copyNames()
	canCopy := true
	for _, name := range copyAPI {
		if !ext(name) {
			canCopy = false
			break
		}
	}
	return Capabilities{
		Export:        ext(backupAPI) && ext(compressionAPI) && flags(exportHelp, "--force-local", "--project", "--compression"),
		ImportCopy:    canCopy && flags(importHelp, copyFlags...),
		NICDisconnect: ext(nicAPI),
		Dependent:     ext(dependentAPI) && flags(exportHelp, "--root-only"),
	}
}

func flags(help string, required ...string) bool {
	// Only count option definitions, not examples in localized help.
	var words []string
	for _, line := range strings.Split(help, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if len(fields) > 1 && strings.HasPrefix(fields[0], "-") && strings.HasSuffix(fields[0], ",") {
			words = append(words, fields[1])
		} else {
			words = append(words, fields[0])
		}
	}
	for _, f := range required {
		if !slices.Contains(words, f) {
			return false
		}
	}
	return true
}

// Source must be assembled from a fresh, local, project-scoped instance GET
// and the controller's ownership record, while holding the instance lock.
type Source struct {
	Name, Project, Arch, Type             string
	Managed, Stopped, Ephemeral, Stateful bool
	ExpandedDevices                       map[string]map[string]string
	ExpandedConfig                        map[string]string
	ManagedVolumes                        []string // exact "pool/name" list from local ownership record
	External                              []string // any other mounts known to the controller
}

// Metadata describes the backup, not an authorization to restore it. The
// actual archive is always Incus's native export, not a custom rootfs format.
type Metadata struct {
	Version               int      `json:"version"`
	Source                string   `json:"source"`
	Project               string   `json:"project"`
	Arch                  string   `json:"arch"`
	Pool                  string   `json:"pool"`
	Volumes               []string `json:"volumes,omitempty"`
	NIC                   string   `json:"nic,omitempty"`
	OriginalBridge        string   `json:"originalBridge,omitempty"`
	RequiresNetworkReview bool     `json:"requiresNetworkReview"`
}

type Target struct {
	Name, Project, Arch, Pool, Bridge string
	Verified                          bool // trusted provenance + authenticated metadata/archive binding
	NamesFree                         bool // guest and dependent volume names checked in target project
	HostCompatible                    bool // kernel, profiles, idmap, bridge, TUN, storage checked
}

type Plan struct {
	Argv     []string `json:"argv"` // argv[0] is the executable. Never use a shell.
	Metadata Metadata `json:"metadata"`
}

var (
	nameRE        = regexp.MustCompile(`^[a-z][a-z0-9-]{0,46}[a-z0-9]$|^[a-z]$`)
	identifier    = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,62}$`)
	bridgeRE      = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}$`)
	errMount      = errors.New("无法确认所有挂载均为独占受管卷，不能标为完整迁移")
	errMeta       = errors.New("实例名称、架构、存储或网络元数据不受支持")
	errCapability = errors.New("本机 Incus 客户端或服务端不能保证可移植备份及独立恢复")
)

func validBridge(s string) bool { return bridgeRE.MatchString(s) && s != "lo" }

func validArch(s string) bool { return s == "x86_64" || s == "aarch64" }

func (m Metadata) validate(c Capabilities) error {
	if m.Version != 1 || !m.RequiresNetworkReview || !nameRE.MatchString(m.Source) ||
		!validArch(m.Arch) || !identifier.MatchString(m.Project) || !identifier.MatchString(m.Pool) {
		return errMeta
	}
	if (m.NIC != "" || m.OriginalBridge != "") && (!identifier.MatchString(m.NIC) || !validBridge(m.OriginalBridge)) {
		return errMeta
	}
	if len(m.Volumes) > 0 && !c.Dependent {
		return errCapability
	}
	seen := map[string]bool{}
	for _, v := range m.Volumes {
		pool, vol, ok := strings.Cut(v, "/")
		if !ok || pool != m.Pool || !identifier.MatchString(vol) || seen[v] {
			return errMount
		}
		seen[v] = true
	}
	return nil
}

func local(project string) []string {
	return []string{"incus", "--force-local", "--project", project}
}

// PlanExport returns a dry-run argument list for streaming the native backup,
// including snapshots and dependent volumes. It does not authorize the project
// or execute the command. Incus does NOT archive external host mounts.
func PlanExport(src Source, caps Capabilities) (Plan, error) {
	if !caps.Export {
		return Plan{}, errCapability
	}
	if !src.Managed || !src.Stopped || src.Stateful || src.Ephemeral || src.Type != "container" {
		return Plan{}, errors.New("仅可迁移已完全关机的本机受管持久容器")
	}
	if len(src.External) > 0 || src.ExpandedConfig == nil || src.ExpandedDevices == nil {
		return Plan{}, errMount
	}
	for k, v := range src.ExpandedConfig {
		if v == "" {
			continue
		}
		if strings.HasPrefix(k, "raw.") || k == "linux.kernel_modules" ||
			((k == "security.privileged" || k == "security.nesting" || strings.HasPrefix(k, "security.syscalls.intercept.")) && v != "false") {
			return Plan{}, errors.New("不支持特权容器、宿主内核加载请求或未审查的底层配置")
		}
	}
	m := Metadata{Version: 1, Source: src.Name, Project: src.Project, Arch: src.Arch, RequiresNetworkReview: true}
	paths := map[string]bool{}
	for id, d := range src.ExpandedDevices {
		if !identifier.MatchString(id) {
			return Plan{}, errMeta
		}
		switch d["type"] {
		case "disk":
			mount := d["path"]
			if d["pool"] == "" || !path.IsAbs(mount) || path.Clean(mount) != mount || paths[mount] ||
				strings.ContainsRune(mount, 0) || d["raw.mount.options"] != "" {
				return Plan{}, errMount
			}
			paths[mount] = true
			if mount == "/" {
				if d["source"] != "" {
					return Plan{}, errMount
				}
				m.Pool = d["pool"]
			} else {
				if d["dependent"] != "true" || !identifier.MatchString(d["source"]) {
					return Plan{}, errMount
				}
				m.Volumes = append(m.Volumes, d["pool"]+"/"+d["source"])
			}
		case "nic":
			if m.NIC != "" || d["nictype"] != "bridged" || d["network"] != "" || !validBridge(d["parent"]) {
				return Plan{}, errMeta
			}
			// Incus may apply these routes on the host, not in the container.
			for key, v := range d {
				if v != "" && (strings.HasPrefix(key, "ipv4.routes") || strings.HasPrefix(key, "ipv6.routes") ||
					strings.HasPrefix(key, "ipv4.host_") || strings.HasPrefix(key, "ipv6.host_") || key == "host_name") {
					return Plan{}, errors.New("不支持带宿主路由或宿主接口绑定的网卡")
				}
			}
			m.NIC, m.OriginalBridge = id, d["parent"]
		case "unix-char":
			if d["path"] != "/dev/net/tun" || d["source"] != "/dev/net/tun" ||
				d["major"] != "" || d["minor"] != "" {
				return Plan{}, errMount
			}
		default:
			return Plan{}, errMount
		}
	}
	if err := m.validate(caps); err != nil {
		return Plan{}, err
	}
	expected := slices.Clone(src.ManagedVolumes)
	slices.Sort(expected)
	slices.Sort(m.Volumes)
	if !slices.Equal(expected, m.Volumes) {
		return Plan{}, errMount
	}
	args := append(local(src.Project), "export", src.Name, "-", "--compression=gzip")
	return Plan{args, m}, nil
}

// PlanImport expects a trusted, independently verified native archive via
// stdin. No activation or guest-side LAN changes. A separate review is always
// required before start; --copy does not reconfigure the guest's static IP.
func PlanImport(m Metadata, t Target, caps Capabilities) (Plan, error) {
	if !caps.ImportCopy {
		return Plan{}, errCapability
	}
	if err := m.validate(caps); err != nil {
		return Plan{}, err
	}
	if !t.Verified || !t.NamesFree || !t.HostCompatible {
		return Plan{}, errors.New("必须验证来源、兼容性并排除实例和卷名冲突")
	}
	if !nameRE.MatchString(t.Name) || t.Name == m.Source || t.Arch != m.Arch ||
		!identifier.MatchString(t.Project) || !identifier.MatchString(t.Pool) ||
		(len(m.Volumes) > 0 && t.Pool != m.Pool) {
		return Plan{}, errMeta
	}
	args := append(local(t.Project), "import", "-", t.Name, "--copy", "--storage", t.Pool, "--config", "boot.autostart=false")
	if m.NIC != "" {
		// A down link alone still leaves a NIC plugged in. Keep both the
		// attachment and link off pending independent DHCP/RA/IP review.
		if !caps.NICDisconnect {
			return Plan{}, errCapability
		}
		if !validBridge(t.Bridge) {
			return Plan{}, errMeta
		}
		for _, kv := range []string{"parent=" + t.Bridge, "attached=false", "connected=false", "hwaddr=", "ipv4.address=", "ipv6.address="} {
			args = append(args, "--device", m.NIC+","+kv)
		}
	} else if t.Bridge != "" {
		return Plan{}, errMeta
	}
	m.Volumes = slices.Clone(m.Volumes)
	return Plan{args, m}, nil
}

// NativeCheck returns ONLY a dry-run for a verified single standalone LXC
// instance in the local default lxcpath. It neither exports nor converts it.
func NativeCheck(name string, managed, stopped bool, help string) ([]string, error) {
	if !managed || !stopped || !nameRE.MatchString(name) || !flags(help, "--containers", "--dry-run") {
		return nil, errors.New("独立 LXC 需先确认受管实例已关机并支持迁移预检")
	}
	return []string{"lxc-to-incus", "--containers", name, "--dry-run"}, nil
}
