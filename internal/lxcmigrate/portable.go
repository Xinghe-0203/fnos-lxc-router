package lxcmigrate

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

// The signed format is limited to the application's dedicated Incus project.
// PlanExport and PlanImport remain available as lower-level dry-run planners.
const (
	bundleFormat = "fnos-router/incus-v1"
	project      = "fnos-router"
	ownerKey     = "user.fnos-router.owner"
	maxVolumes   = 16
	maxSnapshots = 64
)

var (
	idPattern       = regexp.MustCompile(`^[0-9a-f]{32}$`)
	hashPattern     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	uuidPattern     = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	errOwner        = errors.New("实例不属于本应用，身份、存储或隔离策略不匹配")
	errBundle       = errors.New("迁移包结构、签名或校验不匹配")
	errLimit        = errors.New("超出迁移包限额")
	errNative       = errors.New("不是受支持的完整 Incus 容器冷备份")
	errBackupPolicy = errors.New("本机受限项目未明确允许备份，未执行导出")
)

// ErrEmptySnapshot identifies a system snapshot with no regular rootfs
// files. It does not refer to missing application data or an empty custom volume.
var ErrEmptySnapshot = errors.New("归档中至少一份系统快照的根文件系统没有普通文件，请保留原件并核对源端快照")

// Identity contains only locally verified fields of the controller's record.
// Marker is derived by the controller; never pass the record's secret. A
// reserved destination has a fresh ID and Marker and no UUID until import.
type Identity struct {
	ID, Pool, UUID, Fingerprint string
	Marker                      string `json:"-"`
}

// Instance is a fresh, locked, project-scoped observation, not request data.
// A nil slice means unknown. ReviewedSnapshots contains the exact names of
// every independently audited, non-stateful snapshot (without the guest prefix).
type Instance struct {
	Source
	PolicyVerified    bool // local lifecycle policy, including isolated UID/GID maps
	Profiles          []string
	ReviewedSnapshots []string
}

type Capture struct {
	Identity Identity
	Instance Instance
	Caps     Capabilities
	// BackupAllowed must come from the same fresh, locked project observation
	// as Instance. API/CLI capabilities are not a project authorization.
	BackupAllowed bool
}

// Mount associates an Incus device (archive prefix) with a managed volume.
// No host path from the manifest is ever opened or applied.
type Mount struct {
	Device string `json:"device"`
	Volume string `json:"volume"`
	Path   string `json:"path"`
}

// Manifest binds a byte-for-byte native export to the controller's inventory.
// NativeBytes and SHA256 refer to incus.tar.gz, not to the outer tar file.
type Manifest struct {
	Format        string   `json:"format"`
	Instance      Metadata `json:"instance"`
	UUID          string   `json:"uuid"`
	Fingerprint   string   `json:"fingerprint"`
	OwnerDigest   string   `json:"ownerDigest"`
	TUN           string   `json:"tun,omitempty"`
	Mounts        []Mount  `json:"mounts,omitempty"`
	Snapshots     []string `json:"snapshots,omitempty"`
	NativeBytes   int64    `json:"nativeBytes"`
	ExpandedBytes int64    `json:"expandedBytes"`
	SHA256        string   `json:"sha256"`
}

func (m Manifest) clone() Manifest {
	m.Instance.Volumes = slices.Clone(m.Instance.Volumes)
	m.Mounts = slices.Clone(m.Mounts)
	m.Snapshots = slices.Clone(m.Snapshots)
	return m
}

func digest(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }

func validHex(s string, re *regexp.Regexp) bool {
	return re.MatchString(s) && strings.Trim(s, "0-") != ""
}

func (i Identity) valid() bool {
	return validHex(i.ID, idPattern) && identifier.MatchString(i.Pool) && validHex(i.Marker, hashPattern) && validHex(i.Fingerprint, hashPattern)
}

func (i Identity) name() string { return project + "-" + i.ID }

func (m Manifest) inventory() error {
	a := m.Instance
	id, ok := strings.CutPrefix(a.Source, project+"-")
	if !ok || !validHex(id, idPattern) || a.Project != project || a.validate(Capabilities{Dependent: true}) != nil ||
		m.Format != bundleFormat || !validHex(m.UUID, uuidPattern) || !validHex(m.OwnerDigest, hashPattern) || !validHex(m.Fingerprint, hashPattern) ||
		len(m.Mounts) > maxVolumes || len(a.Volumes) != len(m.Mounts) || !slices.IsSorted(a.Volumes) ||
		len(m.Snapshots) > maxSnapshots || !slices.IsSorted(m.Snapshots) {
		return errBundle
	}
	for i, n := range m.Snapshots {
		if !identifier.MatchString(n) || (i > 0 && n == m.Snapshots[i-1]) {
			return errBundle
		}
	}
	devices := map[string]bool{"root": true, "container": true, "snapshots": true}
	for _, dev := range []string{m.TUN, a.NIC} {
		if dev != "" {
			if !identifier.MatchString(dev) || devices[dev] {
				return errBundle
			}
			devices[dev] = true
		}
	}
	paths := map[string]bool{"/": true}
	for i, mount := range m.Mounts {
		p := mount.Path
		if !identifier.MatchString(mount.Device) || devices[mount.Device] ||
			a.Pool+"/"+mount.Volume != a.Volumes[i] || !utf8.ValidString(p) || len(p) > 1024 ||
			!path.IsAbs(p) || path.Clean(p) != p || paths[p] || strings.ContainsAny(p, "\x00\r\n\\") {
			return errBundle
		}
		paths[p], devices[mount.Device] = true, true
	}
	return nil
}

// Restrict the portable path to the application's profile-less guests. The
// owner must come from local storage, never from an imported instance.
func observe(i Instance, owner Identity, caps Capabilities) (Plan, Manifest, error) {
	cfg := i.ExpandedConfig
	if !i.PolicyVerified || !owner.valid() || !validHex(owner.UUID, uuidPattern) || i.Project != project || i.Name != owner.name() ||
		i.Profiles == nil || len(i.Profiles) != 0 || i.ReviewedSnapshots == nil ||
		!isolatedConfig(cfg, owner) ||
		!maps.Equal(i.ExpandedDevices["root"], map[string]string{"type": "disk", "path": "/", "pool": owner.Pool}) {
		return Plan{}, Manifest{}, errOwner
	}
	p, err := PlanExport(i.Source, caps)
	if err != nil {
		return Plan{}, Manifest{}, err
	}
	if p.Metadata.Pool != owner.Pool {
		return Plan{}, Manifest{}, errOwner
	}
	m := Manifest{
		Format: bundleFormat, Instance: p.Metadata,
		UUID: owner.UUID, Fingerprint: owner.Fingerprint,
		OwnerDigest: digest([]byte(owner.Marker)), Snapshots: slices.Clone(i.ReviewedSnapshots),
	}
	slices.Sort(m.Snapshots)
	for name, d := range i.ExpandedDevices {
		if !portableDevice(d) {
			return Plan{}, Manifest{}, errMount
		}
		switch d["type"] {
		case "disk":
			if d["path"] != "/" {
				m.Mounts = append(m.Mounts, Mount{Device: name, Volume: d["source"], Path: d["path"]})
			}
		case "unix-char":
			if m.TUN != "" {
				return Plan{}, Manifest{}, errMount
			}
			m.TUN = name
		}
	}
	slices.SortFunc(m.Mounts, func(a, b Mount) int { return strings.Compare(a.Volume, b.Volume) })
	if err := m.inventory(); err != nil {
		return Plan{}, Manifest{}, err
	}
	return p, m, nil
}

// The local lifecycle policy is mandatory; these are additional format
// invariants, not a replacement for checking the daemon and ID maps.
func isolatedConfig(cfg map[string]string, owner Identity) bool {
	required := map[string]string{
		ownerKey: owner.Marker, "volatile.uuid": owner.UUID, "volatile.base_image": owner.Fingerprint,
		"boot.autostart": "false", "security.privileged": "false", "security.nesting": "false",
		"security.guestapi": "false", "security.idmap.isolated": "true", "security.protection.delete": "true",
		"limits.cpu": "1", "limits.memory": "512MiB", "limits.processes": "256",
	}
	for k, v := range required {
		if cfg[k] != v {
			return false
		}
	}
	for k := range cfg {
		if _, ok := required[k]; !ok && !strings.HasPrefix(k, "image.") && !strings.HasPrefix(k, "volatile.") {
			return false
		}
	}
	v := cfg["image.requirements.privileged"]
	return (v == "" || v == "false") && cfg["image.type"] != "oci"
}

func portableDevice(d map[string]string) bool {
	// Values for pool, path, source, parent and device names are checked by PlanExport.
	var keys []string
	switch d["type"] {
	case "disk":
		keys = []string{"type", "pool", "path", "source", "dependent"}
	case "unix-char":
		keys = []string{"type", "path", "source"}
	case "nic":
		keys = []string{"type", "name", "nictype", "parent", "attached", "connected", "hwaddr", "ipv4.address", "ipv6.address"}
		if d["name"] != "" && !validBridge(d["name"]) {
			return false
		}
	default:
		return false
	}
	for k := range d {
		if !slices.Contains(keys, k) {
			return false
		}
	}
	return true
}
