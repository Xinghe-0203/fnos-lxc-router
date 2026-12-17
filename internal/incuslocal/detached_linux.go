package incuslocal

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"maps"
	"net"
	"net/http"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// DetachedPin is independent administrator inventory, not the offline project's journal and not a
// capability to start an instance. No bridge, host NIC or URL is an input.
type DetachedPin struct {
	ServerSHA256 string
	InstanceUUID string
	ImageSHA256  string
	Pool         string
}

const (
	labProject = "fnos-router-lab"
	labGuest   = "fr-lab"
)

var (
	errLabPin     = errors.New("请使用单独核对的实验环境证书、实例 UUID、镜像指纹和池")
	errLabServer  = errors.New("未核实独立本机 Incus 身份或缺少 nic_attached_connected 等必要扩展")
	errLabNetwork = errors.New("专用托管网络的配置、引用或接口状态与未接网基线不符")
	errLabGuest   = errors.New("实验实例不是已核对的关机实例，或网卡不符合 attached=false 限制")
)

var labNetworkPathPattern = regexp.MustCompile("^/networks/frl[0-9a-f]{12}(/state)?$")

func labReadPath(path string) bool {
	switch path {
	case "", "/operations", "/projects/" + labProject, "/instances/" + labGuest, "/instances/" + labGuest + "/state":
		return true
	}
	if pool, ok := strings.CutPrefix(path, "/storage-pools/"); ok {
		return poolName.MatchString(pool)
	}
	return labNetworkPathPattern.MatchString(path)
}

// Incus uses Linux interface names (15 bytes). Match a dedicated lab-only
// name as well as the *full* operator-recorded UUID in network metadata.
// A name/label match is NOT proof of kernel or OVS port ownership.
func (p DetachedPin) bridge() string {
	return "frl" + strings.ReplaceAll(p.InstanceUUID, "-", "")[:12]
}

func (p DetachedPin) mac(prefix byte) string {
	// The UUID has already passed the fixed lowercase v4 format check.
	b, _ := hex.DecodeString(strings.ReplaceAll(p.InstanceUUID, "-", "")[:10])
	return net.HardwareAddr(append([]byte{prefix}, b...)).String()
}

type labServer struct {
	Auth       string   `json:"auth"`
	Method     string   `json:"auth_user_method"`
	User       string   `json:"auth_user_name"`
	Public     *bool    `json:"public"`
	API        string   `json:"api_version"`
	APIStatus  string   `json:"api_status"`
	Extensions []string `json:"api_extensions"`
	Env        struct {
		Server      string   `json:"server"`
		Version     string   `json:"server_version"`
		PID         int      `json:"server_pid"`
		Project     string   `json:"project"`
		Kernel      string   `json:"kernel"`
		Arch        string   `json:"kernel_architecture"`
		Supported   []string `json:"architectures"`
		Clustered   *bool    `json:"server_clustered"`
		Fingerprint string   `json:"certificate_fingerprint"`
		Certificate string   `json:"certificate"`
	} `json:"environment"`
}

func (s labServer) matches(pin DetachedPin) bool {
	e := s.Env
	if s.Auth != "trusted" || s.Method != "unix" || s.User != "root" || s.API != "1.0" || s.APIStatus != "stable" ||
		s.Public == nil || *s.Public || e.Server != "incus" || e.Version == "" || e.PID <= 1 ||
		e.Project != labProject || e.Clustered == nil || *e.Clustered || e.Kernel != "Linux" ||
		(e.Arch != "x86_64" && e.Arch != "aarch64") || !slices.Contains(e.Supported, e.Arch) ||
		e.Fingerprint != pin.ServerSHA256 || strings.Count(e.Certificate, "-----BEGIN ") != 1 ||
		!strings.HasPrefix(e.Certificate, "-----BEGIN CERTIFICATE-----") {
		return false
	}
	block, rest := pem.Decode([]byte(e.Certificate))
	if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || len(rest) != 0 {
		return false
	}
	fingerprint := sha256.Sum256(block.Bytes)
	cert, err := x509.ParseCertificate(block.Bytes)
	now := time.Now()
	if hex.EncodeToString(fingerprint[:]) != pin.ServerSHA256 || err != nil || now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
		return false
	}
	for _, ext := range []string{"auth_user", "network", "network_state_vlan", "network_state_bond_bridge", "network_state_ovn",
		"instances", "projects", "projects_restrictions", "projects_limits_instances",
		"projects_networks", "projects_networks_restricted_access", "storage", "id_map", "container_protection_delete",
		"instance_all_projects", "restrict_dev_incus", "network_state", "networks_all_projects", "nic_attached_connected"} {
		if !slices.Contains(s.Extensions, ext) {
			return false
		}
	}
	return true
}

// No inheritance from unrestricted profiles or access to unmanaged devices.
// features.networks=false is deliberate: the only allowed shared network is
// the dedicated managed lab network, not the host's management bridge.
func (p DetachedPin) matchesProject(pr project) bool {
	return pr.Name == labProject && maps.Equal(pr.Config, map[string]string{
		"features.images": "true", "features.profiles": "true", "features.storage.volumes": "true",
		"features.storage.buckets": "true", "features.networks": "false", "features.networks.zones": "false",
		"limits.instances": "1", "restricted": "true", "restricted.containers.privilege": "isolated",
		"restricted.devices.nic": "managed", "restricted.devices.disk": "managed", "restricted.networks.access": p.bridge(),
	})
}

type labNetwork struct {
	Name, Project, Type, Status string
	Managed                     *bool
	UsedBy                      []string `json:"used_by"`
	Locations                   []string
	Config                      map[string]string
}

func (p DetachedPin) matchesNetwork(n labNetwork) bool {
	if n.Name != p.bridge() || n.Project != "default" || n.Type != "bridge" || n.Status != "Created" ||
		n.Managed == nil || !*n.Managed || len(n.Locations) != 1 || n.Locations[0] == "" ||
		!slices.Equal(n.UsedBy, []string{"/1.0/instances/" + labGuest + "?project=" + labProject}) {
		return false
	}
	// Exact allow-list: no external_interfaces, tunnels, routes, automatic
	// subnet, DNS, DHCP, firewall, forwarding, NAT or raw daemon settings.
	return maps.Equal(n.Config, map[string]string{
		"user.fnos-router.lab": p.InstanceUUID,
		"bridge.driver":        "openvswitch", "bridge.hwaddr": p.mac(2), "dns.mode": "none",
		"ipv4.address": "none", "ipv4.dhcp": "false", "ipv4.nat": "false", "ipv4.firewall": "false", "ipv4.routing": "false",
		"ipv6.address": "none", "ipv6.dhcp": "false", "ipv6.nat": "false", "ipv6.firewall": "false", "ipv6.routing": "false",
	})
}

type labInterface struct {
	Type, State, Hwaddr     string
	MTU                     int
	Addresses               []json.RawMessage
	Counters                map[string]json.RawMessage
	Bond, Bridge, VLAN, OVN json.RawMessage
}

func (p DetachedPin) matchesInterface(n labInterface) bool {
	if n.Type != "broadcast" || n.State != "up" || n.Hwaddr != p.mac(2) || n.MTU != 1500 ||
		n.Addresses == nil || len(n.Addresses) != 0 || len(n.Counters) != 4 ||
		string(n.Bond) != "null" || string(n.Bridge) != "null" || string(n.VLAN) != "null" || string(n.OVN) != "null" {
		return false
	}
	for _, k := range []string{"bytes_received", "bytes_sent", "packets_received", "packets_sent"} {
		if string(n.Counters[k]) != "0" {
			return false
		}
	}
	return true
}

func (p DetachedPin) matchesGuest(i instance, arch string) bool {
	if i.Project != labProject || i.Name != labGuest || i.Type != "container" || i.Arch != arch || i.Code != 102 ||
		i.Config["volatile.uuid"] != p.InstanceUUID || i.Config["volatile.uuid.generation"] != p.InstanceUUID ||
		i.Config["volatile.base_image"] != p.ImageSHA256 || !maps.Equal(i.Config, i.Effective) ||
		i.Ephemeral == nil || *i.Ephemeral || i.Stateful == nil || *i.Stateful || i.Profiles == nil || len(i.Profiles) != 0 ||
		!safePrivilege(i.Config["image.requirements.privileged"]) || i.Config["image.type"] == "oci" ||
		i.verifyConfig(unprivilegedConfig()) != nil {
		return false
	}
	// A fresh fixture need not have a last-power record. If present,
	// disagreement with the stopped state requires manual investigation.
	if power, ok := i.Config["volatile.last_state.power"]; ok && power != "STOPPED" {
		return false
	}
	if ready, ok := i.Config["volatile.last_state.ready"]; ok && ready != "false" {
		return false
	}
	// No parent=, host_name, routes or extra device options. All NIC
	// volatile fields, including a stale host_name, fail verifyConfig.
	want := devices{
		"root": {"type": "disk", "pool": p.Pool, "path": "/"},
		"eth0": {"type": "nic", "name": "eth0", "network": p.bridge(), "hwaddr": p.mac(6), "attached": "false"},
	}
	return reflect.DeepEqual(i.Devices, want) && reflect.DeepEqual(i.Expanded, want)
}

type labSample struct {
	server  labServer
	project project
	pool    struct{ Name, Status, Driver string }
	network labNetwork
	link    labInterface
	guest   struct {
		instance
		Status string
	}
	state struct {
		Status  string
		Code    int    `json:"status_code"`
		PID     *int64 `json:"pid"`
		Network json.RawMessage
	}
}

func (c *Client) labRead(ctx context.Context, path string, dst any) error {
	env, err := c.exchangeLocal(ctx, labProject, http.MethodGet, path, nil)
	if err != nil {
		return err
	}
	if env.Status != "Success" || json.Unmarshal(env.Metadata, dst) != nil {
		return ErrUnavailable
	}
	return nil
}

func (c *Client) labIdle(ctx context.Context) error {
	var groups map[string][]string
	if err := c.labRead(ctx, "/operations", &groups); err != nil {
		return err
	}
	if groups == nil || len(groups) != 0 {
		return ErrBusy
	}
	return nil
}

func (c *Client) sampleDetached(ctx context.Context, p DetachedPin, s *labSample) error {
	if err := c.labRead(ctx, "", &s.server); err != nil {
		return err
	}
	if !s.server.matches(p) {
		return errLabServer
	}
	if err := c.labIdle(ctx); err != nil {
		return err
	}
	if err := c.labRead(ctx, "/projects/"+labProject, &s.project); err != nil {
		return err
	}
	if !p.matchesProject(s.project) {
		return ErrPolicy
	}
	if err := c.labRead(ctx, "/storage-pools/"+p.Pool, &s.pool); err != nil {
		return err
	}
	if s.pool.Name != p.Pool || s.pool.Status != "Created" || !slices.Contains([]string{"dir", "btrfs", "lvm", "zfs"}, s.pool.Driver) {
		return ErrPolicy
	}
	if err := c.labRead(ctx, "/networks/"+p.bridge(), &s.network); err != nil {
		return err
	}
	if !p.matchesNetwork(s.network) {
		return errLabNetwork
	}
	if err := c.labRead(ctx, "/networks/"+p.bridge()+"/state", &s.link); err != nil {
		return err
	}
	if !p.matchesInterface(s.link) {
		return errLabNetwork
	}
	if err := c.labRead(ctx, "/instances/"+labGuest, &s.guest); err != nil {
		return err
	}
	if s.guest.Status != "Stopped" || !p.matchesGuest(s.guest.instance, s.server.Env.Arch) {
		return errLabGuest
	}
	if err := c.labRead(ctx, "/instances/"+labGuest+"/state", &s.state); err != nil {
		return err
	}
	if s.state.Status != "Stopped" || s.state.Code != 102 || s.state.PID == nil || *s.state.PID != 0 ||
		string(s.state.Network) != "null" {
		return errLabGuest
	}
	return c.labIdle(ctx)
}

// CheckDetached samples only a stopped, pre-provisioned lab guest and
// rejects drift. It never changes the offline journal or pending flags.
// Incus used_by is permission-filtered, and counters/addresses can be
// incomplete. This is not a lease, an OVS topology proof, or a start grant.
func (c *Client) CheckDetached(ctx context.Context, p DetachedPin) error {
	if !validHex(p.ServerSHA256, 64) || !uuidV4.MatchString(p.InstanceUUID) ||
		!validHex(p.ImageSHA256, 64) || !poolName.MatchString(p.Pool) {
		return errLabPin
	}
	if !c.mu.TryLock() {
		return ErrBusy
	}
	defer c.mu.Unlock()
	if c.transport == nil {
		return ErrUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var first, second labSample
	if err := c.sampleDetached(ctx, p, &first); err != nil {
		return err
	}
	if err := c.sampleDetached(ctx, p, &second); err != nil {
		return err
	}
	var end labServer
	if err := c.labRead(ctx, "", &end); err != nil {
		return err
	}
	if !end.matches(p) || !reflect.DeepEqual(second.server, end) {
		return errLabServer
	}
	if !reflect.DeepEqual(first, second) {
		return ErrState
	}
	return ctx.Err()
}

// Go's JSON decoder silently merges duplicate keys, matching struct fields
// case-insensitively. Reject ambiguous provider replies, including nested
// device/config maps, before decoding. Depth and body size are bounded.
func unambiguousLabJSON(data []byte) bool {
	if !utf8.Valid(data) {
		return false
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	budget := 16384
	var visit func(int) bool
	visit = func(depth int) bool {
		budget--
		if depth > 24 || budget < 0 {
			return false
		}
		tok, err := d.Token()
		if err != nil {
			return false
		}
		open, nested := tok.(json.Delim)
		if !nested {
			return true
		}
		seen := map[string]bool{}
		for d.More() {
			if open == '{' {
				key, err := d.Token()
				s, ok := key.(string)
				name := strings.ToUpper(s)
				if err != nil || !ok || seen[name] {
					return false
				}
				seen[name] = true
			}
			if !visit(depth + 1) {
				return false
			}
		}
		_, err = d.Token()
		return err == nil
	}
	if !visit(0) {
		return false
	}
	_, err := d.Token()
	return err == io.EOF
}
