package lxcroot

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"fnos-router/internal/lxcreview"
)

// Root command channel: one bounded packet per local privileged request.
// It is only reachable through the root-owned control socket and is scoped to
// read-only host evidence plus the fixed LXC lifecycle used by the panel.
const (
	CommandPrefix = "lxc/v1\n"
	MaxRequest    = 4096
	MaxResponse   = 64 << 10
)

var ErrUnconfirmed = errors.New("本机操作结果未确认，请刷新核对，勿重复提交")

// The root service handles one connection at a time. Serialize client calls so
// parallel panel reads queue instead of timing out against each other.
var commandSlot = make(chan struct{}, 1)
var archiving atomic.Bool

type InstanceSpec struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Bridge      string   `json:"bridge"`
	MAC         string   `json:"mac"`
	AddressMode string   `json:"addressMode"`
	Address     string   `json:"address,omitempty"`
	Gateway     string   `json:"gateway,omitempty"`
	DNS         []string `json:"dns,omitempty"`
	MemoryMiB   int      `json:"memoryMiB"`
	VCPUs       int      `json:"vcpus"`
	ImageID     string   `json:"imageId,omitempty"`
	ImagePath   string   `json:"imagePath,omitempty"`
	ImageSHA256 string   `json:"imageSha256,omitempty"`
	ImageSize   int64    `json:"imageSize,omitempty"`
	ImageFormat string   `json:"imageFormat,omitempty"`
}

// Leave room for host services. Use Bavail, not the blocks reserved for root.
const ReserveBytes int64 = 1 << 30
const MaxArchiveBytes int64 = 4 << 30

func DiskCapacity(path string) *Capacity {
	var st syscall.Statfs_t
	if syscall.Statfs(path, &st) != nil || st.Bsize <= 0 || st.Blocks == 0 || st.Bavail > st.Blocks {
		return nil
	}
	return &Capacity{Total: int64(st.Blocks) * st.Bsize, Available: int64(st.Bavail) * st.Bsize}
}

type Capacity struct {
	Total     int64 `json:"total"`
	Available int64 `json:"available"`
}

type Storage struct {
	Instances  *Capacity `json:"instances"`
	Exports    *Capacity `json:"exports"`
	Snapshots  *Capacity `json:"snapshots"`
	App        *Capacity `json:"app"`
	Reserve    int64     `json:"reserve"`
	MaxArchive int64     `json:"maxArchive"`
}

// Settings intentionally excludes identity, MAC, image and any host path.
type Settings struct {
	ApplyLimits bool     `json:"applyLimits,omitempty"`
	Revision    string   `json:"revision"`
	Name        string   `json:"name"`
	Bridge      string   `json:"bridge"`
	MemoryMiB   int      `json:"memoryMiB"`
	VCPUs       int      `json:"vcpus"`
	AddressMode string   `json:"addressMode"`
	Address     string   `json:"address,omitempty"`
	Gateway     string   `json:"gateway,omitempty"`
	DNS         []string `json:"dns,omitempty"`
}

type InstanceView struct {
	OpenClashCore    string       `json:"openClashCore,omitempty"`
	OpenClashSetting string       `json:"openClashSetting,omitempty"`
	Revision         string       `json:"revision"`
	OpenClash        string       `json:"openClash"`
	LimitsConfigured bool         `json:"limitsConfigured"`
	Config           InstanceSpec `json:"config"`
	State            string       `json:"state"`
	Connected        bool         `json:"connected"`
	Veth             string       `json:"veth,omitempty"`
	OVSPort          int          `json:"ovsPort,omitempty"`
	OVSLink          string       `json:"ovsLink,omitempty"`
	Addresses        []string     `json:"addresses,omitempty"`
	LANIPv4          string       `json:"lanIPv4,omitempty"`
	Gateway          string       `json:"gateway,omitempty"`
	PID              int          `json:"pid,omitempty"`
}

// GuestNetwork reports observations from a single user-requested diagnostic.
// These observations cannot authorize operations or certify Internet access.
type GuestNetwork struct {
	Forwarding   bool   `json:"forwarding"`
	DefaultRoute bool   `json:"defaultRoute"`
	Redirects    bool   `json:"redirects"`
	DNSListening bool   `json:"dnsListening"`
	OpenClash    string `json:"openClash"`
	Mode         string `json:"mode"`
	TunDevice    bool   `json:"tunDevice"`
	TunInterface bool   `json:"tunInterface"`
	TunRoute     bool   `json:"tunRoute"`
}

// StartChecks describes the planned configuration, never a live address.
type StartChecks struct {
	Address string `json:"address,omitempty"`
	Probe   string `json:"probe,omitempty"`
	Console string `json:"console,omitempty"`
}

// Diagnose is a bounded, read-only explanation of why a managed container is
// not reachable. It never changes host or guest state.
type Diagnose struct {
	StartChecks *StartChecks  `json:"startChecks,omitempty"`
	Guest       *GuestNetwork `json:"guest,omitempty"`
	LANIPv4     string        `json:"lanIPv4,omitempty"`
	BootError   string        `json:"bootError,omitempty"`
	ID          string        `json:"id"`
	State       string        `json:"state"`
	PID         int           `json:"pid,omitempty"`
	Bridge      string        `json:"bridge,omitempty"`
	Veth        string        `json:"veth,omitempty"`
	VethState   string        `json:"vethState,omitempty"`
	OVSPort     int           `json:"ovsPort"`
	OVSLink     string        `json:"ovsLink,omitempty"`
	Addresses   []string      `json:"addresses,omitempty"`
	Gateway     string        `json:"gateway,omitempty"`
	HostToGuest string        `json:"hostToGuest,omitempty"`
	GuestToGW   string        `json:"guestToGateway,omitempty"`
	Problems    []string      `json:"problems"`
}

// PortInfo is one OVSDB port of a bridge, read from the local database.
type PortInfo struct {
	Name   string `json:"name"`
	Ofport int    `json:"ofport"`
	Link   string `json:"link,omitempty"`
	Admin  string `json:"admin,omitempty"`
	Type   string `json:"type,omitempty"`
	MAC    string `json:"mac,omitempty"`
}

// BridgeInfo is the real host state of one OVS bridge: sysfs facts of the
// bridge netdev plus its OVSDB ports.
type BridgeInfo struct {
	Name      string     `json:"name"`
	Status    string     `json:"status"`
	OperState string     `json:"operState,omitempty"`
	Carrier   string     `json:"carrier,omitempty"`
	AdminUp   bool       `json:"adminUp"`
	MTU       int        `json:"mtu,omitempty"`
	MAC       string     `json:"mac,omitempty"`
	Flags     string     `json:"flags,omitempty"`
	Addresses []string   `json:"addresses,omitempty"`
	Ports     []PortInfo `json:"ports"`
}

// PackageSpec is a verified cached guest package handed to the root service.
type PackageSpec struct {
	ID     string `json:"id"`
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
	Format string `json:"format"`
}

// ImportOptions overrides the archived network identity of an imported
// container. An empty MAC asks the service for a fresh one.
type ImportOptions struct {
	Name        string   `json:"name,omitempty"`
	Bridge      string   `json:"bridge,omitempty"`
	AddressMode string   `json:"addressMode,omitempty"`
	Address     string   `json:"address,omitempty"`
	Gateway     string   `json:"gateway,omitempty"`
	DNS         []string `json:"dns,omitempty"`
	MAC         string   `json:"mac,omitempty"`
	// Optional expected SHA-256 of the uploaded archive. When present the
	// root service re-checks the bytes before extracting anything.
	SHA256 string `json:"sha256,omitempty"`
}

// Archive describes one container export or snapshot on disk.
type Archive struct {
	Version   string `json:"version,omitempty"`
	Name      string `json:"name"`
	Size      int64  `json:"size"`
	SHA256    string `json:"sha256"`
	Created   int64  `json:"created"`
	Container string `json:"container"`
}

// InstallResult reports what the guest package manager did.
type InstallResult struct {
	Manager   string `json:"manager"`
	Installed bool   `json:"installed"`
	Output    string `json:"output,omitempty"`
}

type Command struct {
	Page       int            `json:"page,omitempty"`
	DeadlineMS int64          `json:"deadlineMs"`
	Settings   *Settings      `json:"settings,omitempty"`
	SHA256     string         `json:"sha256,omitempty"`
	Op         string         `json:"op"`
	ID         string         `json:"id,omitempty"`
	Action     string         `json:"action,omitempty"`
	Instance   *InstanceSpec  `json:"instance,omitempty"`
	Package    *PackageSpec   `json:"package,omitempty"`
	Options    *ImportOptions `json:"options,omitempty"`
}

type Result struct {
	Unconfirmed  bool           `json:"unconfirmed,omitempty"`
	NetworkReady bool           `json:"networkReady,omitempty"`
	Storage      *Storage       `json:"storage,omitempty"`
	OK           bool           `json:"ok"`
	Error        string         `json:"error,omitempty"`
	StartFailure string         `json:"startFailure,omitempty"`
	Bridges      []string       `json:"bridges,omitempty"`
	Instances    []InstanceView `json:"instances"`
	State        string         `json:"state,omitempty"`
	Diagnose     *Diagnose      `json:"diagnose,omitempty"`
	OVS          []BridgeInfo   `json:"ovs,omitempty"`
	Install      *InstallResult `json:"install,omitempty"`
	Archive      *Archive       `json:"archive,omitempty"`
	Page         *ArchivePage   `json:"page,omitempty"`
}

func readPacket(c interface {
	ReadMsgUnix([]byte, []byte) (int, int, int, *net.UnixAddr, error)
}, limit int) ([]byte, error) {
	buf := make([]byte, limit+1)
	n, oobn, flags, _, err := c.ReadMsgUnix(buf, nil)
	if err != nil || n <= 0 || n > limit || oobn != 0 || flags&(syscall.MSG_TRUNC|syscall.MSG_CTRUNC) != 0 {
		return nil, ErrUnconfirmed
	}
	return buf[:n], nil
}

func (Client) command(ctx context.Context, cmd Command) (Result, error) {
	if ctx == nil || ctx.Err() != nil || lxcreview.SelfAccount() != lxcreview.ReviewAccount {
		return Result{}, errUnavailable
	}
	if archiving.Load() {
		return Result{}, errors.New("正在处理容器归档，请在后台任务中查看进度")
	}
	select {
	case commandSlot <- struct{}{}:
		defer func() { <-commandSlot }()
	case <-ctx.Done():
		return Result{}, errUnavailable
	}
	switch cmd.Op {
	case "export", "snapshot", "restore":
		archiving.Store(true)
		defer archiving.Store(false)
	}
	deadline, ok := ctx.Deadline()
	if !ok {
		return Result{}, errUnavailable
	}
	cmd.DeadlineMS = deadline.UnixMilli()
	if ctx.Err() != nil {
		return Result{}, errUnavailable
	}
	raw, err := json.Marshal(cmd)
	if err != nil || len(raw)+len(CommandPrefix) > MaxRequest {
		return Result{}, ErrUnconfirmed
	}
	gid := uint32(os.Getegid())
	pin, ok := Observe(gid)
	if !ok {
		return Result{}, errUnavailable
	}
	dialCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	d := net.Dialer{}
	rawConn, err := d.DialContext(dialCtx, "unixpacket", Socket)
	if err != nil {
		return Result{}, errUnavailable
	}
	defer rawConn.Close()
	conn := rawConn.(*net.UnixConn)
	peer, err := lxcreview.Peer(conn)
	if err != nil || peer.Uid != 0 || peer.Gid != 0 || peer.Pid <= 1 {
		return Result{}, errUnavailable
	}
	if after, valid := Observe(gid); !valid || after != pin {
		return Result{}, errUnavailable
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return Result{}, errUnavailable
	}
	disarm := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer disarm()
	greeting, err := readPacket(conn, lxcreview.MaxReceipt)
	if err != nil || string(greeting) != Hello {
		return Result{}, errUnavailable
	}
	if after, valid := Observe(gid); !valid || after != pin {
		return Result{}, errUnavailable
	}
	request := CommandPrefix + string(raw)
	if n, err := conn.Write([]byte(request)); err != nil || n != len(request) {
		return Result{}, ErrUnconfirmed
	}
	response, err := readPacket(conn, MaxResponse)
	if err != nil || !strings.HasPrefix(string(response), CommandPrefix) {
		return Result{}, ErrUnconfirmed
	}
	after, valid := Observe(gid)
	again, peerErr := lxcreview.Peer(conn)
	if !valid || after != pin || peerErr != nil || again != peer {
		return Result{}, ErrUnconfirmed
	}
	var out Result
	if json.Unmarshal([]byte(strings.TrimPrefix(string(response), CommandPrefix)), &out) != nil {
		return Result{}, ErrUnconfirmed
	}
	if out.Unconfirmed {
		return out, errors.Join(ErrUnconfirmed, errors.New(out.Error))
	}
	if !out.OK {
		if out.Error == "" {
			out.Error = "本机服务拒绝了该操作"
		}
		return out, errors.New(out.Error)
	}
	return out, nil
}

// Bridges returns only the currently visible OVS bridge names from the root
// service. Package-account netlink/OVS socket permissions are not required.
func (c Client) Bridges(ctx context.Context) ([]string, error) {
	res, err := c.timed(ctx, Command{Op: "bridges"}, 45*time.Second)
	return res.Bridges, err
}

// OVSInfo returns the real host state of every visible OVS bridge.
func (c Client) OVSInfo(ctx context.Context) ([]BridgeInfo, error) {
	res, err := c.timed(ctx, Command{Op: "ovsinfo"}, 45*time.Second)
	return res.OVS, err
}

// LXCList returns containers managed under the application's fixed LXC path.
func (c Client) LXCList(ctx context.Context) ([]InstanceView, *Storage, error) {
	res, err := c.timed(ctx, Command{Op: "list"}, 60*time.Second)
	return res.Instances, res.Storage, err
}

// LXCCreate creates one stopped container from a verified cached rootfs.
func (c Client) LXCCreate(ctx context.Context, spec InstanceSpec) error {
	_, err := c.timed(ctx, Command{Op: "create", Instance: &spec}, ArchiveWait)
	return err
}

func (c Client) timed(ctx context.Context, cmd Command, limit time.Duration) (Result, error) {
	if ctx == nil {
		return Result{}, errUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	started := time.Now()
	res, err := c.command(ctx, cmd)
	if op := operationName(cmd); op != "" {
		log.Printf("lxc operation=%s result=%s elapsed_ms=%d", op, operationResult(ctx, res, err), time.Since(started).Milliseconds())
	}
	return res, err
}

// Never log arguments or raw errors: they may include guest output,
// credentials, addresses, an archive filename or a local path. Exclude polls.
func operationName(cmd Command) string {
	switch cmd.Op {
	case "create", "install", "configure", "diagnose", "export", "snapshot", "restore", "import", "snapshot-delete", "export-delete":
		return cmd.Op
	case "action":
		switch cmd.Action {
		case "start", "stop", "remove":
			return cmd.Action
		}
	}
	return ""
}

func operationResult(ctx context.Context, res Result, err error) string {
	switch {
	case err == nil && res.OK:
		if res.Install != nil && !res.Install.Installed {
			return "install-unconfirmed"
		}
		if res.Diagnose != nil && len(res.Diagnose.Problems) > 0 {
			return "diagnostic-findings"
		}
		return "ok"
	case ctx.Err() != nil:
		return "interrupted"
	case errors.Is(err, errUnavailable):
		return "service-unavailable"
	case errors.Is(err, ErrUnconfirmed):
		return "unconfirmed"
	case res.Error != "":
		// Only log fixed labels, never arbitrary text from the response.
		switch res.StartFailure {
		case "network-preflight", "console-config", "lxc-start-failed", "guest-exited", "network-readiness":
			return res.StartFailure
		}
		return "service-error"
	default:
		return "unconfirmed"
	}
}

// LXCInstall installs a verified package into a running container.
func (c Client) LXCInstall(ctx context.Context, id string, pkg PackageSpec) (InstallResult, error) {
	res, err := c.timed(ctx, Command{Op: "install", ID: id, Package: &pkg}, 300*time.Second)
	if err != nil {
		return InstallResult{}, err
	}
	if res.Install == nil {
		return InstallResult{}, ErrUnconfirmed
	}
	return *res.Install, nil
}

// LXCExport archives a stopped container for download or migration.
func (c Client) LXCExport(ctx context.Context, id string) (Archive, error) {
	res, err := c.timed(ctx, Command{Op: "export", ID: id}, ArchiveWait)
	if err != nil {
		return Archive{}, err
	}
	if res.Archive == nil {
		return Archive{}, ErrUnconfirmed
	}
	return *res.Archive, nil
}

// LXCSnapshot stores a server-side snapshot of a stopped container.
func (c Client) LXCSnapshot(ctx context.Context, id string) (Archive, error) {
	res, err := c.timed(ctx, Command{Op: "snapshot", ID: id}, ArchiveWait)
	if err != nil {
		return Archive{}, err
	}
	if res.Archive == nil {
		return Archive{}, ErrUnconfirmed
	}
	return *res.Archive, nil
}

// LXCArchives fetches one bounded metadata page. File contents are read only
// when a user requests a digest, a download, deletion or restoration.
func (c Client) LXCArchives(ctx context.Context, kind, id string, page int) (ArchivePage, error) {
	res, err := c.timed(ctx, Command{Op: "archives", Action: kind, ID: id, Page: page}, 120*time.Second)
	if err != nil {
		return ArchivePage{}, err
	}
	if res.Page == nil || res.Page.Page < 1 || res.Page.Pages < res.Page.Page || len(res.Page.Items) > ArchivePageSize {
		return ArchivePage{}, ErrUnconfirmed
	}
	return *res.Page, nil
}

// LXCDeleteArchive removes one stored backup or snapshot.
func (c Client) LXCDeleteArchive(ctx context.Context, name, sha string, backup bool) error {
	op := "snapshot-delete"
	if backup {
		op = "export-delete"
	}
	_, err := c.timed(ctx, Command{Op: op, Action: name, SHA256: sha}, 60*time.Second)
	return err
}

// LXCRestore replaces a stopped container with one of its snapshots.
func (c Client) LXCRestore(ctx context.Context, id, name, sum string) (Archive, error) {
	res, err := c.timed(ctx, Command{Op: "restore", ID: id, Action: name, SHA256: sum}, ArchiveWait)
	if res.Archive != nil {
		return *res.Archive, err
	}
	if err == nil {
		err = ErrUnconfirmed
	}
	return Archive{}, err
}

// LXCImport restores an uploaded archive as a new container.
func (c Client) LXCImport(ctx context.Context, path string, opts ImportOptions) (InstanceSpec, error) {
	res, err := c.timed(ctx, Command{Op: "import", Action: path, Options: &opts}, ArchiveWait)
	if err != nil {
		return InstanceSpec{}, err
	}
	if len(res.Instances) != 1 {
		return InstanceSpec{}, ErrUnconfirmed
	}
	return res.Instances[0].Config, nil
}

// LXCDiagnose explains the current reachability of one managed container.
func (c Client) LXCDiagnose(ctx context.Context, id string) (Diagnose, error) {
	res, err := c.timed(ctx, Command{Op: "diagnose", ID: id}, 90*time.Second)
	if err != nil {
		return Diagnose{}, err
	}
	if res.Diagnose == nil {
		return Diagnose{}, ErrUnconfirmed
	}
	return *res.Diagnose, nil
}

// LXCAction controls one managed container: start, stop or remove.
func (c Client) LXCAction(ctx context.Context, id, action string) (string, bool, error) {
	res, err := c.timed(ctx, Command{Op: "action", ID: id, Action: action}, 300*time.Second)
	return res.State, res.NetworkReady, err
}

func (c Client) LXCConfigure(ctx context.Context, id string, settings Settings) error {
	res, err := c.timed(ctx, Command{Op: "configure", ID: id, Settings: &settings}, 60*time.Second)
	if err == nil && res.State != "stopped" {
		return ErrUnconfirmed
	}
	return err
}
