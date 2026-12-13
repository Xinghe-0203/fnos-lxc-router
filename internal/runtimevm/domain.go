package runtimevm

import (
	"crypto/rand"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
)

type Spec struct {
	ID         string   `json:"id"`
	MAC        string   `json:"mac"`
	Bridge     string   `json:"bridge"`
	Disk       string   `json:"disk"`
	ExtraDisks []string `json:"extraDisks,omitempty"`
	MemoryMiB  int      `json:"memoryMiB"`
	VCPUs      int      `json:"vcpus"`
}
type Status struct {
	ID        string `json:"id"`
	State     string `json:"state"`
	MAC       string `json:"mac"`
	Bridge    string `json:"bridge"`
	Connected bool   `json:"connected"`
}

var (
	idPattern    = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,47}$`)
	uuidPattern  = regexp.MustCompile(`^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$`)
	errOwnership = errors.New("虚拟机标识或设备与创建记录不符，已拒绝操作")
)

func newUUID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:]), nil
}
func normalizeMAC(s string) (string, error) {
	if s == "" {
		b := make(net.HardwareAddr, 6)
		if _, err := rand.Read(b); err != nil {
			return "", err
		}
		b[0] = b[0]&0xfc | 2 // locally administered unicast
		return b.String(), nil
	}
	mac, err := net.ParseMAC(s)
	if err != nil || len(mac) != 6 || mac[0]&3 != 2 {
		return "", errors.New("请使用本地管理的单播 MAC 地址，例如 02:xx:xx:xx:xx:xx")
	}
	return mac.String(), nil
}

func (m *Manager) instanceDir(id string) (string, error) {
	if !idPattern.MatchString(id) || !filepath.IsAbs(m.dataDir) {
		return "", errors.New("无效实例 ID 或数据目录")
	}
	// The fnOS app data root itself can be a system-provided symlink.
	base, err := filepath.EvalSymlinks(m.dataDir)
	if err != nil {
		return "", errors.New("无法解析应用数据目录")
	}
	dir := filepath.Join(base, "instances", id)
	resolved, err := filepath.EvalSymlinks(dir)
	if err != nil || resolved != dir {
		return "", errors.New("实例目录不存在或包含符号链接")
	}
	return dir, nil
}

func regular(path string) (os.FileInfo, error) {
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || st.Size() == 0 {
		return nil, errors.New("文件不存在、为空或并非普通文件")
	}
	if info, ok := st.Sys().(*syscall.Stat_t); !ok || info.Nlink != 1 {
		return nil, errors.New("拒绝使用硬链接文件")
	}
	return st, nil
}

func (s Spec) disks() []string { return append([]string{s.Disk}, s.ExtraDisks...) }

func (m *Manager) validate(s Spec) (Spec, error) {
	if !bridgePattern.MatchString(s.Bridge) || s.Bridge == "lo" || s.VCPUs < 1 || s.VCPUs > 8 || s.MemoryMiB < 128 || s.MemoryMiB > 8192 || len(s.ExtraDisks) > 7 {
		return Spec{}, errors.New("检查网桥、CPU (1–8)、内存 (128–8192 MiB) 和磁盘数量 (1–8)")
	}
	dir, err := m.instanceDir(s.ID)
	if err != nil {
		return Spec{}, err
	}
	disks := s.disks()
	var total int64
	for i, path := range disks {
		name := fmt.Sprintf("disk%d.raw", i)
		want := filepath.Join(dir, name)
		if path != want && path != filepath.Join(m.dataDir, "instances", s.ID, name) {
			return Spec{}, errors.New("仅支持实例目录下按序命名的 raw 磁盘")
		}
		st, e := regular(want)
		if e != nil {
			return Spec{}, e
		}
		if st.Size()%512 != 0 || st.Size() > 64<<30-total {
			return Spec{}, errors.New("磁盘大小须为扇区整数倍且合计不超过 64 GiB")
		}
		total += st.Size()
		disks[i] = want
	}
	s.Disk, s.ExtraDisks = disks[0], disks[1:]
	s.MAC, err = normalizeMAC(s.MAC)
	return s, err
}

// This record stays local. Migration transfers disks and validated metadata,
// never host-specific XML, the libvirt UUID or this ownership record.
type record struct {
	Spec
	UUID string `json:"uuid"`
}

func (m *Manager) load(id string) (record, error) {
	dir, e := m.instanceDir(id)
	if e != nil {
		return record{}, e
	}
	path := filepath.Join(dir, ".libvirt.json")
	st, e := regular(path)
	if e != nil || st.Size() > 65536 {
		return record{}, errOwnership
	}
	data, e := os.ReadFile(path)
	var r record
	if e != nil || json.Unmarshal(data, &r) != nil || !uuidPattern.MatchString(r.UUID) || r.ID != id || r.MAC == "" {
		return record{}, errOwnership
	}
	return r, nil
}

func (r record) save() error {
	path := filepath.Join(filepath.Dir(r.Disk), ".libvirt.json")
	f, e := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return errors.New("创建记录已存在或不可写，未定义虚拟机")
	}
	e = json.NewEncoder(f).Encode(r)
	if e == nil {
		e = f.Sync()
	}
	if closeErr := f.Close(); e == nil {
		e = closeErr
	}
	if e != nil {
		os.Remove(path)
		return errors.New("保存实例创建记录失败")
	}
	return nil
}

type diskXML struct {
	Type   string `xml:"type,attr"`
	Device string `xml:"device,attr"`
	Driver struct {
		Name string `xml:"name,attr"`
		Type string `xml:"type,attr"`
	} `xml:"driver"`
	Source struct {
		File string `xml:"file,attr"`
	} `xml:"source"`
	Target struct {
		Dev string `xml:"dev,attr"`
		Bus string `xml:"bus,attr"`
	} `xml:"target"`
}
type nicXML struct {
	XMLName xml.Name `xml:"interface"`
	Type    string   `xml:"type,attr"`
	MAC     struct {
		Address string `xml:"address,attr"`
	} `xml:"mac"`
	Source struct {
		Bridge string `xml:"bridge,attr"`
	} `xml:"source"`
	Port struct {
		Type string `xml:"type,attr"`
	} `xml:"virtualport"`
	Model struct {
		Type string `xml:"type,attr"`
	} `xml:"model"`
	Link struct {
		State string `xml:"state,attr"`
	} `xml:"link"`
}

type domainXML struct {
	XMLName xml.Name `xml:"domain"`
	Type    string   `xml:"type,attr"`
	Name    string   `xml:"name"`
	UUID    string   `xml:"uuid"`
	Owner   struct {
		ID string `xml:"urn:fnos-router:v1 instance"`
	} `xml:"metadata"`
	Memory struct {
		Unit string `xml:"unit,attr"`
		Size int    `xml:",chardata"`
	} `xml:"memory"`
	VCPUs int `xml:"vcpu"`
	OS    struct {
		Type struct {
			Arch string `xml:"arch,attr"`
			Kind string `xml:",chardata"`
		} `xml:"type"`
		Boot struct {
			Dev string `xml:"dev,attr"`
		} `xml:"boot"`
		Loader *string `xml:"loader,omitempty"`
		NVRAM  *string `xml:"nvram,omitempty"`
	} `xml:"os"`
	ACPI   struct{}  `xml:"features>acpi"`
	Reboot string    `xml:"on_reboot"`
	Disks  []diskXML `xml:"devices>disk"`
	NICs   []nicXML  `xml:"devices>interface"`
	Serial struct {
		Type   string `xml:"type,attr"`
		Target struct {
			Type string `xml:"type,attr"`
			Port int    `xml:"port,attr"`
		} `xml:"target"`
	} `xml:"devices>serial"`
	Filesystems []struct{} `xml:"devices>filesystem"`
	Hostdevs    []struct{} `xml:"devices>hostdev"`
}

// Booting always starts with the virtual cable unplugged. Host changes
// never persist a link-up state, including after a guest-initiated reboot.
func (r record) domain() domainXML {
	d := domainXML{Type: "kvm", Name: prefix + r.ID, UUID: r.UUID, VCPUs: r.VCPUs, Reboot: "destroy"}
	d.Owner.ID = r.ID
	d.Memory.Unit, d.Memory.Size = "MiB", r.MemoryMiB
	d.OS.Type.Arch, d.OS.Type.Kind, d.OS.Boot.Dev = "x86_64", "hvm", "hd"
	for i, path := range r.disks() {
		disk := diskXML{Type: "file", Device: "disk"}
		disk.Driver.Name, disk.Driver.Type = "qemu", "raw"
		disk.Source.File = path
		disk.Target.Dev, disk.Target.Bus = fmt.Sprintf("vd%c", 'a'+i), "virtio"
		d.Disks = append(d.Disks, disk)
	}
	n := nicXML{Type: "bridge"}
	n.MAC.Address, n.Source.Bridge, n.Port.Type, n.Model.Type, n.Link.State = r.MAC, r.Bridge, "openvswitch", "virtio", "down"
	d.NICs = []nicXML{n}
	d.Serial.Type, d.Serial.Target.Type = "pty", "isa-serial"
	return d
}

func (n nicXML) matches(r record) bool {
	return n.Type == "bridge" && n.Port.Type == "openvswitch" && n.Model.Type == "virtio" && n.Source.Bridge == r.Bridge && strings.EqualFold(n.MAC.Address, r.MAC)
}

func (r record) inspect(raw string) (nicXML, error) {
	var d domainXML
	want := r.domain()
	if xml.Unmarshal([]byte(raw), &d) != nil || d.UUID != r.UUID || d.Name != want.Name || d.Owner.ID != r.ID || d.Type != "kvm" || d.OS.Type.Arch != "x86_64" || d.OS.Loader != nil || d.OS.NVRAM != nil || len(d.Hostdevs)+len(d.Filesystems) > 0 || len(d.NICs) != 1 || !d.NICs[0].matches(r) || len(d.Disks) != len(want.Disks) || d.Reboot != "destroy" {
		return nicXML{}, errOwnership
	}
	for i, disk := range d.Disks {
		if disk != want.Disks[i] {
			return nicXML{}, errOwnership
		}
	}
	return d.NICs[0], nil
}
