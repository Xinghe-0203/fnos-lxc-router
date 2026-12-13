package runtimevm

import (
	"context"
	"encoding/xml"
	"errors"
	"os"
	"slices"
	"strings"
)

func (m *Manager) names(ctx context.Context) ([]string, error) {
	out, e := m.read(ctx, "list", "--all", "--name")
	return strings.Split(out, "\n"), e
}

// UUID selectors avoid parsing untrusted names as command options. Check both
// the running NICs and the next-boot configuration of every persistent VM.
// This is not a claim that a sleeping or remote LAN client cannot conflict.
func (m *Manager) checkMAC(ctx context.Context, mac, skipUUID string) error {
	conflict := errors.New("MAC 与宿主机或其他虚拟机冲突")
	ifaces, e := m.interfaces()
	if e != nil {
		return errors.New("无法检查本机 MAC")
	}
	for _, iface := range ifaces {
		if strings.EqualFold(iface.HardwareAddr.String(), mac) {
			return conflict
		}
	}
	for _, inactive := range []bool{false, true} {
		args := []string{"list", "--uuid"}
		if inactive {
			args = append(args, "--all", "--persistent")
		}
		out, e := m.read(ctx, args...)
		if e != nil {
			return e
		}
		for _, uuid := range strings.Fields(out) {
			if !uuidPattern.MatchString(uuid) {
				return errors.New("无法核对虚拟机 UUID")
			}
			if uuid == skipUUID {
				continue
			}
			args = []string{"domiflist", uuid}
			if inactive {
				args = append(args, "--inactive")
			}
			info, e := m.read(ctx, args...)
			if e != nil {
				return e
			}
			if slices.Contains(strings.Fields(strings.ToLower(info)), mac) {
				return conflict
			}
		}
	}
	return nil
}

func (m *Manager) checkReady(ctx context.Context, br string) error {
	report := m.Preflight(ctx)
	for _, c := range report.Checks {
		if !c.OK {
			return errors.New(c.Detail)
		}
	}
	return m.checkBridge(ctx, br)
}

// withXML only stages data produced internally or reported by system libvirt.
// The path is never chosen by an API caller.
func (m *Manager) withXML(value []byte, fn func(string) error) error {
	f, e := os.CreateTemp(m.dataDir, ".vm-*.xml")
	if e != nil {
		return errors.New("无法创建临时设备描述")
	}
	defer os.Remove(f.Name())
	_, e = f.Write(value)
	if closeErr := f.Close(); e == nil {
		e = closeErr
	}
	if e != nil {
		return errors.New("无法写入临时设备描述")
	}
	return fn(f.Name())
}

// Create defines a stopped domain. It never overwrites a definition, starts a
// guest, edits a switch, or connects a NIC. A timeout may be ambiguous: keep
// its local owner record and disks until List or an administrator reconciles.
func (m *Manager) Create(ctx context.Context, s Spec) (Spec, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, e := m.validate(s)
	if e != nil {
		return Spec{}, e
	}
	if e = m.checkReady(ctx, s.Bridge); e != nil {
		return Spec{}, e
	}
	if e = m.checkMAC(ctx, s.MAC, ""); e != nil {
		return Spec{}, e
	}
	names, e := m.names(ctx)
	if e != nil {
		return Spec{}, e
	}
	if slices.Contains(names, prefix+s.ID) {
		return Spec{}, errors.New("同名虚拟机已存在，未覆盖")
	}
	uuid, e := newUUID()
	if e != nil {
		return Spec{}, e
	}
	r := record{s, uuid}
	doc, e := xml.Marshal(r.domain())
	if e != nil {
		return Spec{}, e
	}
	e = m.withXML(doc, func(path string) error {
		if err := r.save(); err != nil {
			return err
		}
		return m.change(ctx, "define", path, "--validate")
	})
	if e != nil {
		return Spec{}, e
	}
	return s, nil
}

func (m *Manager) status(ctx context.Context, r record) (Status, error) {
	doc, e := m.read(ctx, "dumpxml", r.UUID)
	if e != nil {
		return Status{}, e
	}
	nic, e := r.inspect(doc)
	if e != nil {
		return Status{}, e
	}
	state, e := m.read(ctx, "domstate", r.UUID)
	if e != nil {
		return Status{}, e
	}
	s := Status{ID: r.ID, MAC: r.MAC, Bridge: r.Bridge, State: "unknown", Connected: nic.Link.State != "down"}
	switch state {
	case "shut off":
		if s.Connected {
			return Status{}, errors.New("持久网卡必须保持断开，请检查虚拟机配置")
		}
		saved, err := m.read(ctx, "list", "--all", "--with-managed-save", "--uuid")
		if err != nil {
			return Status{}, err
		}
		s.State = "stopped"
		if slices.Contains(strings.Fields(saved), r.UUID) {
			s.State = "saved"
		}
	case "running", "idle":
		s.State = "running"
	case "in shutdown", "shutting down":
		s.State = "stopping"
	case "paused", "pmsuspended":
		s.State = "paused"
	}
	return s, nil
}

// List reports only domains with a matching local UUID, metadata and devices.
// Never infer that an unknown, suspended or saved guest is safe for export.
func (m *Manager) List(ctx context.Context) ([]Status, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	names, e := m.names(ctx)
	if e != nil {
		return nil, e
	}
	list := []Status{}
	for _, name := range names {
		id, ok := strings.CutPrefix(name, prefix)
		if !ok || !idPattern.MatchString(id) {
			continue
		}
		r, e := m.load(id)
		if e != nil {
			continue
		} // a name prefix alone does not imply ownership
		s, e := m.status(ctx, r)
		if e != nil {
			return nil, e
		}
		list = append(list, s)
	}
	return list, nil
}

func (m *Manager) Start(ctx context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, e := m.load(id)
	if e != nil {
		return e
	}
	if _, e = m.validate(r.Spec); e != nil {
		return e
	}
	if e = m.checkReady(ctx, r.Bridge); e != nil {
		return e
	}
	if e = m.checkMAC(ctx, r.MAC, r.UUID); e != nil {
		return e
	}
	s, e := m.status(ctx, r)
	if e != nil {
		return e
	}
	if s.State != "stopped" {
		return errors.New("只允许从完全关机状态启动")
	}
	// No --force-boot: managed save data must never be silently discarded.
	return m.change(ctx, "start", r.UUID)
}

// Stop is asynchronous and graceful. Never escalate to a forced power cut.
func (m *Manager) Stop(ctx context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, e := m.load(id)
	if e != nil {
		return e
	}
	s, e := m.status(ctx, r)
	if e != nil {
		return e
	}
	if s.State == "stopped" || s.State == "stopping" {
		return nil
	}
	if s.State != "running" {
		return errors.New("当前状态无法发送 ACPI 关机请求")
	}
	return m.change(ctx, "shutdown", r.UUID, "--mode", "acpi")
}

// Connect is intentionally separate from Start. Only call after confirming
// guest-side DHCP/RA safety and the target LAN, addressing and IP conflicts.
func (m *Manager) Connect(ctx context.Context, id string) error    { return m.link(ctx, id, true) }
func (m *Manager) Disconnect(ctx context.Context, id string) error { return m.link(ctx, id, false) }

func (m *Manager) link(ctx context.Context, id string, up bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, e := m.load(id)
	if e != nil {
		return e
	}
	return m.linkRecord(ctx, r, up)
}

// WithdrawTrial checks only the trial's owned NIC. A failed command or an
// unverified result must leave the watchdog armed. No fallback to persistent
// updates, global enumeration, or the name of some other interface.
func (m *Manager) WithdrawTrial(ctx context.Context, id, bridge, mac string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, err := m.load(id)
	if err != nil {
		return err
	}
	if bridge == "" || r.Bridge != bridge || !strings.EqualFold(r.MAC, mac) {
		return errOwnership
	}
	if err = m.linkRecord(ctx, r, false); err != nil {
		return err
	}
	after, err := m.status(ctx, r)
	if err != nil {
		return err
	}
	if after.Connected || after.State == "unknown" || after.State == "saved" {
		return errors.New("未能确认试接网卡已断开")
	}
	return nil
}

// Caller holds m.mu, and r was read from the local owner record under it.
func (m *Manager) linkRecord(ctx context.Context, r record, up bool) error {
	var e error
	state := "down"
	if up {
		if e = m.checkBridge(ctx, r.Bridge); e != nil {
			return e
		}
		if e = m.checkMAC(ctx, r.MAC, r.UUID); e != nil {
			return e
		}
		state = "up"
	}
	s, e := m.status(ctx, r)
	if e != nil {
		return e
	}
	if !up && !s.Connected {
		return nil
	}
	if s.State != "running" && (up || (s.State != "paused" && s.State != "stopping")) {
		return errors.New("来宾当前状态不允许调整网络")
	}
	if up && s.Connected {
		return nil
	}
	// domif-setlink alone falls back to persistent changes if the VM happens
	// to stop during the request. Generate XML only, then require --live.
	doc, e := m.read(ctx, "domif-setlink", r.UUID, r.MAC, state, "--print-xml")
	if e != nil {
		return e
	}
	var nic nicXML
	if xml.Unmarshal([]byte(doc), &nic) != nil || !nic.matches(r) || nic.Link.State != state {
		return errOwnership
	}
	return m.withXML([]byte(doc), func(path string) error {
		return m.change(ctx, "update-device", r.UUID, path, "--live")
	})
}
