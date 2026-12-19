package lxcnic

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
)

const (
	patchDir      = "/var/lib/.fnos-lxc-patch-test"
	patchApproval = "approval.v1"
)

type patchKernel struct {
	Node   vethNode
	RX, TX uint64
}

type patchAnchor struct {
	Enrollment patchEnrollment
	Directory  vethNode
	File       switchFile
	Kernel     [2]patchKernel
	Endpoint   switchEndpoint
}

func patchEnrolled(raw []byte, boot [32]byte) (patchEnrollment, error) {
	var e patchEnrollment
	if len(raw) == 0 || len(raw) > 2048 || json.Unmarshal(raw, &e) != nil || !e.valid() || sha256.Sum256([]byte(e.Boot+"\n")) != boot {
		return patchEnrollment{}, ErrPrivate
	}
	canonical, err := json.Marshal(e)
	if err != nil || !bytes.Equal(raw, append(canonical, '\n')) {
		return patchEnrollment{}, ErrPrivate
	}
	return e, nil
}

func (b patchLocal) matches(name string, iface *net.Interface, addresses []net.Addr) bool {
	return iface != nil && iface.Index == b.Index && iface.Name == name && iface.HardwareAddr.String() == b.MAC &&
		iface.Flags&(net.FlagUp|net.FlagRunning|net.FlagLoopback|net.FlagPointToPoint) == 0 && len(addresses) == 0
}

// Verify both internal ports separately in Linux, not only the OVSDB
// projection. A live, numbered or enslaved local management NIC is never
// eligible. Counter changes invalidate the observed zero-traffic cut.
func (b patchLocal) kernel(i int) (patchKernel, error) {
	var none patchKernel
	name := patchBridge(i)
	path, err := memberDirectory(AccessMember{Name: name}, true)
	if err != nil {
		return none, err
	}
	d, err := os.OpenRoot(path)
	if err != nil {
		return none, ErrActivationTopology
	}
	defer d.Close()
	st, err := d.Stat(".")
	if err != nil || !st.IsDir() {
		return none, ErrActivationTopology
	}
	f, err := net.InterfaceByName(name)
	if err != nil {
		return none, ErrActivationTopology
	}
	addrs, err := f.Addrs()
	if err != nil || !b.matches(name, f, addrs) {
		return none, ErrActivationTopology
	}
	master, err := filepath.EvalSymlinks(path + "/master")
	if err != nil {
		if _, e := d.Lstat("master"); !os.IsNotExist(e) {
			return none, ErrActivationTopology
		}
	} else if master != "/sys/devices/virtual/net/ovs-system" {
		return none, ErrActivationTopology
	}
	count := func(field string) (uint64, bool) {
		s, e := d.Lstat(field)
		if e != nil || !s.Mode().IsRegular() {
			return 0, false
		}
		in, e := d.OpenFile(field, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if e != nil {
			return 0, false
		}
		defer in.Close()
		v, e := io.ReadAll(io.LimitReader(in, 32))
		if e != nil || len(v) < 2 {
			return 0, false
		}
		n, e := strconv.ParseUint(string(v[:len(v)-1]), 10, 64)
		return n, e == nil && strconv.FormatUint(n, 10)+"\n" == string(v)
	}
	rx, a := count("statistics/rx_packets")
	tx, c := count("statistics/tx_packets")
	index, u := count("ifindex")
	again, e := memberDirectory(AccessMember{Name: name}, true)
	named, last := os.Lstat(path)
	if !a || !c || !u || index != uint64(b.Index) || e != nil || again != path || last != nil || !os.SameFile(st, named) {
		return none, ErrActivationTopology
	}
	node := switchIdentity(st)
	return patchKernel{vethNode{node.Device, node.Inode}, rx, tx}, nil
}

func patchHost(d *lockedDir) (patchAnchor, error) {
	var a patchAnchor
	if d == nil || d.dir != patchDir || !d.pinned() || !sameManagementNamespace("net") {
		return a, ErrPrivate
	}
	a.Directory = nativeDirectory(patchDir, true)
	if !a.Directory.valid() {
		return patchAnchor{}, ErrPrivate
	}
	raw, file, err := d.nativeRead(patchApproval, 2048)
	if err != nil {
		return patchAnchor{}, err
	}
	a.File = file
	a.Enrollment, err = patchEnrolled(raw, nativeBoot())
	if err != nil {
		return patchAnchor{}, err
	}
	for i, b := range a.Enrollment.Local {
		a.Kernel[i], err = b.kernel(i)
		if err != nil || !a.Kernel[i].Node.valid() {
			return patchAnchor{}, ErrActivationTopology
		}
	}
	if a.Kernel[0].Node == a.Kernel[1].Node || !d.pinned() || nativeDirectory(patchDir, true) != a.Directory {
		return patchAnchor{}, ErrPrivate
	}
	return a, nil
}

func (a patchAnchor) matches(d *lockedDir) bool {
	got, err := patchHost(d)
	got.Endpoint = a.Endpoint
	return err == nil && got == a
}

func patchPreflight(ctx context.Context, d *lockedDir, c *localManagementConsole) (patchAnchor, patchState, error) {
	var none patchAnchor
	if d == nil || c == nil || !c.current(ctx) {
		return none, patchState{}, ErrReview
	}
	names, err := d.f.Readdirnames(2)
	if err != nil || len(names) != 1 || names[0] != patchApproval {
		return none, patchState{}, ErrPending
	}
	a, err := patchHost(d)
	if err != nil {
		return none, patchState{}, err
	}
	ch := patchChannel{openLocalSwitch, func(ctx context.Context) bool { return c.current(ctx) && a.matches(d) }}
	s, endpoint, err := ch.read(ctx, patchCut{Enrollment: a.Enrollment}, switchEndpoint{})
	if err != nil || !s.Applied {
		return none, patchState{}, ErrActivationTopology
	}
	a.Endpoint = endpoint
	return a, s, nil
}

// CheckIsolatedPatch measures a root-provisioned dedicated OVS instance.
// It never creates an enrollment, touches a journal, or sends a mutation.
func CheckIsolatedPatch(ctx context.Context) ([32]byte, error) {
	var none [32]byte
	c, err := pinLocalManagement(ctx)
	if err != nil {
		return none, err
	}
	defer c.close()
	if !nativeDirectory(patchDir, true).valid() {
		return none, ErrPrivate
	}
	d, err := (storage{dir: patchDir}).lockDirectory()
	if err != nil {
		return none, err
	}
	defer d.close()
	a, _, err := patchPreflight(ctx, d, c)
	if err != nil {
		return none, err
	}
	return digest(a), nil
}
