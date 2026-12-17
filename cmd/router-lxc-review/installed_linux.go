package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"syscall"

	"fnos-router/internal/lxclocal"
	"fnos-router/internal/lxcreview"
	"fnos-router/internal/lxcroot"
	"fnos-router/internal/offlinerequest"
)

// The optional manual FPK can supply a current manager *hint* in place of
// recopying PID/UID/GID. The operator still supplies an independently approved
// image digest and confirms this one actual target locally. These fields must
// match the canonical manual controller record; never open its Dest or Data.
const serviceState = "/var/lib/fnos-router/service"
const serviceImage = "/var/apps/fnos-router/cmd/router-root-service"

type activeRecord struct {
	UID, GID, Dest, Data, Version, Manager, Service string
	Phase, Peer, Receipt                            string
	PID                                             int
}

var (
	installedDest    = regexp.MustCompile(`^(/vol[0-9]+/@appcenter/fnos-router|/var/apps/fnos-router/target)$`)
	installedData    = regexp.MustCompile(`^(/vol[0-9]+/@appdata/fnos-router|/var/apps/fnos-router/var)$`)
	installedVersion = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)
	receiptName      = regexp.MustCompile(`^reply\.[0-9]{1,20}$`)
)

func (r activeRecord) manager() (managerRef, bool) {
	m, err := parseManager([]string{r.Peer, r.UID, r.GID, r.Manager})
	if err != nil || r.PID <= 1 || r.PID > 1<<31-1 || r.PID == int(m.pid) ||
		r.Phase != "active" || !receiptName.MatchString(r.Receipt) ||
		!installedDest.MatchString(r.Dest) || !installedData.MatchString(r.Data) ||
		!installedVersion.MatchString(r.Version) || !exactHex(r.Service, 32) || r.Service == r.Manager {
		return managerRef{}, false
	}
	return m, true
}

func decodeActive(raw []byte) (activeRecord, bool) {
	var r activeRecord
	if len(raw) > 2048 || json.Unmarshal(raw, &r) != nil {
		return activeRecord{}, false
	}
	canonical, err := json.Marshal(r)
	_, ok := r.manager()
	return r, err == nil && ok && bytes.Equal(raw, canonical)
}

type fileStamp struct {
	device, inode uint64
	changed       syscall.Timespec
}

func fingerprint(st *syscall.Stat_t) fileStamp {
	return fileStamp{uint64(st.Dev), st.Ino, st.Ctim}
}

// No path here is supplied by the operator or by the web manager. Only the
// numeric suffix of an active receipt is taken from the root-owned record.
func checkedFile(path string, mode os.FileMode, check func(*os.File, os.FileInfo) bool) (fileStamp, bool) {
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() || before.Mode() != mode {
		return fileStamp{}, false
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return fileStamp{}, false
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || info.Mode() != mode || !os.SameFile(before, info) {
		return fileStamp{}, false
	}
	st := info.Sys().(*syscall.Stat_t)
	n, _, errno := syscall.Syscall(syscall.SYS_FLISTXATTR, f.Fd(), 0, 0)
	if st.Uid != 0 || st.Gid != 0 || st.Nlink != 1 || n != 0 || errno != 0 || !check(f, info) {
		return fileStamp{}, false
	}
	var after syscall.Stat_t
	return fingerprint(st), syscall.Lstat(path, &after) == nil && fingerprint(st) == fingerprint(&after)
}

// Only the currently held, ready (not drained) stdout lease counts.
func readyLease(f *os.File, info, out os.FileInfo) bool {
	if !os.SameFile(info, out) || info.Size() != 6 || syscall.Flock(int(f.Fd()), syscall.LOCK_SH|syscall.LOCK_NB) != syscall.EWOULDBLOCK {
		return false
	}
	b, err := io.ReadAll(io.LimitReader(f, 7))
	return err == nil && string(b) == "ready\n"
}

type serviceSession struct {
	record                     activeRecord
	enrollment, receipt, image fileStamp
	birth                      string
	socket                     lxcroot.Pin
}

func installedSession() (serviceSession, bool) {
	var s serviceSession
	if !rootTerminal() || !trustedDir(filepath.Dir(serviceState), 0, true) || !trustedDir(serviceState, 0, true) ||
		!trustedDir(filepath.Dir(serviceImage), 0, false) {
		return s, false
	}
	var ok bool
	s.enrollment, ok = checkedFile(serviceState+"/enrollment", 0600, func(f *os.File, info os.FileInfo) bool {
		if info.Size() <= 0 || info.Size() > 2048 {
			return false
		}
		b, err := io.ReadAll(io.LimitReader(f, 2049))
		var valid bool
		s.record, valid = decodeActive(b)
		return err == nil && int64(len(b)) == info.Size() && valid
	})
	if !ok {
		return serviceSession{}, false
	}
	r := s.record
	service := managerRef{pid: int32(r.PID)}
	s.birth = service.born()
	account, err := procRecord(service.proc("status"))
	if s.birth == "" || err != nil || !lxcreview.RootAccount(string(account)) {
		return serviceSession{}, false
	}
	s.socket, ok = lxcroot.Observe(decimal(r.GID))
	if !ok {
		return serviceSession{}, false
	}
	s.receipt, ok = checkedFile(serviceState+"/"+r.Receipt, 0600, func(f *os.File, info os.FileInfo) bool {
		out, err := os.Stat(service.proc("fd/1"))
		return err == nil && readyLease(f, info, out)
	})
	if !ok {
		return serviceSession{}, false
	}
	var digest [32]byte
	if _, err := hex.Decode(digest[:], []byte(r.Service)); err != nil {
		return serviceSession{}, false
	}
	s.image, ok = checkedFile(serviceImage, 0755, func(f *os.File, info os.FileInfo) bool {
		image, err := os.Stat(service.proc("exe"))
		return err == nil && os.SameFile(info, image) && matchesImage(f, info, digest)
	})
	return s, ok && service.born() == s.birth
}

type sessionReader func() (serviceSession, bool)

// Only the three existing no-NIC actions for an already identified instance.
// No setup, image selection, creation, network parameter, fallback or grant.
func installedSelection(args []string, read sessionReader) (managerRef, lxclocal.Request, func() bool, error) {
	var op lxclocal.Request
	if len(args) != 4 || args[0] != "--installed" || !exactHex(args[1], 32) ||
		(args[2] != "start" && args[2] != "stop" && args[2] != "status") || !exactHex(args[3], 16) {
		return managerRef{}, op, nil, usage
	}
	first, ok := read()
	m, valid := first.record.manager()
	if !ok || !valid || first.record.Manager != args[1] {
		return managerRef{}, op, nil, offlinerequest.ErrUnavailable
	}
	current := func() bool {
		again, ok := read()
		return ok && again == first
	}
	return m, lxclocal.Request{Action: args[2], ID: args[3]}, current, nil
}
