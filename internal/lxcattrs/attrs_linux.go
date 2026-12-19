// Package lxcattrs preserves a bounded subset of inert guest annotations.
// Every call targets an already opened, identity-checked file or directory.
// It is never used for host state, credentials, symlinks or image ingestion.
package lxcattrs

import (
	"bytes"
	"encoding/json"
	"os"
	"runtime"
	"syscall"
	"unsafe"
)

const (
	// One private PAX field, not an instruction to a generic tar extractor.
	// Values are compact canonical JSON with padded base64 for arbitrary bytes.
	PAXKey     = "FNOS.userAttrs"
	MaxPerNode = 8
	MaxCount   = 65536
	maxTotal   = 16 << 20 // decoded names and values across one guest
	maxNode    = 3072     // decoded names and values on one inode
	maxValue   = 2048
	maxEncoded = 4608 // base64 expansion, quotes, separators and padding
)

// Do not treat all of user.* as ordinary: some consumers interpret names
// there as overlay controls, alternate ownership, ACLs or file attributes.
func allowed(k string) bool {
	switch k {
	case "user.comment", "user.description", "user.mime_type", "user.tags",
		"user.xdg.comment", "user.xdg.language", "user.xdg.origin.url",
		"user.xdg.referrer.url", "user.xdg.tags":
		return true
	}
	return false
}

type attributes map[string][]byte

func (a attributes) size() (int, bool) {
	if len(a) == 0 || len(a) > MaxPerNode {
		return 0, false
	}
	n := 0
	for k, v := range a {
		if !allowed(k) || v == nil || len(v) > maxValue {
			return 0, false
		}
		n += len(k) + len(v)
	}
	return n, n <= maxNode
}

func decode(record string) (attributes, int, bool) {
	if len(record) == 0 || len(record) > maxEncoded {
		return nil, 0, false
	}
	var a attributes
	if json.Unmarshal([]byte(record), &a) != nil {
		return nil, 0, false
	}
	n, ok := a.size()
	if !ok {
		return nil, 0, false
	}
	// Reject duplicate keys, alternate ordering, whitespace, numeric byte
	// arrays, noncanonical padding bits and other alternate interpretations.
	b, err := json.Marshal(a)
	return a, n, err == nil && string(b) == record
}

// Budget charges one record per inode, not one per hard-link name.
type Budget struct {
	Count int
	bytes int
}

func (b *Budget) Add(record string) bool {
	a, n, ok := decode(record)
	if !ok || n > maxTotal-b.bytes || len(a) > MaxCount-b.Count {
		return false
	}
	b.bytes += n
	b.Count += len(a)
	return true
}

// Read uses a strict fixed-size list and value buffer. ERANGE, unsupported
// file systems, unavailable metadata and any unrecognized attribute fail
// the whole operation. The caller checks mode, identity and ctime around
// this read, as for regular file contents. Empty record means no attributes.
func Read(f *os.File) (string, bool) {
	defer runtime.KeepAlive(f)
	var list [256]byte
	n, _, errno := syscall.Syscall(syscall.SYS_FLISTXATTR, f.Fd(),
		uintptr(unsafe.Pointer(&list[0])), uintptr(len(list)))
	if errno != 0 || n > uintptr(len(list)) {
		return "", false
	}
	if n == 0 {
		return "", true
	}
	a := make(attributes)
	for rest := list[:n]; len(rest) > 0; {
		i := bytes.IndexByte(rest, 0)
		if i <= 0 || len(a) >= MaxPerNode {
			return "", false
		}
		key := string(rest[:i])
		if !allowed(key) || a[key] != nil {
			return "", false
		}
		var value [maxValue]byte
		got, _, errno := syscall.Syscall6(syscall.SYS_FGETXATTR, f.Fd(),
			uintptr(unsafe.Pointer(&rest[0])), uintptr(unsafe.Pointer(&value[0])),
			uintptr(len(value)), 0, 0)
		if errno != 0 || got > uintptr(len(value)) {
			return "", false
		}
		a[key] = value[:got]
		rest = rest[i+1:]
	}
	if _, ok := a.size(); !ok {
		return "", false
	}
	data, err := json.Marshal(a)
	return string(data), err == nil && len(data) <= maxEncoded
}

// Create is exclusively for brand new, private staging inodes. Never modify
// an existing attribute or apply one through an alias. A partial write is
// fatal to the stage; the controller owns disposal of the entire candidate.
func Create(f *os.File, record string) bool {
	a, _, ok := decode(record)
	if !ok {
		return false
	}
	st, err := f.Stat()
	if err != nil || !(st.IsDir() || st.Mode().IsRegular() && st.Sys().(*syscall.Stat_t).Nlink == 1) {
		return false
	}
	if prev, ok := Read(f); !ok || prev != "" {
		return false
	}
	defer runtime.KeepAlive(f)
	const xattrCreate = 1
	for key, value := range a {
		name, err := syscall.BytePtrFromString(key)
		if err != nil {
			return false
		}
		_, _, errno := syscall.Syscall6(syscall.SYS_FSETXATTR, f.Fd(),
			uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(unsafe.SliceData(value))),
			uintptr(len(value)), xattrCreate, 0)
		if errno != 0 {
			return false
		}
	}
	got, ok := Read(f)
	return ok && got == record
}
