package ovscontain

import (
	"bytes"
	"context"
	"io"
	"os"
	"strconv"
	"syscall"
)

// The guardian owns these originals continuously. No socket creation,
// namespace entry, unpinned device lookup, alternate endpoint or shell.
type pins struct{ namespace, device, socket *os.File }

func hold(f *os.File, want node, kind uint32, fs uint32, use func(int) bool) bool {
	if f == nil {
		return false
	}
	raw, err := f.SyscallConn()
	if err != nil {
		return false
	}
	ok := false
	err = raw.Control(func(n uintptr) {
		var st syscall.Stat_t
		var typ syscall.Statfs_t
		fd := int(n)
		flags, _, e := syscall.Syscall(syscall.SYS_FCNTL, n, syscall.F_GETFD, 0)
		ok = fd >= 3 && e == 0 && flags&syscall.FD_CLOEXEC != 0 &&
			syscall.Fstat(fd, &st) == nil && st.Mode&syscall.S_IFMT == kind &&
			want == (node{uint64(st.Dev), st.Ino}) && syscall.Fstatfs(fd, &typ) == nil &&
			uint32(typ.Type) == fs && use(fd)
	})
	return err == nil && ok
}

func (n node) at(path string) bool {
	var st syscall.Stat_t
	return syscall.Stat(path, &st) == nil && n == (node{uint64(st.Dev), st.Ino})
}

func leaf(dir int, key string) string {
	fd, err := syscall.Openat(dir, key, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return ""
	}
	f := os.NewFile(uintptr(fd), key)
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 513))
	if err != nil || len(b) > 512 {
		return ""
	}
	return string(b)
}

// Independently confirm the down host device from the original directory,
// not from a name observed in a GETCHAIN reply. The external owner must
// additionally prove veth kind, original peer and correct OVS master for
// this phase. OVS can set the host port promiscuous on attachment.
func (p plan) pinned(dir int, first bool) bool {
	if !p.Namespace.at("/proc/1/ns/net") || !p.Namespace.at("/proc/thread-self/ns/net") ||
		!p.Device.at("/sys/devices/virtual/net/"+p.device()) {
		return false
	}
	flags := leaf(dir, "flags")
	if flags != "0x1002\n" && (first || flags != "0x1102\n") {
		return false
	}
	if first {
		master, err := syscall.Openat(dir, "master", syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
		if err == nil {
			_ = syscall.Close(master)
			return false
		}
		if err != syscall.ENOENT {
			return false
		}
	}
	return leaf(dir, "type") == "1\n" && leaf(dir, "operstate") == "down\n" &&
		leaf(dir, "mtu") == strconv.Itoa(p.MTU)+"\n" && leaf(dir, "address") == p.MAC+"\n" &&
		leaf(dir, "ifindex") == strconv.Itoa(p.Index)+"\n" && leaf(dir, "iflink") == strconv.Itoa(p.Peer)+"\n" &&
		leaf(dir, "uevent") == "INTERFACE="+p.device()+"\nIFINDEX="+strconv.Itoa(p.Index)+"\n"
}

func empty(fd int) bool {
	var b [1]byte
	_, _, _, _, err := syscall.Recvmsg(fd, b[:], nil, syscall.MSG_DONTWAIT|syscall.MSG_PEEK)
	return err == syscall.EAGAIN
}

func (p plan) owns(fd int) bool {
	proto, err := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_PROTOCOL)
	if err != nil || proto != syscall.NETLINK_NETFILTER {
		return false
	}
	from, err := syscall.Getsockname(fd)
	addr, ok := from.(*syscall.SockaddrNetlink)
	if err != nil || !ok || *addr != (syscall.SockaddrNetlink{Family: syscall.AF_NETLINK, Pid: p.Port}) {
		return false
	}
	const getSocketNS = 0x894c // SIOCGSKNS
	n, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), getSocketNS, 0)
	if errno != 0 {
		return false
	}
	defer syscall.Close(int(n))
	var st syscall.Stat_t
	return syscall.Fstat(int(n), &st) == nil && p.Namespace == (node{uint64(st.Dev), st.Ino})
}

// Restrict the native boundary again. It must never become a generic
// netfilter pipe even if a future caller constructs the wrong byte slice.
func (p plan) canonical(b []byte, count int, write bool) bool {
	if len(b) < 20 || len(b) > 1024 || count < 1 || count > 2 {
		return false
	}
	seq := native.Uint32(b[8:])
	if seq == 0 {
		return false
	}
	switch native.Uint16(b[4:]) {
	case batchBegin:
		return write && count == 1 && len(b) >= 28 && bytes.Equal(b, p.create(seq, be.Uint32(b[24:])))
	case getGen:
		return count == 1 && bytes.Equal(b, message(getGen, request, seq, 0))
	case getTable:
		return count == 1 && bytes.Equal(b, message(getTable, request, seq, nfNetdev, name(tabName, p.table())))
	case getChain, getHook:
		for h := range uint32(2) {
			if count == 1 && bytes.Equal(b, message(getChain, request, seq, nfNetdev, name(chainTable, p.table()), name(chainName, direction(h)))) {
				return true
			}
			if bytes.Equal(b, message(getHook, dump, seq, nfNetdev, number(hookNumber, h), name(hookDevice, p.device()))) {
				return true
			}
		}
	}
	return false
}

func (o pins) session(ctx context.Context, p plan, first bool, use func(exchange) bool) bool {
	if ctx == nil || ctx.Err() != nil || use == nil || !p.valid() || os.Getuid() != 0 || os.Geteuid() != 0 {
		return false
	}
	return hold(o.namespace, p.Namespace, syscall.S_IFREG, 0x6e736673, func(_ int) bool {
		return hold(o.device, p.Device, syscall.S_IFDIR, 0x62656572, func(dir int) bool {
			return hold(o.socket, p.Socket, syscall.S_IFSOCK, 0x534f434b, func(fd int) bool {
				valid := func() bool {
					return ctx.Err() == nil && p.pinned(dir, first) && p.owns(fd) && empty(fd) && ctx.Err() == nil
				}
				mayWrite := first
				exchange := func(b []byte, count int) [][]byte {
					if !p.canonical(b, count, mayWrite) || !valid() {
						return nil
					}
					if native.Uint16(b[4:]) == batchBegin {
						mayWrite = false
					}
					dst := syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}
					if syscall.Sendto(fd, b, syscall.MSG_DONTWAIT, &dst) != nil {
						return nil
					}
					results := make([][]byte, count)
					for i := range results {
						buf := make([]byte, 4096)
						n, extra, flags, src, err := syscall.Recvmsg(fd, buf, nil, syscall.MSG_DONTWAIT)
						from, ok := src.(*syscall.SockaddrNetlink)
						if err != nil || !ok || *from != dst || extra != 0 || flags != 0 || n < 20 || n > len(buf) || ctx.Err() != nil {
							return nil
						}
						results[i] = buf[:n]
					}
					if !valid() {
						return nil
					}
					return results
				}
				return valid() && use(exchange) && !mayWrite && valid()
			})
		})
	})
}
