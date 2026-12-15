package lxcnic

import (
	"bytes"
	"context"
	"encoding/binary"
	"math"
	"net"
	"os"
	"syscall"
)

// Linux rtnetlink UAPI not present in every Go syscall target. NETNSA_NSID
// and IFLA_LINK_NETNSID are signed IDs LOCAL to the querying socket's netns.
// Neither is an nsfs inode, and a mapping with value zero is valid.
const (
	vethGetNSID     = 90
	vethNewNSID     = 88
	vethNSID        = 1
	vethNSFD        = 3
	vethCarrier     = 33
	vethLinkNSID    = 37
	vethNested      = 1 << 15
	vethGetSocketNS = 0x894c // SIOCGSKNS
	vethMaxReply    = 64 << 10
)

// One exact non-dump request on one side. The opposite namespace fd comes
// from the owner's pinned descriptors, not from the operator or the network.
// index zero selects RTM_GETNSID, never an interface dump.
type vethQuery struct {
	side  int
	index int
	seq   uint32
}

func (q vethQuery) encode(peerFD uintptr) []byte {
	if q.side < 0 || q.side > 1 || q.seq == 0 || peerFD > math.MaxInt32 {
		return nil
	}
	order := binary.NativeEndian
	b := make([]byte, syscall.NLMSG_HDRLEN+syscall.SizeofIfInfomsg)
	if q.index == 0 {
		// rtgenmsg (one byte, padded to four) and exactly one NETNSA_FD.
		b = b[:28]
		order.PutUint16(b[4:], vethGetNSID)
		order.PutUint16(b[20:], 8)
		order.PutUint16(b[22:], vethNSFD)
		order.PutUint32(b[24:], uint32(peerFD))
	} else if q.index > 1 && q.index <= math.MaxInt32 {
		order.PutUint16(b[4:], syscall.RTM_GETLINK)
		order.PutUint32(b[20:], uint32(q.index))
	} else {
		return nil
	}
	order.PutUint32(b, uint32(len(b)))
	order.PutUint16(b[6:], syscall.NLM_F_REQUEST)
	order.PutUint32(b[8:], q.seq)
	return b
}

type vethAnswer struct {
	port  uint32
	from  syscall.SockaddrNetlink
	flags int
	raw   []byte
}

// No ACK, multipart, multicast, replay from a previous query, ancillary
// data, error, second message or truncated datagram is a successful answer.
func (a vethAnswer) payload(q vethQuery) []byte {
	b, order := a.raw, binary.NativeEndian
	want := uint16(syscall.RTM_NEWLINK)
	if q.index == 0 {
		want = vethNewNSID
	}
	if a.flags != 0 || a.from != (syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}) ||
		a.port == 0 || q.seq == 0 || len(b) < syscall.NLMSG_HDRLEN || len(b) > vethMaxReply ||
		order.Uint32(b) != uint32(len(b)) || order.Uint16(b[4:]) != want || order.Uint16(b[6:]) != 0 ||
		order.Uint32(b[8:]) != q.seq || order.Uint32(b[12:]) != a.port {
		return nil
	}
	return b[syscall.NLMSG_HDRLEN:]
}

// Preserve unrelated link attributes as opaque bytes; require canonical
// flags on every consumed attribute and reject duplicate IDs even if their
// flag bits differ. Check the complete suffix, not merely a valid prefix.
func vethAttrs(b []byte) map[uint16][]byte {
	out := make(map[uint16][]byte)
	for len(b) > 0 {
		if len(b) < 4 || len(out) >= 128 {
			return nil
		}
		n := int(binary.NativeEndian.Uint16(b))
		end := (n + 3) &^ 3
		if n < 4 || end > len(b) {
			return nil
		}
		for _, pad := range b[n:end] {
			if pad != 0 {
				return nil
			}
		}
		kind := binary.NativeEndian.Uint16(b[2:])
		id := kind & 0x3fff
		if _, seen := out[id]; seen || id == 0 {
			return nil
		}
		// Reserve the bare ID even when its flag bits make the value
		// unusable. Flag-bearing scalars must not match unflagged ones.
		out[id] = nil
		if kind == id || kind == vethNested|syscall.IFLA_LINKINFO {
			out[id] = b[4:n]
		}
		b = b[end:]
	}
	return out
}

func vethNumber(b []byte, n uint32) bool {
	return len(b) == 4 && binary.NativeEndian.Uint32(b) == n
}

func vethMapping(b []byte) (uint32, bool) {
	if len(b) != 12 || binary.NativeEndian.Uint32(b) != 0 {
		return 0, false
	}
	fields := vethAttrs(b[4:])
	if len(fields) != 1 || len(fields[vethNSID]) != 4 {
		return 0, false
	}
	id := binary.NativeEndian.Uint32(fields[vethNSID])
	return id, id <= math.MaxInt32 // -1 is NETNSA_NSID_NOT_ASSIGNED
}

type vethExpected struct {
	name, mac        string
	index, link, mtu int
	ns               uint64
}

// Pre-insertion only: unenslaved and administratively down on both ends.
// This is not a proof of sustained containment or guest service state.
func (e vethExpected) matches(b []byte, peerID uint32) bool {
	order := binary.NativeEndian
	if len(b) < syscall.SizeofIfInfomsg || order.Uint16(b) != 0 ||
		order.Uint16(b[2:]) != syscall.ARPHRD_ETHER || order.Uint32(b[4:]) != uint32(e.index) ||
		order.Uint32(b[8:]) != syscall.IFF_BROADCAST|syscall.IFF_MULTICAST || order.Uint32(b[12:]) != 0 ||
		peerID > math.MaxInt32 {
		return false
	}
	attrs := vethAttrs(b[syscall.SizeofIfInfomsg:])
	// No master or instruction to move/target a different namespace.
	for _, id := range []uint16{syscall.IFLA_MASTER, 19, 28, 45, 46, 49} {
		if _, present := attrs[id]; present {
			return false
		}
	}
	info := vethAttrs(attrs[syscall.IFLA_LINKINFO])
	hw, err := net.ParseMAC(e.mac)
	return err == nil && len(hw) == 6 && bytes.Equal(attrs[syscall.IFLA_ADDRESS], hw) &&
		string(attrs[syscall.IFLA_IFNAME]) == e.name+"\x00" &&
		vethNumber(attrs[syscall.IFLA_MTU], uint32(e.mtu)) &&
		vethNumber(attrs[syscall.IFLA_LINK], uint32(e.link)) && vethNumber(attrs[vethLinkNSID], peerID) &&
		bytes.Equal(attrs[syscall.IFLA_OPERSTATE], []byte{2}) && bytes.Equal(attrs[vethCarrier], []byte{0}) &&
		len(info) == 1 && string(info[1]) == "veth\x00"
}

// The route socket was opened by the independent owner in its own network
// namespace. Never enter a guest namespace, auto-bind a socket, allocate a
// peer ID, accept wire bytes from callers or fall back to an interface name.
func vethPort(fd int, ns vethNode) (uint32, bool) {
	local, err := syscall.Getsockname(fd)
	nl, ok := local.(*syscall.SockaddrNetlink)
	if err != nil || !ok || nl.Family != syscall.AF_NETLINK || nl.Groups != 0 || nl.Pid == 0 {
		return 0, false
	}
	proto, err := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_PROTOCOL)
	if err != nil || proto != syscall.NETLINK_ROUTE {
		return 0, false
	}
	n, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), vethGetSocketNS, 0)
	if errno != 0 {
		return 0, false
	}
	defer syscall.Close(int(n))
	var st syscall.Stat_t
	return nl.Pid, syscall.Fstat(int(n), &st) == nil && ns == (vethNode{uint64(st.Dev), st.Ino})
}

func vethControl(file *os.File, use func(uintptr) bool) bool {
	if file == nil {
		return false
	}
	raw, err := file.SyscallConn()
	if err != nil {
		return false
	}
	ok := false
	return raw.Control(func(fd uintptr) { ok = use(fd) }) == nil && ok
}

// Reject a stale or additional datagram even if it was not bundled in
// the same recvmsg. Do not drain an unexpected queue and then try again.
func vethQueueEmpty(fd int) bool {
	var one [1]byte
	_, _, _, _, err := syscall.Recvmsg(fd, one[:], nil, syscall.MSG_DONTWAIT|syscall.MSG_PEEK)
	return err == syscall.EAGAIN
}

// Synchronous, bounded GETs only. In particular, RTM_GETNSID must confirm
// both existing mappings before either GETLINK. The two dedicated sockets
// must be exclusively held; an empty queue or unrelated reply fails closed.
func (f nativeVethFiles) query(ctx context.Context, q vethQuery, ns vethNode) (vethAnswer, error) {
	var reply vethAnswer
	if ctx == nil || ctx.Err() != nil || q.side < 0 || q.side > 1 {
		return reply, ErrActivationTopology
	}
	expected := f.bound.Owner.Target.Link.vethEnds()[q.side]
	local, peerEnd := f.ends[q.side], f.ends[1-q.side]
	if ns != f.bound.Ends[q.side].NS || !ns.valid() || ns.Ino != expected.ns ||
		(q.index != 0 && q.index != expected.index) ||
		vethHeld(local.route, os.ModeSocket, 0) != f.bound.Ends[q.side].Route ||
		vethHeld(peerEnd.namespace, 0, 0x6e736673) != f.bound.Ends[1-q.side].NS {
		return reply, ErrActivationTopology
	}
	ok := vethControl(local.route, func(fd uintptr) bool {
		port, ok := vethPort(int(fd), ns)
		if !ok {
			return false
		}
		return vethControl(peerEnd.namespace, func(peer uintptr) bool {
			request := q.encode(peer)
			if request == nil || ctx.Err() != nil || !vethQueueEmpty(int(fd)) ||
				syscall.Sendto(int(fd), request, syscall.MSG_DONTWAIT, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}) != nil {
				return false
			}
			buf := make([]byte, vethMaxReply)
			n, extra, flags, from, err := syscall.Recvmsg(int(fd), buf, nil, syscall.MSG_DONTWAIT)
			src, ok := from.(*syscall.SockaddrNetlink)
			if err != nil || !ok || extra != 0 || n <= 0 || n > len(buf) || ctx.Err() != nil || !vethQueueEmpty(int(fd)) {
				return false
			}
			reply = vethAnswer{port, *src, flags, buf[:n]}
			return true
		})
	})
	if !ok || ctx.Err() != nil {
		return vethAnswer{}, ErrActivationTopology
	}
	return reply, nil
}
