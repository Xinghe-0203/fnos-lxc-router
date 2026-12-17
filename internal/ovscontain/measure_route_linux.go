package ovscontain

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"math"
	"net"
	"net/netip"
	"syscall"
)

// A separate pair of dedicated, already bound NETLINK_ROUTE descriptors.
// Never use the owner's receive queues, enter a namespace, allocate an NSID,
// or accept a caller's encoded datagram. Linux 6.18 rtnetlink UAPI.
const (
	measureGetNSID  = 90
	measureLinkNSID = 37
	measureXDP      = 43
	measurePromisc  = 30
	measureCarrier  = 33
)

type measurementQuery struct {
	kind   uint16
	family byte
	index  int
}

// RTM_GETNSID is non-allocating; verify both mappings before GETLINK,
// which could otherwise cause the kernel to allocate one.
func (q measurementQuery) encode(seq uint32, peer int) []byte {
	if seq == 0 || q.kind != syscall.RTM_GETLINK && q.index != 0 {
		return nil
	}
	var body []byte
	flags := uint16(request)
	switch q.kind {
	case measureGetNSID:
		if q.family != 0 || peer < 3 || peer > math.MaxInt32 {
			return nil
		}
		body = append(make([]byte, 4), attribute(3, native.AppendUint32(nil, uint32(peer)))...)
	case syscall.RTM_GETLINK:
		if q.family != 0 || q.index < 2 || q.index > math.MaxInt32 {
			return nil
		}
		body = make([]byte, syscall.SizeofIfInfomsg)
		native.PutUint32(body[4:], uint32(q.index))
	case syscall.RTM_GETQDISC:
		if q.family != 0 {
			return nil
		}
		flags = dump
		body = append(make([]byte, 20), attribute(10, nil)...) // TCA_DUMP_INVISIBLE
	case syscall.RTM_GETADDR, syscall.RTM_GETRULE, syscall.RTM_GETROUTE:
		if q.family != syscall.AF_INET && q.family != syscall.AF_INET6 {
			return nil
		}
		flags = dump
		size := syscall.SizeofRtMsg // fib_rule_hdr has the same length
		if q.kind == syscall.RTM_GETADDR {
			size = syscall.SizeofIfAddrmsg
		}
		body = make([]byte, size)
		body[0] = q.family
	default:
		return nil
	}
	buf := append(make([]byte, syscall.NLMSG_HDRLEN), body...)
	native.PutUint32(buf, uint32(len(buf)))
	native.PutUint16(buf[4:], q.kind)
	native.PutUint16(buf[6:], flags)
	native.PutUint32(buf[8:], seq)
	return buf
}

// One or more complete, aligned messages per datagram. Dump results are
// never consumed without an explicit, successful and unfiltered DONE.
// Multipart loss, netlink errors, replay or a trailing message poison the cut.
func (q measurementQuery) accept(b []byte, seq, port uint32, consume func([]byte) bool) (done, ok bool) {
	if seq == 0 || port == 0 || len(b) == 0 || len(b) > 65536 || consume == nil {
		return false, false
	}
	single := q.kind == measureGetNSID || q.kind == syscall.RTM_GETLINK
	for len(b) > 0 {
		if len(b) < 20 || native.Uint32(b[8:]) != seq || native.Uint32(b[12:]) != port {
			return false, false
		}
		n := int(native.Uint32(b))
		k, f := native.Uint16(b[4:]), native.Uint16(b[6:])
		if n < 20 || n > len(b) || n&3 != 0 {
			return false, false
		}
		if !single && k == syscall.NLMSG_DONE {
			return true, f == multi && len(b) == 20 && n == 20 && native.Uint32(b[16:]) == 0
		}
		if k != q.kind-2 || (single && (f != 0 || n != len(b))) || (!single && (f != multi || b[16] != q.family)) ||
			!consume(b[16:n]) {
			return false, false
		}
		b = b[n:]
	}
	return single, true
}

type measurementRoute struct {
	fd, peer  int
	port, seq uint32
	ns        node
	buf       []byte
}

func (r *measurementRoute) current() bool {
	if r.fd < 3 || r.port == 0 || r.peer < 3 || !empty(r.fd) {
		return false
	}
	for _, check := range [][3]int{{syscall.SOL_SOCKET, syscall.SO_PROTOCOL, syscall.NETLINK_ROUTE},
		{syscall.SOL_SOCKET, syscall.SO_TYPE, syscall.SOCK_RAW}, {syscall.SOL_SOCKET, syscall.SO_DOMAIN, syscall.AF_NETLINK},
		{270, 5, 0}} { // SOL_NETLINK / NETLINK_NO_ENOBUFS: never mask receive loss
		v, err := syscall.GetsockoptInt(r.fd, check[0], check[1])
		if err != nil || v != check[2] {
			return false
		}
	}
	local, e := syscall.Getsockname(r.fd)
	nl, ok := local.(*syscall.SockaddrNetlink)
	if e != nil || !ok || *nl != (syscall.SockaddrNetlink{Family: syscall.AF_NETLINK, Pid: r.port}) {
		return false
	}
	fd, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(r.fd), 0x894c, 0) // SIOCGSKNS
	if errno != 0 {
		return false
	}
	defer syscall.Close(int(fd))
	var st syscall.Stat_t
	return syscall.Fstat(int(fd), &st) == nil && node{uint64(st.Dev), st.Ino} == r.ns
}

func (r *measurementRoute) receive(ctx context.Context, q measurementQuery, consume func([]byte) bool) bool {
	if ctx.Err() != nil || !r.current() || r.seq == math.MaxUint32 {
		return false
	}
	r.seq++
	b := q.encode(r.seq, r.peer)
	dst := syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}
	if b == nil || syscall.Sendto(r.fd, b, syscall.MSG_DONTWAIT, &dst) != nil {
		return false
	}
	for budget := 256 << 10; budget > 0 && ctx.Err() == nil; {
		n, o, flags, from, err := syscall.Recvmsg(r.fd, r.buf, nil, syscall.MSG_DONTWAIT)
		addr, ok := from.(*syscall.SockaddrNetlink)
		if err != nil || !ok || *addr != dst || o != 0 || flags != 0 || n < 20 || n > len(r.buf) || n > budget {
			return false
		}
		done, ok := q.accept(r.buf[:n], r.seq, r.port, consume)
		if !ok {
			return false
		}
		if done {
			return ctx.Err() == nil && r.current()
		}
		budget -= n
	}
	return false
}

func measurementSequence() uint32 {
	var seed [4]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return 0
	}
	return native.Uint32(seed[:])&math.MaxInt32 + 1
}

// Reserve a base ID before interpreting its flags. Corrupt tail bytes or
// a flagged duplicate of a scalar must not be hidden behind a good prefix.
func measureAttrs(b []byte) fields {
	out := make(fields)
	for len(b) > 0 {
		if len(b) < 4 || len(out) >= 128 {
			return nil
		}
		n, kind := int(native.Uint16(b)), native.Uint16(b[2:])
		end, id := (n+3)&^3, kind&0x3fff
		if n < 4 || end > len(b) || id == 0 || !bytes.Equal(b[n:end], ([]byte{0, 0, 0})[:end-n]) {
			return nil
		}
		if _, seen := out[id]; seen {
			return nil
		}
		out[id] = nil
		if id == kind || kind == nested|syscall.IFLA_LINKINFO || kind == nested|measureXDP {
			out[id] = b[4:n]
		}
		b = b[end:]
	}
	return out
}

func measureNumber(b []byte, n uint32) bool { return len(b) == 4 && native.Uint32(b) == n }
func measureMapping(b []byte, id uint32) bool {
	return id <= math.MaxInt32 && len(b) == 12 && native.Uint32(b) == 0 && measureNumber(measureAttrs(b[4:])[1], id)
}

func (d measurementDevice) link(b []byte, role int, pin measurementAnchor, p plan, phase measurementPhase) bool {
	if len(b) < 16 || native.Uint16(b) != 0 || native.Uint16(b[2:]) != syscall.ARPHRD_ETHER ||
		native.Uint32(b[4:]) != uint32(d.Index) || native.Uint32(b[12:]) != 0 {
		return false
	}
	a := measureAttrs(b[16:])
	xdp := measureAttrs(a[measureXDP])
	hw, err := net.ParseMAC(d.MAC)
	if err != nil || !bytes.Equal(a[syscall.IFLA_ADDRESS], hw) || string(a[syscall.IFLA_IFNAME]) != d.Name+"\x00" ||
		!measureNumber(a[syscall.IFLA_MTU], uint32(d.MTU)) || len(xdp) != 1 || !bytes.Equal(xdp[2], []byte{0}) {
		return false
	}
	for _, id := range []uint16{19, 28, 45, 46, 49, 52} {
		if _, seen := a[id]; seen {
			return false
		}
	}
	master := role == measureUplink || role == measureHost && phase.joined()
	_, present := a[syscall.IFLA_MASTER]
	info := measureAttrs(a[syscall.IFLA_LINKINFO])
	if present != master || master && (!measureNumber(a[syscall.IFLA_MASTER], uint32(pin.Master.Index)) || string(info[4]) != "openvswitch\x00") {
		return false
	}
	expected := 0
	if master {
		expected++
	}
	switch role {
	case measureHost, measurePeer:
		expected++
		other := p.Peer
		if role == measurePeer {
			other = p.Index
		}
		if string(info[1]) != "veth\x00" || !measureNumber(a[syscall.IFLA_LINK], uint32(other)) || !measureNumber(a[measureLinkNSID], pin.NSID[role]) {
			return false
		}
	case measureDatapath, measureLocal:
		expected++
		if string(info[1]) != "openvswitch\x00" {
			return false
		}
	case measureManagement, measureUplink:
		// Only an unstacked physical interface. No VLAN, bond, tunnel or bridge.
	default:
		return false
	}
	_, hasInfo := a[syscall.IFLA_LINKINFO]
	if hasInfo != (expected > 0) || len(info) != expected {
		return false
	}
	if role >= measureLocal {
		if _, seen := a[syscall.IFLA_LINK]; seen {
			return false
		}
		if _, seen := a[measureLinkNSID]; seen {
			return false
		}
	}
	// Linux netif_get_flags masks kernel IFF_PROMISC. Verify its actual
	// count and the raw sysfs flags separately, not an ip-link string.
	want := uint32(syscall.IFF_BROADCAST | syscall.IFF_MULTICAST)
	state, carrier := byte(2), byte(0)
	if role == measureDatapath {
		carrier = pin.MasterCarrier
	}
	if role != measureDatapath && (role >= measureLocal || phase == measureProbe) {
		want |= syscall.IFF_UP | syscall.IFF_RUNNING | 0x10000
		state, carrier = 6, 1
	}
	promisc := uint32(0)
	if master || role == measureLocal || role == measureDatapath {
		promisc = 1
	}
	if role <= measurePeer {
		q := string(a[syscall.IFLA_QDISC])
		if (phase == measureProbe && q != "noqueue\x00") || (phase != measureProbe && q != "noop\x00") {
			return false
		}
	}
	return native.Uint32(b[8:]) == want && measureNumber(a[measurePromisc], promisc) &&
		bytes.Equal(a[syscall.IFLA_OPERSTATE], []byte{state}) && bytes.Equal(a[measureCarrier], []byte{carrier})
}

// Only simple queues on this dedicated appliance; extra ingress, clsact,
// classifying or hardware-offloaded qdiscs and shared blocks are refused.
// This is NOT proof against TCX/BPF or offloaded data paths elsewhere.
func measureQueue(b []byte) bool {
	if len(b) < 20 || native.Uint32(b) != 0 || native.Uint32(b[4:]) == 0 || native.Uint32(b[4:]) > math.MaxInt32 {
		return false
	}
	a := measureAttrs(b[20:])
	for _, id := range []uint16{13, 14} {
		if _, ok := a[id]; ok {
			return false
		}
	}
	if !bytes.Equal(a[12], []byte{0}) {
		return false
	}
	switch string(a[1]) {
	case "noqueue\x00", "mq\x00", "pfifo_fast\x00", "bfifo\x00", "pfifo\x00", "fq_codel\x00", "fq\x00":
		return true
	}
	return false
}

// Fixed lab profile: the ordinary host L3 path belongs exclusively to its
// independent management NIC and loopback. Require IPv4 management address
// and route plus full IPv4 and IPv6 rule/route/address dumps. Bind all payload
// bytes in order, including lifetimes: changing/dynamic snapshots fail closed.
type measurementReceive func(context.Context, measurementQuery, func([]byte) bool) bool

func measureInventory(ctx context.Context, manager int, get measurementReceive) ([32]byte, bool) {
	var none [32]byte
	if ctx == nil || ctx.Err() != nil || manager <= 1 || manager > math.MaxInt32 || get == nil {
		return none, false
	}
	h := sha256.New()
	h.Write([]byte("fnos-guardian-host-rtnl/v1\x00"))
	address, route := false, false
	for _, family := range []byte{syscall.AF_INET, syscall.AF_INET6} {
		for _, kind := range []uint16{syscall.RTM_GETRULE, syscall.RTM_GETROUTE, syscall.RTM_GETADDR} {
			h.Write([]byte{family, byte(kind)})
			count := 0
			ok := get(ctx, measurementQuery{kind: kind, family: family}, func(b []byte) bool {
				count++
				if count > 512 || len(b) < 12 || b[0] != family {
					return false
				}
				switch kind {
				case syscall.RTM_GETADDR:
					idx := native.Uint32(b[4:])
					a := measureAttrs(b[8:])
					if idx != 1 && idx != uint32(manager) || len(a[syscall.IFA_ADDRESS]) != map[byte]int{syscall.AF_INET: 4, syscall.AF_INET6: 16}[family] {
						return false
					}
					if family == syscall.AF_INET && idx == uint32(manager) && b[3] == syscall.RT_SCOPE_UNIVERSE {
						address = true
					}
				case syscall.RTM_GETROUTE:
					a := measureAttrs(b[12:])
					for _, id := range []uint16{syscall.RTA_IIF, syscall.RTA_MULTIPATH, 18, 21, 22, 30} {
						if _, ok := a[id]; ok {
							return false
						}
					}
					out := a[syscall.RTA_OIF]
					if !measureNumber(out, 1) && !measureNumber(out, uint32(manager)) {
						return false
					}
					if family == syscall.AF_INET && measureNumber(out, uint32(manager)) && b[7] == syscall.RTN_UNICAST {
						route = true
					}
				case syscall.RTM_GETRULE:
					if measureAttrs(b[12:]) == nil {
						return false
					}
				}
				h.Write(native.AppendUint32(nil, uint32(len(b))))
				h.Write(b)
				return true
			})
			if ctx.Err() != nil || !ok || kind == syscall.RTM_GETRULE && count == 0 {
				return none, false
			}
			h.Write([]byte{0, 0, 0, 0})
		}
	}
	if !address || !route {
		return none, false
	}
	return [32]byte(h.Sum(nil)), true
}

func measureSubnet(ip [4]byte, prefix uint8) bool {
	if ip == [4]byte{} {
		return prefix == 0
	}
	if prefix < 24 || prefix > 29 || !netip.AddrFrom4(ip).IsPrivate() {
		return false
	}
	mask := byte((1 << (32 - prefix)) - 1)
	return ip[3]&mask != 0 && ip[3]&mask != mask
}

// A rehearsal cannot carry a guest address. A separate probe must have
// exactly its approved static IPv4 address, without a second address or
// even an IPv6 link-local address on the interface.
func measureGuestAddresses(ctx context.Context, peer int, ip [4]byte, prefix uint8, phase measurementPhase, get measurementReceive) bool {
	if ctx == nil || ctx.Err() != nil || peer < 2 || peer > math.MaxInt32 || phase < measureDetached || phase > measureProbe || get == nil ||
		!measureSubnet(ip, prefix) || phase == measureProbe && ip == [4]byte{} {
		return false
	}
	found := false
	for _, family := range []byte{syscall.AF_INET, syscall.AF_INET6} {
		if !get(ctx, measurementQuery{kind: syscall.RTM_GETADDR, family: family}, func(b []byte) bool {
			if len(b) < 12 || b[0] != family {
				return false
			}
			a := measureAttrs(b[8:])
			idx := native.Uint32(b[4:])
			if idx == 1 {
				return net.IP(a[syscall.IFA_ADDRESS]).IsLoopback() &&
					(family == syscall.AF_INET && len(a[syscall.IFA_ADDRESS]) == 4 ||
						family == syscall.AF_INET6 && len(a[syscall.IFA_ADDRESS]) == 16)
			}
			if phase != measureProbe || family != syscall.AF_INET || found || idx != uint32(peer) ||
				b[1] != prefix || b[2] != 0x80 || b[3] != syscall.RT_SCOPE_UNIVERSE || !measureNumber(a[8], 0x80) ||
				string(a[syscall.IFA_LABEL]) != "eth0\x00" || len(a[syscall.IFA_CACHEINFO]) != 16 ||
				native.Uint64(a[syscall.IFA_CACHEINFO]) != math.MaxUint64 ||
				!bytes.Equal(a[syscall.IFA_ADDRESS], ip[:]) || !bytes.Equal(a[syscall.IFA_LOCAL], ip[:]) {
				return false
			}
			for _, id := range []uint16{syscall.IFA_ANYCAST, syscall.IFA_MULTICAST} {
				if _, ok := a[id]; ok {
					return false
				}
			}
			if raw, present := a[syscall.IFA_BROADCAST]; present {
				broadcast := ip
				broadcast[3] |= byte((1 << (32 - prefix)) - 1)
				if !bytes.Equal(raw, broadcast[:]) {
					return false
				}
			}
			found = true
			return true
		}) || ctx.Err() != nil {
			return false
		}
	}
	return found == (phase == measureProbe)
}
