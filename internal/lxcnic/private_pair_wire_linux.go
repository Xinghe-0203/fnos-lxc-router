package lxcnic

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"net"
	"os"
	"syscall"
)

// The private-pair operation has no address, namespace, master, name or
// index input. Both ends belong to the same disposable namespace. Never
// feed this result to the two-namespace activation/transfer protocol.
type privatePairNonce [32]byte

func (n privatePairNonce) ends() [2]vethExpected {
	h := sha256.Sum256(n[:])
	mac := func(side byte) string {
		return net.HardwareAddr{0x02, h[0], h[1], h[2], h[3], side}.String()
	}
	return [2]vethExpected{
		{name: "fvtest0", mac: mac(1), index: 2, link: 3, mtu: 1500},
		{name: "fvtest1", mac: mac(2), index: 3, link: 2, mtu: 1500},
	}
}

func (n privatePairNonce) seq() uint32 {
	// Reserve a bounded range for readbacks and the optional private move.
	return binary.BigEndian.Uint32(n[4:8])&0x7fffffff | 1
}

func (n privatePairNonce) wire() []byte {
	if n == (privatePairNonce{}) {
		return nil
	}
	ends := n.ends()
	data := vethCreateAttr(nil, vethInfoPeer, ends[1].createEnd())
	info := vethCreateAttr(nil, 1, []byte("veth\x00"))
	info = vethCreateAttr(info, vethInfoData, data)
	b := append(make([]byte, syscall.NLMSG_HDRLEN), ends[0].createEnd()...)
	b = vethCreateAttr(b, syscall.IFLA_LINKINFO, info)
	order := binary.NativeEndian
	order.PutUint32(b, uint32(len(b)))
	order.PutUint16(b[4:], syscall.RTM_NEWLINK)
	order.PutUint16(b[6:], syscall.NLM_F_REQUEST|syscall.NLM_F_ACK|syscall.NLM_F_ECHO|syscall.NLM_F_EXCL|syscall.NLM_F_CREATE)
	order.PutUint32(b[8:], n.seq())
	return b
}

// This is expressly not vethExpected.matches: both ends of a private
// pair are local, so IFLA_LINK_NETNSID must be absent, not synthesized.
// Linux sends the NLM_F_ECHO projection with ifi_change=~0U, then the
// distinct ACK. The later, independent GETLINKs have ifi_change=0.
func (n privatePairNonce) projection(a vethAnswer, side int, echo bool) bool {
	if n == (privatePairNonce{}) || side < 0 || side > 1 || echo && side != 0 {
		return false
	}
	e := n.ends()[side]
	q := vethQuery{side: side, index: e.index, seq: n.seq() + uint32(side+1)}
	var change uint32
	if echo {
		q.seq, change = n.seq(), ^uint32(0)
		// A report can retain RTNLGRP_LINK from nlmsg_notify's
		// multicast copy. This socket subscribes to no groups. Keep
		// the kernel sender, exact port, sequence and message checks.
		if a.from.Groups == 1 {
			a.from.Groups = 0
		}
	}
	b := a.payload(q)
	order := binary.NativeEndian
	if len(b) < syscall.SizeofIfInfomsg || order.Uint16(b) != 0 ||
		order.Uint16(b[2:]) != syscall.ARPHRD_ETHER || order.Uint32(b[4:]) != uint32(e.index) ||
		order.Uint32(b[8:]) != syscall.IFF_BROADCAST|syscall.IFF_MULTICAST || order.Uint32(b[12:]) != change {
		return false
	}
	attrs := vethAttrs(b[syscall.SizeofIfInfomsg:])
	for _, id := range []uint16{syscall.IFLA_MASTER, 19, 28, vethLinkNSID, 45, 46, 49} {
		if _, present := attrs[id]; present {
			return false
		}
	}
	info := vethAttrs(attrs[syscall.IFLA_LINKINFO])
	hw, err := net.ParseMAC(e.mac)
	return err == nil && bytes.Equal(attrs[syscall.IFLA_ADDRESS], hw) &&
		string(attrs[syscall.IFLA_IFNAME]) == e.name+"\x00" &&
		vethNumber(attrs[syscall.IFLA_MTU], uint32(e.mtu)) && vethNumber(attrs[syscall.IFLA_LINK], uint32(e.link)) &&
		bytes.Equal(attrs[syscall.IFLA_OPERSTATE], []byte{2}) && bytes.Equal(attrs[vethCarrier], []byte{0}) &&
		len(info) == 1 && string(info[1]) == "veth\x00"
}

func privateReply(fd int, port uint32) vethAnswer {
	buf := make([]byte, vethMaxReply)
	n, m, flags, from, err := syscall.Recvmsg(fd, buf, nil, syscall.MSG_DONTWAIT)
	src, ok := from.(*syscall.SockaddrNetlink)
	if err != nil || !ok || n <= 0 || n > len(buf) || m != 0 || flags != 0 {
		return vethAnswer{}
	}
	return vethAnswer{port, *src, flags, buf[:n]}
}

// Only a current private child can obtain its own route socket. The
// supervisor cannot call this with a passed namespace to change its target.
func (s privateSpace) route(ctx context.Context) (int, uint32, bool) {
	if ctx == nil || ctx.Err() != nil || s.pid != os.Getpid() || !s.current() || !s.net.same("/proc/thread-self/ns/net") {
		return -1, 0, false
	}
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_NONBLOCK|syscall.SOCK_CLOEXEC, syscall.NETLINK_ROUTE)
	if err != nil {
		return -1, 0, false
	}
	if fd >= 3 && syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}) == nil {
		if port, ok := vethPort(fd, s.net); ok && port != 0 && vethQueueEmpty(fd) {
			return fd, port, true
		}
	}
	syscall.Close(fd)
	return -1, 0, false
}

// The netlink socket is opened here, by the private child only. No caller
// can provide a descriptor or sendable bytes. An error, including a lost
// reply after a successful syscall, consumes this one execution. Cleanup
// closes descriptors and retires the child, never RTM_DELLINK by name.
func (s privateSpace) create(ctx context.Context, n privatePairNonce) (pair [2]*os.File, ok bool) {
	if !s.creator(ctx) || !s.inventory(false) || n == (privatePairNonce{}) {
		return pair, false
	}
	fd, port, bound := s.route(ctx)
	if !bound {
		return pair, false
	}
	defer syscall.Close(fd)
	kernel := &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}
	if !s.creator(ctx) || !s.inventory(false) || !vethQueueEmpty(fd) {
		return pair, false
	}
	wire := n.wire()
	size, err := syscall.SendmsgN(fd, wire, nil, kernel, syscall.MSG_DONTWAIT)
	if err != nil || size != len(wire) || !n.projection(privateReply(fd, port), 0, true) {
		return pair, false
	}
	// Capture both sysfs directories in the fresh, private view before
	// consuming the ACK. These are not original registration-time handles
	// on a host and cannot be repurposed as a v1 capture proof.
	defer func() {
		if !ok {
			closePrivateFiles(pair)
			pair = [2]*os.File{}
		}
	}()
	for i, e := range n.ends() {
		pair[i] = privateDirectory(s.dir, e.name)
		if pair[i] == nil {
			return pair, false
		}
	}
	if !vethCreateAck(privateReply(fd, port), wire, port) || !vethQueueEmpty(fd) || !s.intact(n, pair) {
		return pair, false
	}
	for i, e := range n.ends() {
		q := vethQuery{side: i, index: e.index, seq: n.seq() + uint32(i+1)}
		if !s.creator(ctx) || !vethQueueEmpty(fd) || syscall.Sendto(fd, q.encode(0), syscall.MSG_DONTWAIT, kernel) != nil ||
			!n.projection(privateReply(fd, port), i, false) || !vethQueueEmpty(fd) {
			return pair, false
		}
	}
	return pair, s.creator(ctx) && s.intact(n, pair)
}
