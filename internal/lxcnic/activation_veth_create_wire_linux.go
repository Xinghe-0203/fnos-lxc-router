package lxcnic

import (
	"bytes"
	"encoding/binary"
	"math"
	"net"
	"syscall"
)

const (
	vethInfoData      = 2
	vethInfoPeer      = 1
	vethCreateNetNSFD = 28
	vethCappedACK     = 0x100
)

// Only constant, narrow Linux UAPI structures reach this builder. There is
// no sender here, nor any generic method, attribute or name input.
func vethCreateAttr(dst []byte, kind uint16, value []byte) []byte {
	end := len(dst) + 4 + len(value)
	dst = binary.NativeEndian.AppendUint16(dst, uint16(len(value)+4))
	dst = binary.NativeEndian.AppendUint16(dst, kind)
	dst = append(dst, value...)
	return append(dst, make([]byte, (-end)&3)...)
}

func (e vethExpected) createEnd() []byte {
	order := binary.NativeEndian
	b := make([]byte, syscall.SizeofIfInfomsg)
	order.PutUint32(b[4:], uint32(e.index))
	// Only ask to clear IFF_UP. No master, VLAN, L3 address, route,
	// forwarding, custom queue flags or external programs in this request.
	order.PutUint32(b[12:], syscall.IFF_UP)
	mac, _ := net.ParseMAC(e.mac) // validated by cycleTarget.valid
	b = vethCreateAttr(b, syscall.IFLA_IFNAME, []byte(e.name+"\x00"))
	b = vethCreateAttr(b, syscall.IFLA_ADDRESS, mac)
	var mtu [4]byte
	order.PutUint32(mtu[:], uint32(e.mtu))
	return vethCreateAttr(b, syscall.IFLA_MTU, mtu[:])
}

// Linux 6.12 uses outer ifi_index for the host and the peer's ifi_index
// inside VETH_INFO_PEER when the host index is nonzero. The host route
// socket fixes the host namespace, and the independent owner pins the
// one guest nsfs FD until the kernel has resolved the nested IFLA_NET_NS_FD.
func vethCreateWire(t cycleTarget, fd, seq uint32) []byte {
	if !t.valid() || fd <= 2 || fd > math.MaxInt32 || seq == 0 {
		return nil
	}
	order := binary.NativeEndian
	ends := t.Link.vethEnds()
	host, peer := ends[0].createEnd(), ends[1].createEnd()
	var namespace [4]byte
	order.PutUint32(namespace[:], fd)
	peer = vethCreateAttr(peer, vethCreateNetNSFD, namespace[:])
	// Match iproute2's legacy nested form; VETH_INFO_PEER is a
	// nested ifinfomsg followed by attributes, not a bare attribute list.
	data := vethCreateAttr(nil, vethInfoPeer, peer)
	info := vethCreateAttr(nil, 1, []byte("veth\x00")) // IFLA_INFO_KIND
	info = vethCreateAttr(info, vethInfoData, data)
	b := append(make([]byte, syscall.NLMSG_HDRLEN), host...)
	b = vethCreateAttr(b, syscall.IFLA_LINKINFO, info)
	order.PutUint32(b, uint32(len(b)))
	order.PutUint16(b[4:], syscall.RTM_NEWLINK)
	order.PutUint16(b[6:], syscall.NLM_F_REQUEST|syscall.NLM_F_ACK|syscall.NLM_F_EXCL|syscall.NLM_F_CREATE)
	order.PutUint32(b[8:], seq)
	return b
}

// Linux 6.12 emits NLMSG_ERROR + error zero + the original header with
// NLM_F_CAPPED for an uncomplicated successful ACK. No extended error,
// stale datagram, partial write or ambiguous sequence can be owned-pair
// evidence. The ACK authenticates only request completion, not birth.
func vethCreateAck(a vethAnswer, request []byte, port uint32) bool {
	b, order := a.raw, binary.NativeEndian
	return len(request) >= syscall.NLMSG_HDRLEN+syscall.SizeofIfInfomsg &&
		port != 0 && a.port == port && a.flags == 0 && a.from == (syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}) &&
		len(b) == 2*syscall.NLMSG_HDRLEN+4 && order.Uint32(b) == uint32(len(b)) &&
		order.Uint16(b[4:]) == syscall.NLMSG_ERROR && order.Uint16(b[6:]) == vethCappedACK &&
		order.Uint32(b[8:]) == order.Uint32(request[8:]) && order.Uint32(b[12:]) == port &&
		order.Uint32(b[16:]) == 0 && bytes.Equal(b[20:], request[:syscall.NLMSG_HDRLEN])
}
