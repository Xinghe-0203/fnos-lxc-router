package lxcnic

import (
	"context"
	"encoding/binary"
	"math"
	"os"
	"syscall"
)

// The only movable interface is the second, DOWN endpoint just created
// in our own fresh namespace. No name, master, route, flags, new address,
// replace/create or fallback. The namespace FD is held over the syscall.
func (n privatePairNonce) moveWire(fd uintptr) []byte {
	if n == (privatePairNonce{}) || fd <= 2 || fd > math.MaxInt32 {
		return nil
	}
	order := binary.NativeEndian
	b := make([]byte, syscall.NLMSG_HDRLEN+syscall.SizeofIfInfomsg)
	index := uint32(n.ends()[1].index)
	order.PutUint32(b[20:], index)
	b = vethCreateAttr(b, vethCreateNetNSFD, order.AppendUint32(nil, uint32(fd)))
	b = vethCreateAttr(b, 49, order.AppendUint32(nil, index)) // IFLA_NEW_IFINDEX
	order.PutUint32(b, uint32(len(b)))
	order.PutUint16(b[4:], syscall.RTM_NEWLINK)
	order.PutUint16(b[6:], syscall.NLM_F_REQUEST|syscall.NLM_F_ACK)
	order.PutUint32(b[8:], n.seq()+3)
	return b
}

// One send only. Require the source's original pair, the authorized
// direct child and a matching delivery of the supervisor's release.
// Never accept a namespace from the supervisor, the CLI or the web app.
func (s privateSpace) migrate(ctx context.Context, dest privateSpace, m *localManagementConsole, parent int,
	n privatePairNonce, pair [2]*os.File, release [32]byte) bool {
	ready := func() bool {
		return s.creator(ctx) && rootOperatorScope().local(parent) && dest.directChildOf(s) &&
			n != (privatePairNonce{}) && dest.inventory(false) && s.intact(n, pair) &&
			release == dest.tag("move", n, pair) && m.current(ctx)
	}
	if !ready() {
		return false
	}
	fd, port, ok := s.route(ctx)
	if !ok {
		return false
	}
	defer syscall.Close(fd)
	if !ready() || !vethQueueEmpty(fd) {
		return false
	}
	return vethControl(dest.ns, func(target uintptr) bool {
		wire := n.moveWire(target)
		var st syscall.Stat_t
		if len(wire) == 0 || syscall.Fstat(int(target), &st) != nil ||
			dest.net != (vethNode{uint64(st.Dev), st.Ino}) || ctx.Err() != nil {
			return false
		}
		size, err := syscall.SendmsgN(fd, wire, nil, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}, syscall.MSG_DONTWAIT)
		return err == nil && size == len(wire) && vethCreateAck(privateReply(fd, port), wire, port) && vethQueueEmpty(fd) && ctx.Err() == nil
	})
}

// Query only the local endpoint and the pinned opposite network namespace.
// GETLINK can assign a local peer NSID on first use in this disposable
// scope. Confirm that exact mapping via GETNSID and a second GETLINK.
// This is NOT the read-only v1 management/guest preflight.
func (s privateSpace) readSplit(ctx context.Context, peer *os.File, peerID vethNode, n privatePairNonce, side int) bool {
	if side < 0 || side > 1 || n == (privatePairNonce{}) || !peerID.valid() || peerID.Dev != s.net.Dev ||
		peerID == s.net || peerID == s.host || vethHeld(peer, 0, privateNSFS) != peerID || !ownsVethPin(peer, peerID) {
		return false
	}
	fd, port, ok := s.route(ctx)
	if !ok {
		return false
	}
	defer syscall.Close(fd)
	return vethControl(peer, func(ns uintptr) bool {
		read := func(q vethQuery) vethAnswer {
			wire := q.encode(ns)
			to := &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}
			if len(wire) == 0 || ctx.Err() != nil || !vethQueueEmpty(fd) || syscall.Sendto(fd, wire, syscall.MSG_DONTWAIT, to) != nil {
				return vethAnswer{}
			}
			a := privateReply(fd, port)
			if ctx.Err() != nil || !vethQueueEmpty(fd) {
				return vethAnswer{}
			}
			return a
		}
		queries := n.splitQueries(side)
		first := read(queries[0])
		mapping := read(queries[1])
		last := read(queries[2])
		return n.matchesSplit(side, first, mapping, last)
	})
}

func (n privatePairNonce) splitQueries(side int) [3]vethQuery {
	end := n.ends()[side]
	return [3]vethQuery{{side, end.index, n.seq() + 4}, {side, 0, n.seq() + 5}, {side, end.index, n.seq() + 6}}
}

func (n privatePairNonce) matchesSplit(side int, first, mapping, last vethAnswer) bool {
	if side < 0 || side > 1 || n == (privatePairNonce{}) || first.port != mapping.port || first.port != last.port {
		return false
	}
	q := n.splitQueries(side)
	end := n.ends()[side]
	id, ok := vethMapping(mapping.payload(q[1]))
	return ok && end.matches(first.payload(q[0]), id) && end.matches(last.payload(q[2]), id)
}
