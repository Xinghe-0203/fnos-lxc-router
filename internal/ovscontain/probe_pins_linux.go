package ovscontain

import (
	"context"
	"os"
	"strconv"
	"syscall"
	"time"
)

func (p probePlan) devicePinned(dir int, detached bool) bool {
	l := p.Link
	if detached {
		return l.pinned(dir, true)
	}
	device := "/sys/devices/virtual/net/" + l.device()
	if !l.Namespace.at("/proc/1/ns/net") || !l.Namespace.at("/proc/thread-self/ns/net") ||
		!l.Device.at(device) || !p.Master.at(device+"/master") || !p.Master.at("/sys/devices/virtual/net/ovs-system") {
		return false
	}
	flags := leaf(dir, "flags")
	return (flags == "0x1103\n" || flags == "0x1003\n") && leaf(dir, "type") == "1\n" &&
		leaf(dir, "operstate") == "up\n" && leaf(dir, "carrier") == "1\n" &&
		leaf(dir, "mtu") == strconv.Itoa(l.MTU)+"\n" && leaf(dir, "address") == l.MAC+"\n" &&
		leaf(dir, "ifindex") == strconv.Itoa(l.Index)+"\n" && leaf(dir, "iflink") == strconv.Itoa(l.Peer)+"\n" &&
		leaf(dir, "uevent") == "INTERFACE="+l.device()+"\nIFINDEX="+strconv.Itoa(l.Index)+"\n"
}

// Never accept an endpoint, raw command, arbitrary message buffer, nft
// script, hostname, namespace switch or replacement socket. The only writes
// are the fixed stage/admit/retract templates in probe_wire_linux.go.
func (o pins) exchangeProbe(ctx context.Context, p probePlan, detached bool, r probeRequest) [][]byte {
	if ctx == nil || ctx.Err() != nil || os.Getuid() != 0 || os.Geteuid() != 0 ||
		(r.op >= probeStage && detached != (r.op == probeStage)) {
		return nil
	}
	b := p.encode(r)
	if len(b) == 0 || len(b) > 8192 {
		return nil
	}
	l := p.Link
	var frames [][]byte
	ok := hold(o.namespace, l.Namespace, syscall.S_IFREG, 0x6e736673, func(_ int) bool {
		return hold(o.device, l.Device, syscall.S_IFDIR, 0x62656572, func(dir int) bool {
			return hold(o.socket, l.Socket, syscall.S_IFSOCK, 0x534f434b, func(fd int) bool {
				valid := func() bool {
					return ctx.Err() == nil && p.devicePinned(dir, detached) && l.owns(fd) && empty(fd) &&
						ctx.Err() == nil && time.Now().Before(l.Until)
				}
				if !valid() {
					return false
				}
				if r.op == probeStage || r.op == probeAdmit {
					now := time.Now()
					if now.Before(p.NotBefore) || !now.Add(probeTTL).Before(p.Expires) {
						return false
					}
				}
				dst := syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}
				if syscall.Sendto(fd, b, syscall.MSG_DONTWAIT, &dst) != nil {
					return false
				}
				multipart := r.op == probeHook || r.op == probeMembers || r.op == probeRule
				for {
					if len(frames) >= 3 || ctx.Err() != nil {
						return false
					}
					buf := make([]byte, 12288)
					n, extra, flags, src, err := syscall.Recvmsg(fd, buf, nil, syscall.MSG_DONTWAIT)
					from, ok := src.(*syscall.SockaddrNetlink)
					if err != nil || !ok || *from != dst || extra != 0 || flags != 0 || n < 20 || n > len(buf) {
						return false
					}
					frames, ok = probeFrames(frames, buf[:n], r.end())
					if !ok {
						return false
					}
					if !multipart {
						return len(frames) == 1 && valid()
					}
					if native.Uint16(frames[len(frames)-1][4:]) == syscall.NLMSG_DONE {
						return valid()
					}
				}
			})
		})
	})
	if !ok {
		return nil
	}
	return frames
}
