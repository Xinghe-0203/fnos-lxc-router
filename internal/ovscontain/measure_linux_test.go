package ovscontain

import (
	"bytes"
	"context"
	"math"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Synthetic Linux UAPI, fabricated identities and private temp files only.
// No socket, host network view, KVM, netfilter table or privileged command.
func measureFixture() (plan, measurementAnchor) {
	p := sample()
	a := measurementAnchor{
		measurementBase: measurementBase{
			Namespace:     p.Namespace,
			Local:         measurementDevice{"br0", "02:ab:cd:00:01:01", p.LocalBridge, p.MTU, node{2, 12}},
			Uplink:        measurementDevice{"lan0", "02:ab:cd:00:01:02", p.Uplink, p.MTU, node{2, 13}},
			Master:        measurementDevice{"ovs-system", "02:ab:cd:00:01:03", 8, p.MTU, node{2, 14}},
			Management:    measurementDevice{"mgmt0", "02:ab:cd:00:01:04", 9, p.MTU, node{2, 15}},
			MasterCarrier: 1, Resolver: node{4, 1}, ResolverChanged: syscall.Timespec{Sec: 100},
			DNS: [32]byte{21}, Inventory: [32]byte{22},
		},
		Peer:    measurementDevice{"eth0", "02:ab:cd:00:01:05", p.Peer, p.MTU, node{2, 16}},
		GuestNS: node{1, 11}, Init: node{5, 1}, PID: 1234, Born: 2345, NSID: [2]uint32{0, 8},
		Ports: [2]uint32{1001, 1002}, Routes: [2]node{{3, 99}, {3, 98}},
	}
	p.Baseline = a.digest()
	return p, a
}
func measureAttrValue(id uint16, v int) []byte {
	return attribute(id, native.AppendUint32(nil, uint32(v)))
}
func measureConcat(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

func TestMeasurementKernelAnchors(t *testing.T) {
	p, a := measureFixture()
	if !a.valid(p) {
		t.Fatal("base")
	}
	for i, mutate := range []func(*measurementAnchor){
		func(b *measurementAnchor) { b.Management.ID = b.Uplink.ID },
		func(b *measurementAnchor) { b.Management.Name = b.Uplink.Name },
		func(b *measurementAnchor) { b.Management.Index = b.Master.Index },
		func(b *measurementAnchor) { b.Management.MAC = b.Uplink.MAC },
		func(b *measurementAnchor) { b.Master.Name = "br0" },
		func(b *measurementAnchor) { b.MasterCarrier = 2 },
		func(b *measurementAnchor) { b.Local.MTU-- },
		func(b *measurementAnchor) { b.Uplink.Index++ },
		func(b *measurementAnchor) { b.Peer.Index++ },
		func(b *measurementAnchor) { b.Peer.MAC = p.MAC },
		func(b *measurementAnchor) { b.Peer.Name = "eth1" },
		func(b *measurementAnchor) { b.Peer.ID = p.Device },
		func(b *measurementAnchor) { b.Routes[0] = b.Routes[1] },
		func(b *measurementAnchor) { b.Routes[1] = p.Socket },
		func(b *measurementAnchor) { b.GuestNS = p.Namespace },
		func(b *measurementAnchor) { b.Ports[0] = 0 },
		func(b *measurementAnchor) { b.NSID[1] = math.MaxUint32 },
		func(b *measurementAnchor) { b.Init = node{} },
		func(b *measurementAnchor) { b.Born = 0 },
		func(b *measurementAnchor) { b.DNS = [32]byte{} },
		func(b *measurementAnchor) { b.Inventory = [32]byte{} },
		func(b *measurementAnchor) { b.ResolverChanged.Sec = 0 },
	} {
		b, w := a, p
		mutate(&b)
		w.Baseline = b.digest()
		if b.valid(w) {
			t.Fatalf("accepted malformed anchor %d", i)
		}
	}
	for _, mutate := range []func(*measurementAnchor){
		func(b *measurementAnchor) { b.DNS[1]++ },
		func(b *measurementAnchor) { b.Inventory[1]++ },
		func(b *measurementAnchor) { b.Master.ID.Inode += 30 },
		func(b *measurementAnchor) { b.ResolverChanged.Nsec++ },
		func(b *measurementAnchor) { b.Management.Name = "mgmt1" },
	} {
		b := a
		mutate(&b)
		if b.valid(p) || !a.valid(p) {
			t.Fatal("baseline replacement")
		}
	}
	a.Uplink.MAC = a.Local.MAC
	p.Baseline = a.digest()
	if !a.valid(p) {
		t.Fatal("an OVS bridge can inherit its physical uplink MAC")
	}
	pins := measurementPins{anchor: a}
	for _, phase := range []measurementPhase{0, measureDetached, measureAttached, measureWithdrawn, measureProbe, 99} {
		if cut, err := pins.read(t.Context(), p, phase); err == nil || cut != (measurementCut{}) {
			t.Fatal("accepted missing descriptors")
		}
	}
	p.Until = time.Now().UTC().Add(-time.Second)
	if _, err := pins.read(t.Context(), p, measureDetached); err == nil {
		t.Fatal("expired")
	}
}

func TestMeasurementRequestAndEnvelopes(t *testing.T) {
	seq, port := uint32(99), uint32(11)
	ns := measurementQuery{kind: 90}
	if got := ns.encode(seq, 3); len(got) != 28 || native.Uint16(got[4:]) != 90 || native.Uint16(got[6:]) != 1 ||
		!bytes.Equal(got[20:], measureAttrValue(3, 3)) || ns.encode(0, 3) != nil || ns.encode(1, 2) != nil {
		t.Fatal("NSID encoding")
	}
	for _, q := range []measurementQuery{{kind: syscall.RTM_NEWLINK, index: 7}, {kind: syscall.RTM_SETLINK, index: 7}, {kind: syscall.RTM_GETLINK, index: 1}, {kind: syscall.RTM_GETADDR}, {kind: syscall.RTM_GETRULE, index: 1, family: 2}, {kind: syscall.RTM_GETQDISC, family: 2}} {
		if q.encode(seq, 5) != nil {
			t.Fatal("accepted unsupported query")
		}
	}
	q := measurementQuery{kind: syscall.RTM_GETROUTE, family: 2}
	if b := q.encode(seq, 3); len(b) != 28 || native.Uint16(b[6:]) != 0x301 || b[16] != 2 {
		t.Fatal("route dump encoding")
	}
	if b := (measurementQuery{kind: syscall.RTM_GETQDISC}).encode(seq, 3); len(b) != 40 || native.Uint16(b[38:]) != 10 {
		t.Fatal("missing invisible qdisc flag")
	}
	frame := func(typ, flags uint16, payload []byte) []byte {
		b := append(make([]byte, 16), payload...)
		native.PutUint32(b, uint32(len(b)))
		native.PutUint16(b[4:], typ)
		native.PutUint16(b[6:], flags)
		native.PutUint32(b[8:], seq)
		native.PutUint32(b[12:], port)
		return b
	}
	raw := frame(88, 0, measureConcat(make([]byte, 4), measureAttrValue(1, 0)))
	read := func(b []byte) bool { return measureMapping(b, 0) }
	if done, ok := ns.accept(raw, seq, port, read); !done || !ok {
		t.Fatal("NSID zero is assigned")
	}
	if _, ok := ns.accept(raw, seq, port, func(b []byte) bool { return measureMapping(b, 1) }); ok {
		t.Fatal("wrong ns")
	}
	if _, ok := ns.accept(measureConcat(raw, raw), seq, port, read); ok {
		t.Fatal("extra message")
	}
	item := frame(syscall.RTM_NEWROUTE, multi, []byte{2, 0, 0, 0})
	end := frame(syscall.NLMSG_DONE, multi, make([]byte, 4))
	count := 0
	add := func([]byte) bool { count++; return true }
	if done, ok := q.accept(item, seq, port, add); !ok || done {
		t.Fatal("missing DONE must leave pending")
	}
	if done, ok := q.accept(measureConcat(item, item, end), seq, port, add); !ok || !done || count != 3 {
		t.Fatal("complete dump")
	}
	for _, b := range [][]byte{nil, end[:19], measureConcat(end, item), measureConcat(item, []byte{0}), frame(3, 0x12, make([]byte, 4)), frame(3, 0x22, make([]byte, 4)), frame(3, 2, []byte{1, 0, 0, 0}), frame(2, 2, make([]byte, 4)), frame(24, 2, []byte{10, 0, 0, 0})} {
		if _, ok := q.accept(b, seq, port, add); ok {
			t.Fatal("accepted ambiguous datagram")
		}
	}
	if _, ok := q.accept(item, seq+1, port, add); ok {
		t.Fatal("old request")
	}
	if _, ok := q.accept(item, seq, port+1, add); ok {
		t.Fatal("other port")
	}
	if _, ok := q.accept(item, seq, port, func([]byte) bool { return false }); ok {
		t.Fatal("ignored consumer")
	}
}

func measureLinkFrame(d measurementDevice, role int, phase measurementPhase, p plan, a measurementAnchor) []byte {
	header := make([]byte, 16)
	native.PutUint16(header[2:], 1)
	native.PutUint32(header[4:], uint32(d.Index))
	up := role >= measureLocal && role != measureDatapath || role <= measurePeer && phase == measureProbe
	state, carrier := byte(2), byte(0)
	flags := uint32(0x1002)
	if up {
		state, carrier, flags = 6, 1, 0x11043
	}
	if role == measureDatapath {
		carrier = a.MasterCarrier
	}
	native.PutUint32(header[8:], flags)
	mac, _ := net.ParseMAC(d.MAC)
	out := measureConcat(header, name(3, d.Name), attribute(1, mac), measureAttrValue(4, d.MTU), attribute(16, []byte{state}), attribute(33, []byte{carrier}))
	info := []byte{}
	if role <= measurePeer {
		info = name(1, "veth")
		peer := p.Peer
		if role == measurePeer {
			peer = p.Index
		}
		q := "noop"
		if up {
			q = "noqueue"
		}
		out = measureConcat(out, measureAttrValue(5, peer), measureAttrValue(37, int(a.NSID[role])), name(6, q))
	}
	if role == measureLocal || role == measureDatapath {
		info = name(1, "openvswitch")
	}
	if role == measureUplink || role == measureHost && (phase == measureAttached || phase == measureProbe) {
		info = measureConcat(info, name(4, "openvswitch"))
		out = measureConcat(out, measureAttrValue(10, a.Master.Index))
	}
	if len(info) > 0 {
		out = measureConcat(out, attribute(18, info))
	}
	promisc := 0
	if role == measureHost && (phase == measureAttached || phase == measureProbe) || role == measureDatapath || role == measureLocal || role == measureUplink {
		promisc = 1
	}
	return measureConcat(out, measureAttrValue(30, promisc), attribute(43, attribute(2, []byte{0})))
}

func TestMeasurementKernelLinkPhases(t *testing.T) {
	p, a := measureFixture()
	for _, phase := range []measurementPhase{measureDetached, measureAttached, measureWithdrawn, measureProbe} {
		for role, d := range a.devices(p) {
			b := measureLinkFrame(d, role, phase, p, a)
			accept := func(b []byte) bool { return d.link(b, role, a, p, phase) }
			if !accept(b) {
				t.Fatalf("role %d phase %d", role, phase)
			}
			for _, id := range []uint16{10, 19, 28, 45, 46, 49, 52, 0x8001, 0x8003, 0x802b} {
				if accept(measureConcat(b, measureAttrValue(id, 3))) {
					t.Fatalf("attribute %d", id)
				}
			}
			for _, pos := range []int{0, 2, 4, 8, 12, len(b) - 1, len(b) - 4} {
				changed := bytes.Clone(b)
				changed[pos] ^= 1
				if accept(changed) {
					t.Fatalf("changed position %d", pos)
				}
			}
			if accept(b[:len(b)-12]) || accept(measureConcat(b, []byte{1, 2, 3})) {
				t.Fatal("missing XDP report or trailing garbage")
			}
			if role == measureHost {
				if accept(measureLinkFrame(d, role, measureProbe, p, a)) != (phase == measureProbe) {
					t.Fatal("up/down conflated")
				}
				other := a
				other.Master.Index++
				if d.link(b, role, other, p, phase) == phase.joined() {
					t.Fatal("incorrect master")
				}
				if phase.joined() && accept(bytes.Replace(b, []byte("openvswitch"), []byte("otherbridge"), 1)) {
					t.Fatal("other master kind")
				}
				other = a
				other.NSID[role]++
				if d.link(b, role, other, p, phase) {
					t.Fatal("wrong peer namespace")
				}
				if accept(bytes.Replace(b, []byte("veth"), []byte("vlan"), 1)) {
					t.Fatal("wrong link kind")
				}
			}
		}
	}
}
func TestMeasurementQueues(t *testing.T) {
	base := make([]byte, 20)
	native.PutUint32(base[4:], 7)
	q := func(kind string, off byte) []byte {
		return measureConcat(base, name(1, kind), attribute(12, []byte{off}))
	}
	if !measureQueue(q("noqueue", 0)) || !measureQueue(q("mq", 0)) {
		t.Fatal("simple qdisc refused")
	}
	for _, bad := range [][]byte{base, q("ingress", 0), q("clsact", 0), q("mq", 1), q("future", 0), measureConcat(q("pfifo", 0), measureAttrValue(13, 1)), measureConcat(q("fq", 0), measureAttrValue(14, 1))} {
		if measureQueue(bad) {
			t.Fatal("unsafe qdisc accepted")
		}
	}
}

func measureAddress(family byte, index int, ip []byte) []byte {
	b := []byte{family, 24, 0x80, 0}
	b = native.AppendUint32(b, uint32(index))
	return measureConcat(b, attribute(1, ip), attribute(2, ip), name(3, "eth0"), attribute(6, append(bytes.Repeat([]byte{255}, 8), make([]byte, 8)...)), measureAttrValue(8, 128))
}

func TestMeasurementManagementAndGuestL3(t *testing.T) {
	ctx := t.Context()
	manager := 9
	ip := [4]byte{10, 23, 0, 3}
	host := func(route, address int, alter uint32, omit uint16) measurementReceive {
		return func(ctx context.Context, q measurementQuery, read func([]byte) bool) bool {
			if q.kind == omit {
				return false
			}
			r := make([]byte, 12)
			r[0] = q.family
			switch q.kind {
			case syscall.RTM_GETRULE:
				return read(measureConcat(r, measureAttrValue(6, int(alter))))
			case syscall.RTM_GETROUTE:
				r[7] = 1
				return read(measureConcat(r, measureAttrValue(4, route)))
			case syscall.RTM_GETADDR:
				if q.family == syscall.AF_INET6 {
					return true
				}
				return read(measureAddress(2, address, ip[:]))
			}
			return false
		}
	}
	base, ok := measureInventory(ctx, manager, host(9, 9, 0, 0))
	if !ok || base == [32]byte{} {
		t.Fatal("valid management")
	}
	other, ok := measureInventory(ctx, manager, host(9, 9, 1, 0))
	if !ok || other == base {
		t.Fatal("changed rule hidden")
	}
	for _, bad := range []measurementReceive{host(7, 9, 0, 0), host(9, 7, 0, 0), host(9, 9, 0, syscall.RTM_GETRULE), host(9, 9, 0, syscall.RTM_GETADDR), host(9, 9, 0, syscall.RTM_GETROUTE), host(1, 9, 0, 0), host(9, 1, 0, 0)} {
		if hs, ok := measureInventory(ctx, 9, bad); ok || hs != [32]byte{} {
			t.Fatal("wrong path")
		}
	}
	guest := func(list ...[]byte) measurementReceive {
		return func(ctx context.Context, q measurementQuery, read func([]byte) bool) bool {
			for _, b := range list {
				if b[0] == q.family && !read(b) {
					return false
				}
			}
			return true
		}
	}
	lo := measureAddress(2, 1, []byte{127, 0, 0, 1})
	eth := measureAddress(2, 2, ip[:])
	if !measureGuestAddresses(ctx, 2, ip, 24, measureDetached, guest(lo)) || !measureGuestAddresses(ctx, 2, ip, 24, measureProbe, guest(lo, eth)) {
		t.Fatal("wrong phase")
	}
	if measureGuestAddresses(ctx, 2, ip, 25, measureProbe, guest(lo, eth)) || measureGuestAddresses(ctx, 2, ip, 30, measureProbe, guest(eth)) {
		t.Fatal("wrong prefix")
	}
	for _, phase := range []measurementPhase{measureDetached, measureAttached, measureWithdrawn} {
		if measureGuestAddresses(ctx, 2, ip, 24, phase, guest(eth)) {
			t.Fatal("address during isolation")
		}
	}
	for _, bad := range []measurementReceive{guest(lo), guest(eth, eth), guest(bytes.Replace(eth, []byte("eth0"), []byte("eth1"), 1)), guest(measureConcat(eth, attribute(4, []byte{10, 23, 0, 99}))), guest(measureAddress(2, 3, ip[:])), guest(measureAddress(2, 2, []byte{10, 23, 0, 4})), guest(eth, measureAddress(10, 2, make([]byte, 16)))} {
		if measureGuestAddresses(ctx, 2, ip, 24, measureProbe, bad) {
			t.Fatal("unapproved guest address")
		}
	}
}
func TestMeasurementProcAndMaster(t *testing.T) {
	raw := "NSpid:\t1234\t1\nNoNewPrivs:\t1\n"
	if !measureInit(raw, "1234") || measureInit(raw+raw, "1234") || measureInit(raw, "123") || measureInit(strings.Replace(raw, "Privs:\t1", "Privs:\t0", 1), "1234") {
		t.Fatal("init identity")
	}
	header := "Inter-| Receive | Transmit\nface |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\n"
	row := strings.Repeat(" 0", 16) + "\n"
	inv := header + "lo:" + row + "eth0:" + row
	if !measureGuest(inv) || measureGuest(inv+"eth1:"+row) || measureGuest(strings.Replace(inv, "eth0", "lo", 1)) {
		t.Fatal("inventory")
	}
	dir := t.TempDir()
	f, e := os.Open(dir)
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	fd := int(f.Fd())
	if !measureMaster(fd, node{}) {
		t.Fatal("no master")
	}
	dst := filepath.Join(dir, "ovs-system")
	if err := os.Symlink(dst, filepath.Join(dir, "master")); err != nil {
		t.Fatal(err)
	}
	if measureMaster(fd, node{}) {
		t.Fatal("dangling master")
	}
	if err := os.Mkdir(dst, 0700); err != nil {
		t.Fatal(err)
	}
	var st syscall.Stat_t
	if syscall.Stat(dst, &st) != nil || !measureMaster(fd, node{uint64(st.Dev), st.Ino}) || measureMaster(fd, node{uint64(st.Dev), st.Ino + 1}) || measureMaster(fd, node{}) {
		t.Fatal("master identity")
	}
}
