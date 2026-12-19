package lxcnic

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"math"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"

	"fnos-router/internal/guest"
	"fnos-router/internal/lxcprobe"
)

// Synthetic Linux UAPI datagrams. No host proc, sysfs, socket, tool,
// namespace, LXC instance or network is opened by this fixture.
func vethWord(n uint32) []byte {
	return binary.NativeEndian.AppendUint32(nil, n)
}

func vethAttr(kind uint16, b []byte) []byte {
	out := binary.NativeEndian.AppendUint16(nil, uint16(len(b)+4))
	out = binary.NativeEndian.AppendUint16(out, kind)
	out = append(out, b...)
	for len(out)%4 != 0 {
		out = append(out, 0)
	}
	return out
}

func vethFrame(q vethQuery, kind uint16, b []byte) vethAnswer {
	port := uint32(650 + q.side)
	msg := vethWord(uint32(len(b) + 16))
	msg = binary.NativeEndian.AppendUint16(msg, kind)
	msg = binary.NativeEndian.AppendUint16(msg, 0)
	msg = binary.NativeEndian.AppendUint32(msg, q.seq)
	msg = binary.NativeEndian.AppendUint32(msg, port)
	return vethAnswer{port, syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}, 0, append(msg, b...)}
}

func vethNSFixture(id uint32) []byte { return append(make([]byte, 4), vethAttr(1, vethWord(id))...) }

func vethEndpointFixture(e vethExpected, id uint32) []byte {
	hw, _ := net.ParseMAC(e.mac)
	return bytes.Join([][]byte{
		binary.NativeEndian.AppendUint16([]byte{0, 0}, 1), vethWord(uint32(e.index)), vethWord(0x1002), vethWord(0),
		vethAttr(3, []byte(e.name+"\x00")), vethAttr(16, []byte{2}), vethAttr(4, vethWord(uint32(e.mtu))),
		vethAttr(33, []byte{0}), vethAttr(1, hw), vethAttr(18, vethAttr(1, []byte("veth\x00"))),
		vethAttr(37, vethWord(id)), vethAttr(5, vethWord(uint32(e.link))),
	}, nil)
}

func TestVethQueriesOnlyGetExistingMappingAndIndex(t *testing.T) {
	o := binary.NativeEndian
	ns := vethQuery{0, 0, 41}.encode(17)
	link := vethQuery{1, 42, 43}.encode(18)
	for _, b := range [][]byte{ns, link} {
		if len(b) < 28 || o.Uint32(b) != uint32(len(b)) || o.Uint16(b[6:]) != 1 ||
			o.Uint32(b[12:]) != 0 || o.Uint32(b[16:]) != 0 {
			t.Fatal("not a single GET")
		}
	}
	if len(ns) != 28 || o.Uint16(ns[4:]) != 90 || o.Uint32(ns[8:]) != 41 ||
		!bytes.Equal(ns[20:], vethAttr(3, vethWord(17))) {
		t.Fatal("not RTM_GETNSID by FD")
	}
	if len(link) != 32 || o.Uint16(link[4:]) != 18 || o.Uint32(link[8:]) != 43 ||
		o.Uint32(link[20:]) != 42 || o.Uint64(link[24:]) != 0 {
		t.Fatal("not RTM_GETLINK by ifindex")
	}
	for _, bad := range []vethQuery{{-1, 2, 1}, {2, 2, 1}, {0, 1, 1}, {0, -1, 1}, {0, 2, 0}} {
		if bad.encode(15) != nil {
			t.Fatal("unsafe request", bad)
		}
	}
	if (vethQuery{1, 0, 2}).encode(math.MaxUint32) != nil {
		t.Fatal("bad descriptor")
	}
}

func TestVethStrictReplies(t *testing.T) {
	q := vethQuery{0, 0, 113}
	frame := func() vethAnswer { return vethFrame(q, 88, vethNSFixture(0)) }
	if id, ok := vethMapping(frame().payload(q)); !ok || id != 0 {
		t.Fatal("zero mapping is valid")
	}
	for _, edit := range []func(*vethAnswer){
		func(a *vethAnswer) { a.port = 0 }, func(a *vethAnswer) { a.port++ },
		func(a *vethAnswer) { a.from.Pid = 123 }, func(a *vethAnswer) { a.from.Groups = 1 },
		func(a *vethAnswer) { a.from.Family = syscall.AF_UNIX }, func(a *vethAnswer) { a.flags = syscall.MSG_TRUNC },
		func(a *vethAnswer) { a.flags = syscall.MSG_CTRUNC }, func(a *vethAnswer) { a.raw = a.raw[:15] },
		func(a *vethAnswer) { a.raw = append(a.raw, a.raw...) }, func(a *vethAnswer) { a.raw = make([]byte, 65537) },
		func(a *vethAnswer) { binary.NativeEndian.PutUint16(a.raw[4:], 2) }, // NLMSG_ERROR, including ACK
		func(a *vethAnswer) { binary.NativeEndian.PutUint16(a.raw[4:], 3) },
		func(a *vethAnswer) { binary.NativeEndian.PutUint16(a.raw[6:], 2) }, // NLM_F_MULTI
		func(a *vethAnswer) { a.raw[8]++ }, func(a *vethAnswer) { a.raw[12]++ },
	} {
		a := frame()
		edit(&a)
		if a.payload(q) != nil {
			t.Fatal("ambiguous envelope accepted")
		}
	}
	for _, b := range [][]byte{nil, vethNSFixture(math.MaxUint32), vethNSFixture(1 << 31),
		append(vethNSFixture(7), vethAttr(1, vethWord(7))...), append(make([]byte, 4), vethAttr(3, vethWord(8))...),
		append(make([]byte, 4), vethAttr(1|0x4000, vethWord(7))...),
	} {
		if _, ok := vethMapping(b); ok {
			t.Fatal("unassigned or invalid netns id")
		}
	}
}

func TestVethIdentityIsNotJustANameOrIndex(t *testing.T) {
	e := labTarget(labIntent(t)).Link.vethEnds()[0]
	base := vethEndpointFixture(e, 9)
	if !e.matches(base, 9) || e.matches(base, 10) {
		t.Fatal("NSID must resolve in this namespace")
	}
	for _, change := range []func(*vethExpected){
		func(x *vethExpected) { x.name = "eth0" }, func(x *vethExpected) { x.index++ },
		func(x *vethExpected) { x.link++ }, func(x *vethExpected) { x.mtu++ },
		func(x *vethExpected) { x.mac = "02:af:af:af:00:01" },
	} {
		x := e
		change(&x)
		if e.matches(vethEndpointFixture(x, 9), 9) {
			t.Fatal("reused endpoint accepted")
		}
	}
	for i := range base {
		if e.matches(base[:i], 9) {
			t.Fatal("truncated endpoint", i)
		}
	}
	for _, i := range []int{0, 1, 2, 4, 8, 12, 16, 18, 20, len(base) - 1} {
		b := bytes.Clone(base)
		b[i] ^= 1
		if e.matches(b, 9) {
			t.Fatal("damaged link", i)
		}
	}
	for _, id := range []uint16{0, 1, 3, 4, 5, 10, 16, 18, 19, 28, 33, 37, 45, 46, 49, 0x8005, 0x4025} {
		if e.matches(append(bytes.Clone(base), vethAttr(id, vethWord(1))...), 9) {
			t.Fatal("duplicate, master or move accepted", id)
		}
	}
	for _, pair := range [][2][]byte{
		{[]byte("veth\x00"), []byte("vlan\x00")},
		{vethAttr(1, []byte("veth\x00")), vethAttr(1, []byte("veth!"))},
		{vethAttr(33, []byte{0}), vethAttr(33, []byte{1})},
		{vethAttr(16, []byte{2}), vethAttr(16, []byte{6})},
		{vethAttr(37, vethWord(9)), vethAttr(37|0x8000, vethWord(9))},
		{vethAttr(3, []byte(e.name+"\x00")), vethAttr(3, []byte(e.name+"\x00\x00"))},
	} {
		b := bytes.Replace(base, pair[0], pair[1], 1)
		if bytes.Equal(b, base) || e.matches(b, 9) {
			t.Fatal("non-canonical veth attribute")
		}
	}
}

type vethLab struct {
	checks                                           vethChecks
	target                                           cycleTarget
	epoch                                            [32]byte
	ids                                              [2]uint32
	generations, queries, bridges, switches, members int
}

func vethFixture(t *testing.T) *vethLab {
	t.Helper()
	l := &vethLab{target: labTarget(labIntent(t)), epoch: [32]byte{32}, ids: [2]uint32{0, 9}}
	g := vethGeneration{Owner: vethOwner{l.target, l.epoch, [32]byte{8}, 117, 19}, Init: vethNode{1, 2}, Root: vethNode{3, 4}}
	for i, e := range l.target.Link.vethEnds() {
		g.Ends[i] = vethEndNodes{vethNode{5, e.ns}, vethNode{6, uint64(7 + i)}, vethNode{8, uint64(9 + i)}}
	}
	l.checks.bound = g
	l.checks.generation = func(ctx context.Context) (vethGeneration, error) {
		l.generations++
		if _, ok := ctx.Deadline(); !ok {
			t.Fatal("no deadline")
		}
		return g, nil
	}
	var seq uint32
	l.checks.query = func(ctx context.Context, q vethQuery, ns vethNode) (vethAnswer, error) {
		e := l.target.Link.vethEnds()[q.side]
		if q.side != l.queries%2 || ns != g.Ends[q.side].NS || q.seq == 0 || (seq != 0 && q.seq != seq+1) ||
			(l.queries%4 < 2) != (q.index == 0) || (q.index != 0 && q.index != e.index) {
			t.Fatal("query crossed endpoint, mapping or round")
		}
		l.queries++
		seq = q.seq
		if q.index == 0 {
			return vethFrame(q, 88, vethNSFixture(l.ids[q.side])), nil
		}
		return vethFrame(q, 16, vethEndpointFixture(e, l.ids[q.side])), nil
	}
	l.checks.selectBridge = func(_ context.Context, name string, n guest.Network) (lxcprobe.SelectedBridge, error) {
		l.bridges++
		want, _ := l.target.Intent.Saved.Profile.Request.network()
		if name != "fnlab0" || !reflect.DeepEqual(n, want) {
			t.Fatal("IP/ARP precondition not bound to original LAN")
		}
		return labAnchor(), nil
	}
	l.checks.switchState = func(_ context.Context, p AccessPin) (switchObservation, error) {
		l.switches++
		if p != labPin() {
			t.Fatal("unscoped switch read")
		}
		return switchObservation{p, l.target.Intent.Before, l.target.Link.Switch}, nil
	}
	l.checks.member = func(_ context.Context, m AccessMember, mtu int, local bool) ([32]byte, error) {
		l.members++
		if mtu != 1500 || (local && m != labPin().Local) || (!local && m != labPin().Uplink) {
			t.Fatal("wrong member")
		}
		return [32]byte{byte(m.IfIndex)}, nil
	}
	return l
}

func (l *vethLab) reject(t *testing.T, ctx context.Context) {
	t.Helper()
	if got, err := l.checks.check(ctx, l.target, l.epoch); err != ErrActivationTopology || got != [32]byte{} {
		t.Fatal("accepted stale state or disclosed an observation", err)
	}
}

func TestVethDetachedScopedDoubleRead(t *testing.T) {
	l := vethFixture(t)
	a, err := l.checks.check(t.Context(), l.target, l.epoch)
	check(t, err)
	if a == [32]byte{} || l.generations != 4 || l.queries != 8 || l.bridges != 2 || l.switches != 2 || l.members != 4 {
		t.Fatal("incomplete double read")
	}
	// IDs may be numerically equal in different source namespaces.
	l = vethFixture(t)
	l.ids = [2]uint32{0, 0}
	b, err := l.checks.check(t.Context(), l.target, l.epoch)
	check(t, err)
	if a == b || b == [32]byte{} {
		t.Fatal("mapping not bound to observation")
	}
	// Equal ifindexes are legal across namespaces. Match both NSID mappings,
	// not a heuristic that the numbers must differ.
	l = vethFixture(t)
	l.target.Link.PeerIndex = l.target.Link.HostIndex
	l.target.Link.HostIfLink = l.target.Link.PeerIndex
	l.checks.bound.Owner.Target = l.target
	l.checks.generation = func(context.Context) (vethGeneration, error) { return l.checks.bound, nil }
	_, err = l.checks.check(t.Context(), l.target, l.epoch)
	check(t, err)
}

func TestVethNeverLearnsOwnershipFromReusedDescriptors(t *testing.T) {
	for _, change := range []func(*vethGeneration){
		func(g *vethGeneration) { g.Owner.Born++ }, func(g *vethGeneration) { g.Owner.PID++ },
		func(g *vethGeneration) { g.Owner.InitGeneration[0]++ }, func(g *vethGeneration) { g.Owner.Epoch[0]++ },
		func(g *vethGeneration) { g.Owner.Target.Intent.Attempt[15]++ },
		func(g *vethGeneration) { g.Owner.Target.Link.Baseline[0]++ },
		func(g *vethGeneration) { g.Init.Ino++ }, func(g *vethGeneration) { g.Root.Ino++ },
		func(g *vethGeneration) { g.Ends[0].Device.Ino++ }, func(g *vethGeneration) { g.Ends[1].Device.Dev++ },
		func(g *vethGeneration) { g.Ends[1].NS.Ino++ }, func(g *vethGeneration) { g.Ends[0].NS.Dev++ },
		func(g *vethGeneration) { g.Ends[0].Route.Ino++ }, func(g *vethGeneration) { g.Ends[1].Route.Dev++ },
	} {
		for at := 1; at <= 4; at++ {
			l := vethFixture(t)
			read := l.checks.generation
			l.checks.generation = func(ctx context.Context) (vethGeneration, error) {
				g, err := read(ctx)
				if l.generations == at {
					change(&g)
				}
				return g, err
			}
			l.reject(t, t.Context())
			if l.generations != at || (at == 1 && l.queries != 0) {
				t.Fatal("continued after identity drift")
			}
		}
	}
}

func TestVethMissingMappingStopsBeforeLinkQuery(t *testing.T) {
	for side := 0; side < 2; side++ {
		l := vethFixture(t)
		l.ids[side] = math.MaxUint32
		l.reject(t, t.Context())
		if l.queries != side+1 || l.bridges != 0 {
			t.Fatal("queried unbound link")
		}
	}
	l := vethFixture(t)
	read := l.checks.query
	l.checks.query = func(ctx context.Context, q vethQuery, n vethNode) (vethAnswer, error) {
		if l.queries == 4 {
			l.ids[0]++
		}
		return read(ctx, q, n)
	}
	l.reject(t, t.Context())
	if l.queries != 5 {
		t.Fatal("continued after NSID reassignment")
	}
}

func TestVethAddressBridgeAndLeaseFailures(t *testing.T) {
	foreign := errors.New("untrusted fields never escape")
	for _, edit := range []func(*vethLab){
		func(l *vethLab) { l.checks.generation = nil },
		func(l *vethLab) { l.checks.bound.Owner.InitGeneration = [32]byte{} },
		func(l *vethLab) { l.checks.bound.Ends[0].Route = l.checks.bound.Ends[1].Route },
		func(l *vethLab) { l.epoch[0]++ },
		func(l *vethLab) { l.target.Intent.Attempt[15]++ },
		func(l *vethLab) { l.target.Link.PeerLinkNS++ },
		func(l *vethLab) {
			l.checks.query = func(context.Context, vethQuery, vethNode) (vethAnswer, error) { return vethAnswer{}, foreign }
		},
		func(l *vethLab) {
			before := l.checks.selectBridge
			l.checks.selectBridge = func(ctx context.Context, s string, n guest.Network) (lxcprobe.SelectedBridge, error) {
				x, err := before(ctx, s, n)
				if l.bridges == 2 {
					err = foreign
				}
				return x, err
			}
		},
		func(l *vethLab) {
			before := l.checks.selectBridge
			l.checks.selectBridge = func(ctx context.Context, s string, n guest.Network) (lxcprobe.SelectedBridge, error) {
				x, err := before(ctx, s, n)
				x.Fingerprint[0]++
				return x, err
			}
		},
		func(l *vethLab) {
			before := l.checks.switchState
			l.checks.switchState = func(ctx context.Context, p AccessPin) (switchObservation, error) {
				x, err := before(ctx, p)
				if l.switches == 2 {
					x.Endpoint.Start++
				}
				return x, err
			}
		},
		func(l *vethLab) {
			before := l.checks.switchState
			l.checks.switchState = func(ctx context.Context, p AccessPin) (switchObservation, error) {
				x, err := before(ctx, p)
				x.State.Sequence++
				return x, err
			}
		},
		func(l *vethLab) {
			before := l.checks.member
			l.checks.member = func(ctx context.Context, m AccessMember, mtu int, local bool) ([32]byte, error) {
				x, err := before(ctx, m, mtu, local)
				if l.members == 4 {
					x[0]++
				}
				return x, err
			}
		},
	} {
		l := vethFixture(t)
		edit(l)
		l.reject(t, t.Context())
	}
	l := vethFixture(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	read := l.checks.generation
	l.checks.generation = func(ctx context.Context) (vethGeneration, error) {
		x, e := read(ctx)
		if l.generations == 4 {
			cancel()
		}
		return x, e
	}
	l.reject(t, ctx)
	if got, err := (nativeVethFiles{}).preflight(t.Context(), l.target, l.epoch); err != ErrActivationTopology || got != [32]byte{} {
		t.Fatal("missing independent owner accepted")
	}
}

func TestVethPinnedSysfsInertFixture(t *testing.T) {
	path := filepath.Join(t.TempDir(), "endpoint")
	e := labTarget(labIntent(t)).Link.vethEnds()[0]
	fields := map[string]string{"ifindex": "28", "iflink": "3", "mtu": "1500", "type": "1", "operstate": "down", "address": "02:01:03:05:07:09",
		"uevent": "INTERFACE=fr050403020109\nIFINDEX=28"}
	build := func() {
		check(t, os.Mkdir(path, 0700))
		for k, v := range fields {
			check(t, os.WriteFile(filepath.Join(path, k), []byte(v+"\n"), 0600))
		}
	}
	build()
	f, err := os.Open(path)
	check(t, err)
	defer f.Close()
	birth := vethHeld(f, os.ModeDir, 0)
	if !birth.same(path) || !e.inSysfs(f) || vethHeld(f, os.ModeDir, 0x62656572).valid() {
		t.Fatal("bad fixture or wrong fs magic accepted")
	}
	for k, v := range fields {
		file := filepath.Join(path, k)
		check(t, os.WriteFile(file, []byte(v+"0\n"), 0600))
		if e.inSysfs(f) {
			t.Fatal("drifted pinned field", k)
		}
		check(t, os.WriteFile(file, []byte(v+"\n"), 0600))
	}
	check(t, os.Rename(path, path+".old"))
	build()
	if birth.same(path) {
		t.Fatal("replacement with identical attributes accepted")
	}
	check(t, os.Rename(path+".old/ifindex", path+".old/real"))
	check(t, os.Symlink("real", path+".old/ifindex"))
	if e.inSysfs(f) {
		t.Fatal("followed substituted attribute or reacquired by name")
	}
}

func TestVethGuestInventory(t *testing.T) {
	stats := strings.Repeat(" 0", 16) + "\n"
	table := "Inter-| Receive | Transmit\n face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\n  lo:" + stats + " eth0:" + stats
	if !vethGuestInventory(table) {
		t.Fatal("exact pair rejected")
	}
	for _, s := range []string{table + "eth1:" + stats, strings.Replace(table, "eth0", "lo", 1), strings.TrimRight(table, "\n"),
		strings.Replace(table, "eth0", "eth1", 1), strings.Replace(table, " 0", " -1", 1), strings.Replace(table, " 0", " 18446744073709551616", 1)} {
		if vethGuestInventory(s) {
			t.Fatal("ambiguous native guest interfaces")
		}
	}
}

func TestVethNativeInitNotSameNamespaceChild(t *testing.T) {
	ok := "Name:\tinit\nNSpid:\t117\t1\nNoNewPrivs:\t1\n"
	if !vethInitStatus(ok, 117) {
		t.Fatal("native init rejected")
	}
	for _, bad := range []string{ok + ok, strings.Replace(ok, "117", "118", 1),
		strings.Replace(ok, "117\t1", "117\t2", 1), strings.Replace(ok, "117\t1", "117\t2\t1", 1),
		strings.TrimRight(ok, "\n"), strings.Replace(ok, "NoNewPrivs:\t1", "NoNewPrivs:\t0", 1),
		"NSpid:\t117\t1\n"} {
		if vethInitStatus(bad, 117) {
			t.Fatal("wrong or ambiguous init accepted")
		}
	}
}
