package ovscontain

import (
	"bytes"
	"encoding/hex"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"
)

// Evaluate the actual closed set of netdev instructions in memory against
// synthetic frames, not an equivalent "accept if tuple matches" predicate.
// This checks register boundaries, direction, byte order, challenge offsets
// and key composition. It does not emulate skb, clock or kernel expiry.
func probeEvaluate(t *testing.T, p probePlan, h uint32, index uint32, now time.Time, frame []byte, active bool) bool {
	t.Helper()
	var regs [64]byte
	reg := func(id uint32) []byte {
		if id >= 1 && id <= 4 {
			return regs[(id-1)*16:]
		}
		if id >= 8 && id <= 23 {
			return regs[(id-8)*4:]
		}
		t.Fatal("register out of range", id)
		return nil
	}
	for b := p.expressions(h, false); len(b) > 0; {
		n := int(native.Uint16(b))
		e := parse(b[4:n])
		b = b[n:]
		a := parse(e[2])
		u := func(id uint16) uint32 { return be.Uint32(a[id]) }
		switch string(e[1]) {
		case "meta\x00":
			switch u(2) {
			case 30:
				native.PutUint64(reg(u(1)), uint64(now.UnixNano()))
			case 4 + h:
				native.PutUint32(reg(u(1)), index)
			default:
				t.Fatal("unexpected meta key")
			}
		case "byteorder\x00":
			if u(3) != 1 || u(4) != 8 || u(5) != 8 {
				t.Fatal("bad byteorder")
			}
			be.PutUint64(reg(u(2)), native.Uint64(reg(u(1))))
		case "cmp\x00":
			lhs, rhs := be.Uint64(reg(u(1))), be.Uint64(parse(a[3])[1])
			if u(2) == 5 && lhs < rhs || u(2) == 2 && lhs >= rhs {
				return false
			}
		case "payload\x00":
			offset, count := u(3), u(4)
			if u(2) == 1 {
				offset += 14
			}
			if offset+count > uint32(len(frame)) {
				return false
			}
			dst := reg(u(1))
			clear(dst[:(count+3)&^3])
			copy(dst[:count], frame[offset:offset+count])
		case "lookup\x00":
			ks := p.keys(h)
			if string(a[1]) != probeSetName(h)+"\x00" || !active || !slices.Contains(ks[:], probeKey(reg(u(2)))) {
				return false
			}
		case "immediate\x00":
			return len(b) == 0 && u(1) == 0 && parse(parse(a[2])[2]).exact(1, 1)
		default:
			t.Fatal("unexpected expression")
		}
	}
	return false
}

func TestProbePacketScopes(t *testing.T) {
	p := probeExample()
	c, g, r, d := p.Client, p.Guest, p.Gateway, p.Target
	now := p.NotBefore.Add(time.Second)
	type packet struct {
		h            uint32
		src, dst     probePeer
		from, to     netip.Addr
		sport, dport uint16
	}
	for _, v := range []packet{
		{1, c, g, c.IP, d, p.ClientPort, p.TargetPort},
		{0, g, r, g.IP, d, p.ClientPort, p.TargetPort},
		{1, r, g, d, g.IP, p.TargetPort, p.ClientPort},
		{0, g, c, d, c.IP, p.TargetPort, p.ClientPort},
		{1, c, g, c.IP, g.IP, p.ClientDNSPort, 53},
		{0, g, r, g.IP, r.IP, p.GuestDNSPort, 53},
		{1, r, g, r.IP, g.IP, 53, p.GuestDNSPort},
		{0, g, c, g.IP, c.IP, 53, p.ClientDNSPort},
	} {
		body := p.Challenge[:]
		if v.sport == 53 || v.dport == 53 {
			body = make([]byte, 12, 64)
			body[5] = 1
			body = append(body, 32)
			body = append(body, hex.EncodeToString(p.Challenge[:16])...)
			body = append(body, 4, 't', 'e', 's', 't', 0, 0, 1, 0, 1)
		}
		frame := make([]byte, 42+len(body))
		src, _ := net.ParseMAC(v.src.MAC)
		dst, _ := net.ParseMAC(v.dst.MAC)
		copy(frame[:6], dst)
		copy(frame[6:12], src)
		frame[12], frame[14], frame[22], frame[23] = 8, 0x45, 64, 17
		be.PutUint16(frame[16:], uint16(len(frame)-14))
		copy(frame[26:30], v.from.AsSlice())
		copy(frame[30:34], v.to.AsSlice())
		be.PutUint16(frame[34:], v.sport)
		be.PutUint16(frame[36:], v.dport)
		be.PutUint16(frame[38:], uint16(len(frame)-34))
		copy(frame[42:], body)
		run := func(dir uint32, at time.Time, buf []byte, active bool) bool {
			return probeEvaluate(t, p, dir, uint32(p.Link.Index), at, buf, active)
		}
		if !run(v.h, now, frame, true) || !run(v.h, p.NotBefore, frame, true) || run(v.h, p.Expires, frame, true) ||
			run(v.h, p.NotBefore.Add(-1), frame, true) || run(v.h, now, frame, false) || run(1-v.h, now, frame, true) ||
			run(v.h, now, frame[:73], true) || probeEvaluate(t, p, v.h, uint32(p.Link.Index+1), now, frame, true) {
			t.Fatal("direction, time, membership or interface not enforced", v)
		}
		frame[20] = 0x40
		if !run(v.h, now, frame, true) {
			t.Fatal("DF should pass")
		}
		for _, offset := range []int{0, 6, 12, 13, 14, 20, 21, 23, 26, 30, 34, 36, 54, 55, 73} {
			other := bytes.Clone(frame)
			other[offset] ^= 1
			if run(v.h, now, other, true) {
				t.Fatal("unapproved bytes", offset)
			}
		}
	}
}
