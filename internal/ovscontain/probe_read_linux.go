package ovscontain

import (
	"bytes"
	"slices"
	"syscall"
)

// Handles are from a committed, closed pre-arm. No replacement of a table,
// chain, set or rule (even with identical names or content) is acceptable.
type probeObjects struct {
	Table               uint64
	Chains, Sets, Rules [2]uint64
}

func (o probeObjects) valid() bool {
	if o.Table == 0 {
		return false
	}
	v := []uint64{o.Chains[0], o.Chains[1], o.Sets[0], o.Sets[1], o.Rules[0], o.Rules[1]}
	for i, n := range v {
		if n == 0 || slices.Contains(v[:i], n) {
			return false
		}
	}
	return true
}

func (p probePlan) checkSet(b []byte, r probeRequest, gen uint32, active bool) uint64 {
	a := p.Link.objects(b, r.seq, gen, probeNewSet)
	set := a.handle(16, 14)
	// Newer kernels also report two informational attributes. Never use
	// an advertised count instead of checking all actual elements.
	if label, ok := a[19]; ok {
		count := uint32(0)
		if active {
			count = probeCount
		}
		if !cString(label, 40) || !a.exact(20, count) {
			return 0
		}
		delete(a, 19)
		delete(a, 20)
	}
	desc := parse(a[9])
	if len(a) != 8 || string(a[1]) != p.table()+"\x00" || string(a[2]) != probeSetName(r.h)+"\x00" ||
		!a.exact(3, 0x10) || !a.exact(4, 0) || !a.exact(5, 64) || len(desc) != 1 || !desc.exact(1, probeCount) ||
		len(a[11]) != 8 || be.Uint64(a[11]) != probeTimeout {
		return 0
	}
	return set
}

func (p probePlan) dumpData(b []byte, r probeRequest, gen uint32, kind, flags uint16) fields {
	if !envelope(b, kind, flags, r.seq, p.Link.Port) || b[16] != nfNetdev || b[17] != 0 || be.Uint16(b[18:]) != uint16(gen) {
		return nil
	}
	return parse(b[20:])
}

func (p probePlan) checkRule(b []byte, r probeRequest, gen uint32) uint64 {
	a := p.dumpData(b, r, gen, probeNewRule, multi|syscall.NLM_F_APPEND)
	rule := a.handle(3, 8)
	if len(a) != 4 || string(a[1]) != p.table()+"\x00" || string(a[2]) != direction(r.h)+"\x00" ||
		!bytes.Equal(a[4], p.expressions(r.h, false)) {
		return 0
	}
	return rule
}

// A member is exactly { key, expires }. The TTL comes from the set. A
// timeout override, catch-all, zero expiry, unknown extension or duplicate
// causes refusal, even for a correctly sized set.
func (p probePlan) checkMembers(parts [][]byte, r probeRequest, gen uint32, active bool) bool {
	if len(parts) > 2 {
		return false
	}
	keys := p.keys(r.h)
	var seen [probeCount]bool
	n := 0
	for i, b := range parts {
		a := p.dumpData(b, r, gen, probeAdd, multi)
		raw, ok := a[3]
		if !ok || len(a) != 3 || string(a[1]) != p.table()+"\x00" || string(a[2]) != probeSetName(r.h)+"\x00" ||
			(i > 0 && (n == 0 || len(raw) != 0)) {
			return false
		}
		// Linux can include a final empty set frame before DONE.
		for len(raw) > 0 {
			if !active || n >= probeCount || len(raw) < 4 || native.Uint16(raw[2:]) != 1 {
				return false
			}
			size := int(native.Uint16(raw))
			if size < 4 || size > len(raw) || size%4 != 0 {
				return false
			}
			elem := parse(raw[4:size])
			raw = raw[size:]
			if pad, exists := elem[8]; exists {
				if len(pad) != 0 {
					return false
				}
				delete(elem, 8)
			}
			key := parse(elem[1])
			if len(elem) != 2 || len(key) != 1 || len(key[1]) != 64 || len(elem[5]) != 8 {
				return false
			}
			left := be.Uint64(elem[5])
			idx := slices.Index(keys[:], probeKey(key[1]))
			if left == 0 || left > probeTimeout || idx < 0 || seen[idx] {
				return false
			}
			n++
			seen[idx] = true
		}
	}
	return active && n == probeCount || !active && n == 0
}

func (p probePlan) done(b []byte, seq uint32) bool {
	return len(b) == 20 && envelope(b, syscall.NLMSG_DONE, multi, seq, p.Link.Port) && native.Uint32(b[16:]) == 0
}

// Bounded datagram decoder. No partial, unaligned, interleaved or trailing
// data, including a bundled message after NLMSG_DONE.
func probeFrames(dst [][]byte, b []byte, seq uint32) ([][]byte, bool) {
	if len(b) == 0 || len(b) > 12288 {
		return nil, false
	}
	for len(b) != 0 {
		if len(b) < 20 || len(dst) >= 3 || native.Uint32(b[8:]) != seq {
			return nil, false
		}
		n := int(native.Uint32(b))
		if n < 20 || n > 4096 || n%4 != 0 || n > len(b) {
			return nil, false
		}
		if native.Uint16(b[4:]) == syscall.NLMSG_DONE && n != len(b) {
			return nil, false
		}
		dst = append(dst, b[:n:n])
		b = b[n:]
	}
	return dst, true
}
