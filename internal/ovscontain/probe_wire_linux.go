package ovscontain

import (
	"bytes"
	"math"
	"syscall"
	"time"
)

// Only these three transactions can ever reach the pinned socket. No
// arbitrary byte, key, table, verdict, address, rule or TTL argument.
type probeOp uint8

const (
	probeGeneration probeOp = iota + 1
	probeHook
	probeTable
	probeChain
	probeSet
	probeRule
	probeMembers
	probeStage   // new table, empty timed sets, default DROP
	probeAdmit   // exactly the approved keys for at most three seconds
	probeRetract // exactly the same keys, never the default DROP policy
)

const (
	probeNewRule = nft + 6
	probeGetRule = nft + 7
	probeNewSet  = nft + 9
	probeGetSet  = nft + 10
	probeAdd     = nft + 12
	probeList    = nft + 13
	probeDelete  = nft + 14
	probeTTL     = 3 * time.Second
	probeTimeout = uint64(probeTTL / time.Millisecond)
)

type probeRequest struct {
	op          probeOp
	seq, gen, h uint32
}

func (r probeRequest) end() uint32 {
	switch r.op {
	case probeStage:
		return r.seq + 8
	case probeAdmit, probeRetract:
		return r.seq + 3
	}
	return r.seq
}

func probeSetName(h uint32) string { return "permit_" + direction(h) }

func probeNest(write bool, id uint16, children ...[]byte) []byte {
	// Linux nft dump paths use nla_nest_start_noflag. On input mark
	// nested attributes explicitly, including each list element.
	if write {
		id |= nested
	}
	return attribute(id, bytes.Join(children, nil))
}

func (p probePlan) expressions(h uint32, write bool) []byte {
	var list []byte
	expr := func(label string, fields ...[]byte) {
		list = append(list, probeNest(write, 1, name(1, label), probeNest(write, 2, fields...))...)
	}
	// Per-packet absolute UTC bounds are independent of the set keys'
	// jiffies-based relative timeout. This closes the late-send window
	// on scheduling stalls and prevents a wall-clock rewind alone from
	// making an expired key usable again.
	expr("meta", number(2, 30), number(1, 1)) // NFT_META_TIME_NS -> NFT_REG_1
	expr("byteorder", number(1, 1), number(2, 2), number(3, 1), number(4, 8), number(5, 8))
	compare := func(op uint32, t time.Time) {
		expr("cmp", number(1, 2), number(2, op), probeNest(write, 3, attribute(1, be.AppendUint64(nil, uint64(t.UnixNano())))))
	}
	compare(5, p.NotBefore) // GTE
	compare(2, p.Expires)   // LT

	// Register locations below use canonical dump identifiers: aligned
	// 16-byte starts use NFT_REG_1, NFT_REG_2, ...; others use REG32.
	payload := func(reg, base, offset, size uint32) {
		expr("payload", number(1, reg), number(2, base), number(3, offset), number(4, size))
	}
	payload(1, 0, 0, 14)                        // byte 0: Ethernet addresses and EtherType
	payload(2, 1, 0, 1)                         // 16: IP version + IHL
	payload(13, 1, 6, 2)                        // 20: no fragments, optionally DF
	payload(14, 1, 9, 1)                        // 24: UDP
	payload(15, 1, 12, 12)                      // 28: IPs and UDP ports
	payload(18, 1, 40, 20)                      // 40: challenge bytes / DNS question
	expr("meta", number(2, 4+h), number(1, 23)) // 60: native IIF/OIF index
	expr("lookup", name(1, probeSetName(h)), number(2, 1), number(5, 0))
	// Lookup miss or unavailable bytes break the sole rule; base policy
	// remains DROP. There is no queue, wildcard, jump, log or fallback.
	expr("immediate", number(1, 0), probeNest(write, 2, probeNest(write, 2, number(1, 1))))
	return list
}

func (p probePlan) writeBatch(r probeRequest) []byte {
	if r.gen == 0 || r.gen == math.MaxUint32 || r.h != 0 || r.end() <= r.seq {
		return nil
	}
	table := p.table()
	b := message(batchBegin, request, r.seq, 0, number(1, r.gen))
	add := func(typ, flags uint16, fields ...[]byte) {
		r.seq++
		b = append(b, message(typ, flags, r.seq, nfNetdev, fields...)...)
	}
	switch r.op {
	case probeStage:
		add(newTable, exclusive, name(tabName, table), number(tabFlags, ownerPersist))
		for h := range uint32(2) {
			add(newChain, exclusive, name(chainTable, table), name(chainName, direction(h)), name(chainType, "filter"),
				probeNest(true, chainHook, number(hookNumber, h), number(hookPriority, priority), name(hookDevice, p.Link.device())), number(chainPolicy, drop))
			add(probeNewSet, exclusive, name(1, table), name(2, probeSetName(h)), number(3, 0x10), number(4, 0), number(5, 64),
				probeNest(true, 9, number(1, probeCount)), number(10, h+1), attribute(11, be.AppendUint64(nil, probeTimeout)))
			add(probeNewRule, exclusive|syscall.NLM_F_APPEND, name(1, table), name(2, direction(h)), probeNest(true, 4, p.expressions(h, true)))
		}
	case probeAdmit, probeRetract:
		for h := range uint32(2) {
			var elems []byte
			for _, key := range p.keys(h) {
				elems = append(elems, probeNest(true, 1, probeNest(true, 1, attribute(1, key[:])))...)
			}
			kind, flags := uint16(probeDelete), uint16(request)
			if r.op == probeAdmit {
				kind, flags = probeAdd, exclusive
			}
			add(kind, flags, name(1, table), name(2, probeSetName(h)), probeNest(true, 3, elems))
		}
	default:
		return nil
	}
	return append(b, message(batchEnd, request|syscall.NLM_F_ACK, r.seq+1, 0)...)
}

func (p probePlan) encode(r probeRequest) []byte {
	if !p.valid() || r.seq == 0 || r.h > 1 {
		return nil
	}
	if r.op >= probeStage {
		return p.writeBatch(r)
	}
	if r.gen != 0 {
		return nil
	}
	switch r.op {
	case probeGeneration:
		if r.h == 0 {
			return message(getGen, request, r.seq, 0)
		}
	case probeHook:
		return message(getHook, dump, r.seq, nfNetdev, number(hookNumber, r.h), name(hookDevice, p.Link.device()))
	case probeTable:
		if r.h == 0 {
			return message(getTable, request, r.seq, nfNetdev, name(tabName, p.table()))
		}
	case probeChain:
		return message(getChain, request, r.seq, nfNetdev, name(chainTable, p.table()), name(chainName, direction(r.h)))
	case probeSet:
		return message(probeGetSet, request, r.seq, nfNetdev, name(1, p.table()), name(2, probeSetName(r.h)))
	case probeRule:
		return message(probeGetRule, dump, r.seq, nfNetdev, name(1, p.table()), name(2, direction(r.h)))
	case probeMembers:
		return message(probeList, dump, r.seq, nfNetdev, name(1, p.table()), name(2, probeSetName(r.h)))
	}
	return nil
}
