package ovscontain

import (
	"bytes"
	"encoding/binary"
	"math"
	"syscall"
)

// Linux 6.18 nf_tables / nfnetlink_hook UAPI. Netlink headers use native
// order; subsystem data (including signed priorities) is big-endian.
const (
	nfNetdev     = 5
	nft          = 10 << 8
	newTable     = nft + 0
	getTable     = nft + 1
	newChain     = nft + 3
	getChain     = nft + 4
	newGen       = nft + 15
	getGen       = nft + 16
	getHook      = 12 << 8
	batchBegin   = 16
	batchEnd     = 17
	request      = syscall.NLM_F_REQUEST
	exclusive    = request | syscall.NLM_F_CREATE | syscall.NLM_F_EXCL
	dump         = request | syscall.NLM_F_DUMP
	multi        = syscall.NLM_F_MULTI
	capped       = 0x100
	nested       = 1 << 15
	ownerPersist = 2 | 4 // NFT_TABLE_F_OWNER and NFT_TABLE_F_PERSIST; never DORMANT
	baseChain    = 1
	drop         = 0          // NF_DROP
	priority     = 0x80000000 // INT_MIN; also require no other hook in this direction
)

const (
	tabName   = 1
	tabFlags  = 2
	tabUse    = 3
	tabHandle = 4
	tabPad    = 5
	tabOwner  = 7

	chainTable  = 1
	chainHandle = 2
	chainName   = 3
	chainHook   = 4
	chainPolicy = 5
	chainUse    = 6
	chainType   = 7
	chainPad    = 9
	chainFlags  = 10

	hookNumber   = 1
	hookPriority = 2
	hookDevice   = 3
	hookDevices  = 4
	deviceName   = 1
)

var native = binary.NativeEndian
var be = binary.BigEndian

func attribute(id uint16, value []byte) []byte {
	n := 4 + len(value)
	buf := make([]byte, (n+3)&^3)
	native.PutUint16(buf, uint16(n))
	native.PutUint16(buf[2:], id)
	copy(buf[4:], value)
	return buf
}

func number(id uint16, n uint32) []byte { return attribute(id, be.AppendUint32(nil, n)) }
func name(id uint16, s string) []byte   { return attribute(id, []byte(s+"\x00")) }

func message(kind, flags uint16, seq uint32, family byte, fields ...[]byte) []byte {
	b := make([]byte, 20)
	native.PutUint16(b[4:], kind)
	native.PutUint16(b[6:], flags)
	native.PutUint32(b[8:], seq)
	b[16] = family
	if kind == batchBegin || kind == batchEnd {
		be.PutUint16(b[18:], nft>>8)
	}
	for _, field := range fields {
		b = append(b, field...)
	}
	native.PutUint32(b, uint32(len(b)))
	return b
}

func direction(h uint32) string {
	if h == 0 {
		return "from_guest"
	}
	return "to_guest"
}

// There is intentionally no accept, rule, update, delete, release, retry,
// or arbitrary action API. Only BATCH_END requests a positive ACK; Linux
// emits it after commit. The owner must hold both links down throughout.
func (p plan) create(seq, gen uint32) []byte {
	if seq == 0 || seq > math.MaxUint32-4 || gen == 0 || gen == math.MaxUint32 || !p.valid() {
		return nil
	}
	table := p.table()
	b := message(batchBegin, request, seq, 0, number(1, gen)) // NFNL_BATCH_GENID
	b = append(b, message(newTable, exclusive, seq+1, nfNetdev, name(tabName, table), number(tabFlags, ownerPersist))...)
	for h := range uint32(2) {
		hook := bytes.Join([][]byte{number(hookNumber, h), number(hookPriority, priority), name(hookDevice, p.device())}, nil)
		b = append(b, message(newChain, exclusive, seq+h+2, nfNetdev,
			name(chainTable, table), name(chainName, direction(h)), name(chainType, "filter"),
			attribute(nested|chainHook, hook), number(chainPolicy, drop))...)
	}
	return append(b, message(batchEnd, request|syscall.NLM_F_ACK, seq+4, 0)...)
}

// One whole netlink message per kernel response. A hook dump must provide
// exactly the expected data (if any) plus a successful NLMSG_DONE; no
// bundled, interrupted, truncated, stale or extra messages are accepted.
func envelope(b []byte, kind, flags uint16, seq, port uint32) bool {
	return len(b) >= 20 && len(b) <= 4096 && native.Uint32(b) == uint32(len(b)) &&
		native.Uint16(b[4:]) == kind && native.Uint16(b[6:]) == flags &&
		seq != 0 && native.Uint32(b[8:]) == seq && native.Uint32(b[12:]) == port
}

func committed(b []byte, seq, port uint32) bool {
	return len(b) == 36 && envelope(b, syscall.NLMSG_ERROR, capped, seq, port) && native.Uint32(b[16:]) == 0 &&
		bytes.Equal(b[20:], message(batchEnd, request|syscall.NLM_F_ACK, seq, 0)[:16])
}

type fields map[uint16][]byte

func parse(b []byte) fields {
	a := make(fields)
	for len(b) > 0 {
		if len(b) < 4 || len(a) >= 16 {
			return nil
		}
		size, id := int(native.Uint16(b)), native.Uint16(b[2:])
		end := (size + 3) &^ 3
		if size < 4 || end > len(b) || id&0x3fff == 0 {
			return nil
		}
		for _, x := range b[size:end] {
			if x != 0 {
				return nil
			}
		}
		if _, seen := a[id]; seen {
			return nil
		}
		a[id] = b[4:size]
		b = b[end:]
	}
	return a
}

func (a fields) exact(id uint16, v uint32) bool {
	b := a[id]
	return len(b) == 4 && be.Uint32(b) == v
}

func (a fields) handle(id, pad uint16) uint64 {
	if b, ok := a[pad]; ok {
		if len(b) != 0 {
			return 0
		}
		delete(a, pad)
	}
	if len(a[id]) != 8 {
		return 0
	}
	return be.Uint64(a[id])
}

func cString(b []byte, limit int) bool {
	return len(b) > 1 && len(b) <= limit && b[len(b)-1] == 0 && !bytes.Contains(b[:len(b)-1], []byte{0})
}

func generation(b []byte, seq, port uint32) uint32 {
	if !envelope(b, newGen, 0, seq, port) || b[16] != 0 || b[17] != 0 {
		return 0
	}
	a := parse(b[20:])
	if len(a) != 3 || len(a[1]) != 4 || len(a[2]) != 4 || !cString(a[3], 16) {
		return 0
	}
	n := be.Uint32(a[1])
	if be.Uint16(b[18:]) != uint16(n) {
		return 0
	}
	return n
}

func (p plan) objects(b []byte, seq, gen uint32, kind uint16) fields {
	if !envelope(b, kind, 0, seq, p.Port) || b[16] != nfNetdev || b[17] != 0 || be.Uint16(b[18:]) != uint16(gen) {
		return nil
	}
	return parse(b[20:])
}

func (p plan) checkTable(b []byte, seq, gen uint32) uint64 {
	return p.inspectTable(b, seq, gen, p.table(), 2)
}

// Shared read-only decoders. The original DROP guard still requires exactly
// its own table, two references, no rules and its original pair of hooks.
func (p plan) inspectTable(b []byte, seq, gen uint32, table string, refs uint32) uint64 {
	a := p.objects(b, seq, gen, newTable)
	h := a.handle(tabHandle, tabPad)
	if len(a) != 5 || string(a[tabName]) != table+"\x00" || !a.exact(tabUse, refs) ||
		!a.exact(tabFlags, ownerPersist) || !a.exact(tabOwner, p.Port) {
		return 0
	}
	return h
}

func (p plan) checkChain(b []byte, seq, gen, h uint32) uint64 {
	return p.inspectChain(b, seq, gen, h, p.table(), 0)
}

func (p plan) inspectChain(b []byte, seq, gen, h uint32, table string, refs uint32) uint64 {
	a := p.objects(b, seq, gen, newChain)
	id := a.handle(chainHandle, chainPad)
	// Kernel NFTA_CHAIN_HOOK and NFTA_HOOK_DEVS reply nests are noflag.
	// Require both canonical forms of the one exact device, not a prefix.
	hook := parse(a[chainHook])
	devices := parse(hook[hookDevices])
	want := p.device() + "\x00"
	if h > 1 || len(a) != 8 || string(a[chainTable]) != table+"\x00" || string(a[chainName]) != direction(h)+"\x00" ||
		string(a[chainType]) != "filter\x00" || !a.exact(chainFlags, baseChain) || !a.exact(chainPolicy, drop) ||
		!a.exact(chainUse, refs) || len(hook) != 4 || !hook.exact(hookNumber, h) || !hook.exact(hookPriority, priority) ||
		string(hook[hookDevice]) != want || len(devices) != 1 || string(devices[deviceName]) != want {
		return 0
	}
	return id
}

// Unlike GETCHAIN (requested device names), NFNL_SUBSYS_HOOK reads the
// actual ingress/egress hook list for the selected net_device. Kernel
// nfnl_hook_dump_one uses the outgoing skb port (0), not the request port.
// The sender sockaddr and terminal NLMSG_DONE are checked independently.
func (p plan) checkHook(b []byte, seq, h uint32) bool {
	return p.inspectHook(b, seq, h, p.table())
}

func (p plan) inspectHook(b []byte, seq, h uint32, table string) bool {
	if h > 1 || !envelope(b, getHook, multi, seq, 0) || b[16] != nfNetdev || b[17] != 0 || be.Uint16(b[18:]) != 0 {
		return false
	}
	a := parse(b[20:])
	for _, id := range []uint16{4, 5} { // Optional CONFIG_KALLSYMS labels do not confer authority.
		if s, ok := a[id]; ok {
			if !cString(s, 512) {
				return false
			}
			delete(a, id)
		}
	}
	// NFNLA_HOOK_CHAIN_INFO must identify NFNL_HOOK_TYPE_NFTABLES.
	info := parse(a[nested|6])
	desc := parse(info[nested|1])
	return len(a) == 3 && a.exact(1, h) && a.exact(2, priority) && len(info) == 2 && info.exact(2, 1) &&
		len(desc) == 3 && string(desc[1]) == table+"\x00" && bytes.Equal(desc[2], []byte{nfNetdev}) &&
		string(desc[3]) == direction(h)+"\x00"
}
