package ovscontain

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/netip"
	"slices"
	"time"
)

// A new, explicitly isolated experiment, not a transition of guard or its
// DROP-only table. All pins and both public keys must predate admission. No
// data here is inherited from a panel, a caller's network config or a packet.
type probePeer struct {
	IP  netip.Addr
	MAC string
}

type probePlan struct {
	Link                                                            plan
	Master, PeerDevice, Ledger                                      node
	MasterIndex                                                     int
	Withdrawn, Profile, Topology, Challenge, OwnerBinding           [32]byte
	Previous                                                        [16]byte
	Client, Guest, Gateway                                          probePeer
	Target, Management                                              netip.Addr
	AccessVLAN, ClientDNSPort, GuestDNSPort, ClientPort, TargetPort uint16
	PrefixBits                                                      int
	NotBefore, Expires                                              time.Time
}

// Two independently pre-pinned authorities approve the exact same typed
// experiment, each in its own signature domain. The custodian does not sign.
type probeGrant struct {
	Plan       probePlan
	Signatures [2][ed25519.SignatureSize]byte
}

type probeKeys [2][ed25519.PublicKeySize]byte

func (p probePlan) valid() bool {
	link := p.Link
	if !link.valid() || [6]byte(p.Previous[:6]) == [6]byte{} || [6]byte(link.Attempt[:6]) == [6]byte{} ||
		[6]byte(p.Previous[:6]) == [6]byte(link.Attempt[:6]) || p.AccessVLAN == 0 || p.AccessVLAN > 4094 ||
		p.MasterIndex <= 1 || p.MasterIndex > 1<<31-1 ||
		slices.Contains([]int{link.Index, link.LocalBridge, link.Uplink}, p.MasterIndex) ||
		p.PrefixBits < 24 || p.PrefixBits > 29 ||
		p.NotBefore != p.NotBefore.UTC() || p.Expires != p.Expires.UTC() || p.NotBefore.Year() < 1970 || p.Expires.Year() > 2200 ||
		p.Expires.Sub(p.NotBefore) < 10*time.Second || p.Expires.Sub(p.NotBefore) > time.Minute ||
		link.Until.Sub(p.Expires) < 3*time.Second || link.Until.Sub(p.NotBefore) > 2*time.Minute {
		return false
	}
	nodes := []node{link.Namespace, link.Device, link.Socket, p.Master, p.PeerDevice, p.Ledger}
	for i, n := range nodes {
		if n.Device == 0 || n.Inode == 0 || slices.Contains(nodes[:i], n) {
			return false
		}
	}
	digests := [][32]byte{link.Epoch, link.Generation, link.Baseline, link.Fence, p.Withdrawn, p.Profile, p.Topology, p.Challenge, p.OwnerBinding}
	for i, d := range digests {
		if d == [32]byte{} || slices.Contains(digests[:i], d) {
			return false
		}
	}
	// Neither discriminator may be the empty/default fixture. Fresh random
	// generation and reservation across attempts remain the issuer's duty.
	if [9]byte(p.Challenge[:9]) == [9]byte{} && p.Challenge[9]>>4 == 0 || [20]byte(p.Challenge[12:]) == [20]byte{} {
		return false
	}
	ports := []uint16{p.ClientPort, p.TargetPort, p.ClientDNSPort, p.GuestDNSPort}
	for i, v := range ports {
		if v < 49152 || slices.Contains(ports[:i], v) {
			return false
		}
	}
	ips := []netip.Addr{p.Client.IP, p.Guest.IP, p.Gateway.IP, p.Target, p.Management}
	for i, ip := range ips {
		if !ip.Is4() || !ip.IsPrivate() || slices.Contains(ips[:i], ip) || ip.As4()[3] == 0 || ip.As4()[3] == 255 {
			return false
		}
	}
	lan := netip.PrefixFrom(p.Guest.IP, p.PrefixBits)
	for _, ip := range ips[:3] {
		host := ip.As4()[3] & (255 >> uint(p.PrefixBits-24))
		if !lan.Contains(ip) || host == 0 || host == 255>>uint(p.PrefixBits-24) {
			return false
		}
	}
	// No neighboring slice of the /24 may double as a target or
	// management segment, even for a narrower positive guest prefix.
	local := netip.PrefixFrom(p.Guest.IP, 24)
	if local.Contains(p.Target) || local.Contains(p.Management) || netip.PrefixFrom(p.Target, 24).Contains(p.Management) {
		return false
	}
	macs := []string{link.MAC, p.Guest.MAC, p.Client.MAC, p.Gateway.MAC}
	for i, m := range macs {
		hw, err := net.ParseMAC(m)
		if err != nil || len(hw) != 6 || hw.String() != m || hw[0]&1 != 0 || [6]byte(hw) == [6]byte{} ||
			slices.Contains(macs[:i], m) || i == 1 && hw[0]&2 == 0 {
			return false
		}
	}
	return true
}

func (p probePlan) digest() [32]byte {
	b, err := json.Marshal(p)
	if err != nil {
		return [32]byte{}
	}
	return sha256.Sum256(append([]byte("fnos-isolated-udp/v1\x00"), b...))
}

func (p probePlan) table() string {
	d := p.digest()
	return "fnr_probe_" + hex.EncodeToString(d[:])
}

func (p probePlan) input(keys probeKeys, role byte) [32]byte {
	d := p.digest()
	b := append([]byte("fnos-positive-grant/v1\x00"), role)
	b = append(b, keys[0][:]...)
	b = append(b, keys[1][:]...)
	return sha256.Sum256(append(b, d[:]...))
}

func (g probeGrant) valid(keys probeKeys) bool {
	if !g.Plan.valid() || keys[0] == keys[1] || keys[0] == [32]byte{} || keys[1] == [32]byte{} {
		return false
	}
	for i, k := range keys {
		d := g.Plan.input(keys, byte(i+1))
		if !ed25519.Verify(k[:], d[:], g.Signatures[i][:]) {
			return false
		}
	}
	return true
}

// nftables' 16 x 32-bit data registers. All bytes are initialized and
// compared, including the padding after short payload loads. The host-side
// veth sees guest TX on ingress (0) and guest RX on egress (1).
type probeKey [64]byte

const probeCount = 8 // four directed flows, allowing only fragment field 0 or DF

func (p probePlan) keys(h uint32) [probeCount]probeKey {
	var keys [probeCount]probeKey
	if h > 1 || !p.valid() {
		return keys
	}
	type leg struct {
		src, dst     string
		from, to     netip.Addr
		sport, dport uint16
		dns          bool
	}
	g, c, r := p.Guest, p.Client, p.Gateway
	// The one-arm guest SNATs just the echo, retaining the fixed source
	// port; the only permitted upstream resolver is the isolated gateway.
	flows := [4]leg{
		{g.MAC, r.MAC, g.IP, p.Target, p.ClientPort, p.TargetPort, false},
		{g.MAC, c.MAC, p.Target, c.IP, p.TargetPort, p.ClientPort, false},
		{g.MAC, r.MAC, g.IP, r.IP, p.GuestDNSPort, 53, true},
		{g.MAC, c.MAC, g.IP, c.IP, 53, p.ClientDNSPort, true},
	}
	for i, f := range flows {
		if h == 1 {
			f.src, f.dst = f.dst, f.src
			f.from, f.to = f.to, f.from
			f.sport, f.dport = f.dport, f.sport
		}
		var k probeKey
		dst, _ := net.ParseMAC(f.dst)
		src, _ := net.ParseMAC(f.src)
		copy(k[:6], dst)
		copy(k[6:12], src)
		k[12], k[13] = 8, 0     // untagged IPv4 only
		k[16], k[24] = 0x45, 17 // no options, UDP
		copy(k[28:32], f.from.AsSlice())
		copy(k[32:36], f.to.AsSlice())
		be.PutUint16(k[36:], f.sport)
		be.PutUint16(k[38:], f.dport)
		// Bytes 12..31 of the UDP payload. For DNS the question begins
		// after the 12-byte header: lower-case hex(challenge[:16]).test.
		// This is a discriminator, NOT an authenticated packet witness.
		if f.dns {
			k[40] = 32
			copy(k[41:60], hex.EncodeToString(p.Challenge[:16]))
		} else {
			copy(k[40:60], p.Challenge[12:])
		}
		native.PutUint32(k[60:], uint32(p.Link.Index))
		keys[2*i] = k
		k[20] = 0x40
		keys[2*i+1] = k
	}
	return keys
}
