package ovscontain

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"sync"
	"testing"
	"time"
)

// The nil transport and unconnected handles in these tests cannot reach
// a peer. Only in-memory signatures and the descriptor gate are exercised.
func TestProbeWitnessDomainAndPhase(t *testing.T) {
	pub, secret, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(secret)
	key := [32]byte(pub)
	binding, nonce, cut := [32]byte{1}, [32]byte{2}, [32]byte{3}
	rehearsal := measureAsk(binding, nonce, cut)
	for phase := probeConfirmDetached; phase <= probeOwnerWithdrawn; phase++ {
		q := newProbeQuestion(phase, binding, nonce, cut)
		sig := ed25519.Sign(secret, q[:])
		if !q.verified(key, sig) || q.verified(key, sig[:63]) || q.verified(key, append(sig, 0)) ||
			q.verified(key, ed25519.Sign(secret, append(rehearsal[:], phase))) {
			t.Fatal("signature domain", phase)
		}
		for _, i := range []int{0, 8, 9, 41, 73, 104} {
			wrong := q
			wrong[i] ^= 1
			if wrong.verified(key, sig) || i == 0 && wrong.verified(key, ed25519.Sign(secret, wrong[:])) {
				t.Fatal("accepted changed question")
			}
		}
	}
	for _, q := range []probeQuestion{
		newProbeQuestion(1, binding, nonce, cut), newProbeQuestion(probeConfirmLinked, nonce, nonce, cut),
		newProbeQuestion(probeConfirmDetached, binding, nonce, [32]byte{}),
	} {
		if q != (probeQuestion{}) || q.verified(key, ed25519.Sign(secret, q[:])) {
			t.Fatal("empty or foreign question")
		}
	}
	l := probeLane{owner: true}
	if l.confirm(t.Context(), probeConfirmLinked, cut) || l.confirm(t.Context(), probeOwnerLinked, cut) || !l.failed {
		t.Fatal("invalid lane")
	}
}

func TestProbeDistinctMeasurements(t *testing.T) {
	p := probeExample()
	_, a := measureFixture()
	p.Link.Baseline = a.digest()
	p.Master = a.Master.ID
	p.PeerDevice = a.Peer.ID
	p.Guest.MAC = a.Peer.MAC
	a.ProbeIPv4 = p.Guest.IP.As4()
	a.ProbePrefix = uint8(p.PrefixBits)
	witness := func(n byte) measurementWitness {
		w := measurementWitness{policy: [32]byte{123}, roles: [4][32]byte{{21}, {22}, {23}, {24}}, public: [32]byte{n}, socket: node{34, uint64(n)}, conn: &net.UnixConn{}}
		w.peer.Cred.Pid = int32(700 + uint64(n))
		w.peer.Born = 2
		w.peer.Device = 22
		w.peer.Inode = uint64(n)
		w.peer.Changed.Sec = 1
		w.peer.SHA256 = [32]byte{45, n}
		return w
	}
	v, o := witness(80), witness(81)
	p.Link.Fence = v.fence()
	p.OwnerBinding = o.fence()
	if !p.channels(a, v, o) {
		t.Fatal("expected dual independent synthetic identities")
	}
	for i := 0; i < 14; i++ {
		q, b, u := p, a, o
		switch i {
		case 0:
			b.ProbeIPv4 = [4]byte{}
		case 1:
			b.ProbeIPv4 = p.Client.IP.As4()
		case 2:
			b.ProbePrefix++
		case 3:
			q.Guest.MAC = "02:00:00:00:00:77"
		case 4:
			q.Master.Inode++
		case 5:
			u.public = v.public
		case 6:
			u.peer.Cred.Pid = v.peer.Cred.Pid
		case 7:
			u.peer.SHA256 = v.peer.SHA256
		case 8:
			u.conn = v.conn
		case 9:
			u.socket = v.socket
		case 10:
			u.roles[3][1]++
		case 11:
			u.socket = a.Management.ID
		case 12:
			q.Ledger = a.Resolver
		case 13:
			u.socket = a.GuestNS
		}
		q.OwnerBinding = u.fence()
		if q.channels(b, v, u) {
			t.Fatal("overlapping role or wrong measurement", i)
		}
	}
	bad := measurementPins{anchor: a}
	got, err := bad.runIsolatedProbe(t.Context(), probeGrant{Plan: p}, custodyLedger{}, measurementWitness{}, measurementWitness{})
	if err != errProbePending || got != (probeResult{}) {
		t.Fatal("incomplete native inputs")
	}
}

func TestProbeConcurrentReplay(t *testing.T) {
	m := probeFixture(t)
	var wg sync.WaitGroup
	var ok [4]bool
	// Immediately stop after ledger access. No other shared model state
	// changes while the four admissions contend on one authoritative nonce.
	for i := range ok {
		wg.Add(1)
		go func() {
			defer wg.Done()
			call, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			got, err := runProbe(call, m.g, m.a, func(context.Context, probePlan, bool, probeRequest) [][]byte {
				ok[i] = true
				return nil
			})
			if err != errProbePending || got != (probeResult{}) {
				t.Error("unexpected admission")
			}
		}()
	}
	wg.Wait()
	n := 0
	for _, v := range ok {
		if v {
			n++
		}
	}
	if n != 1 {
		t.Fatal("expected exactly one ledger consumer", n)
	}
}
