package lxcnic

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"math"
	"net"
	"testing"
)

func samplePatch() patchCut {
	return patchCut{Enrollment: patchEnrollment{Schema: patchSchema, Boot: rowID(10), Database: rowID(1), Sequence: 41, Local: [2]patchLocal{
		{rowID(2), rowID(3), rowID(4), 7, "02:11:22:33:44:55"},
		{rowID(5), rowID(6), rowID(7), 12, "02:11:22:33:44:66"}}}, Nonce: [16]byte{4, 13, 7, 8, 2, 9}}
}

func TestIsolatedPatchEnrollment(t *testing.T) {
	e := samplePatch().Enrollment
	encode := func(e patchEnrollment) []byte { b, err := json.Marshal(e); check(t, err); return append(b, '\n') }
	boot := sha256.Sum256([]byte(e.Boot + "\n"))
	raw := encode(e)
	if got, err := patchEnrolled(raw, boot); err != nil || got != e {
		t.Fatal("rejected canonical record")
	}
	for _, edit := range []func(*patchEnrollment){
		func(e *patchEnrollment) { e.Schema = "foreign" },
		func(e *patchEnrollment) { e.Boot = rowID(18) },
		func(e *patchEnrollment) { e.Database = e.Boot },
		func(e *patchEnrollment) { e.Sequence = 0 },
		func(e *patchEnrollment) { e.Sequence = math.MaxInt64 - 1 },
		func(e *patchEnrollment) { e.Local[0].MAC = "00:11:22:33:44:55" },
		func(e *patchEnrollment) { e.Local[0].MAC = "03:11:22:33:44:55" },
		func(e *patchEnrollment) { e.Local[0].MAC = e.Local[1].MAC },
		func(e *patchEnrollment) { e.Local[0].Bridge = e.Local[1].Port },
		func(e *patchEnrollment) { e.Local[0].Interface = "br-lan" },
		func(e *patchEnrollment) { e.Local[0].Index = 1 },
		func(e *patchEnrollment) { e.Local[0].Index = e.Local[1].Index },
	} {
		bad := e
		edit(&bad)
		if _, err := patchEnrolled(encode(bad), boot); err == nil {
			t.Fatal("accepted invalid enrollment")
		}
	}
	for _, bad := range [][]byte{raw[:len(raw)-1], append([]byte(" "), raw...), bytes.Replace(raw, []byte("{"), []byte(`{"Sequence":41,`), 1),
		bytes.Replace(raw, []byte("{"), []byte(`{"bridge":"eth0",`), 1), append(raw, raw...)} {
		if _, err := patchEnrolled(bad, boot); err == nil {
			t.Fatal("noncanonical enrollment")
		}
	}
}

func TestIsolatedPatchRejectsLiveOrNumberedLink(t *testing.T) {
	member := samplePatch().Enrollment.Local[0]
	mac, err := net.ParseMAC(member.MAC)
	check(t, err)
	down := net.Interface{Index: member.Index, Name: patchBridge(0), HardwareAddr: mac, Flags: net.FlagBroadcast}
	if !member.matches("fnr-lab-a", &down, nil) {
		t.Fatal("rejected detached local")
	}
	for _, flag := range []net.Flags{net.FlagUp, net.FlagRunning, net.FlagLoopback, net.FlagPointToPoint} {
		bad := down
		bad.Flags |= flag
		if member.matches("fnr-lab-a", &bad, nil) {
			t.Fatal("accepted active link")
		}
	}
	if member.matches("fnr-lab-a", &down, []net.Addr{&net.IPAddr{IP: net.IPv6loopback}}) || member.matches("br-lan", &down, nil) {
		t.Fatal("accepted external link")
	}
}

func TestIsolatedPatchRejectsWriteOnLoss(t *testing.T) {
	p := samplePatch()
	s := patchState{Current: 41, Applied: true}
	for i := range 7 {
		s.Versions[i] = rowID(100 + i)
	}
	for _, mode := range []string{"unbound", "changed-peer", "during-read", "revoked", "short", "no-nonce"} {
		t.Run(mode, func(t *testing.T) {
			writes, checks, dials := 0, 0, 0
			open := func(context.Context) (net.Conn, func() (switchEndpoint, error), error) {
				dials++
				st := &selectStream{t: t, short: mode == "short", respond: func(b []byte) []byte {
					writes++
					tx, err := p.mutation(s)
					check(t, err)
					if !bytes.Equal(b, tx.request) {
						t.Fatal("unexpected payload")
					}
					return []byte("{}")
				}}
				return st, func() (switchEndpoint, error) {
					ep := sampleEndpoint()
					if mode == "changed-peer" || mode == "during-read" && writes > 0 {
						ep.Start++
					}
					return ep, nil
				}, nil
			}
			channel := patchChannel{open, func(ctx context.Context) bool { checks++; return mode != "revoked" || checks < 2 }}
			ep := sampleEndpoint()
			if mode == "unbound" {
				ep = switchEndpoint{}
			}
			q := p
			if mode == "no-nonce" {
				q.Nonce = [16]byte{}
			}
			if _, _, err := channel.exchange(t.Context(), q, ep, "", &s); err == nil {
				t.Fatal("unsafe exchange")
			}
			expect := 0
			if mode == "short" || mode == "during-read" {
				expect = 1
			}
			if writes != expect || dials > 1 {
				t.Fatalf("wrote %d times on %d connections", writes, dials)
			}
		})
	}
}
