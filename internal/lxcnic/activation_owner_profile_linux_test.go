package lxcnic

import (
	"crypto/sha256"
	"fmt"
	"strings"
	"syscall"
	"testing"
)

// The fixture uses only synthetic public pin bytes and process records. It
// never sets a global anchor, contacts a service, or supplies a signature.
func TestNativeLaunchOwnerProfile(t *testing.T) {
	sum := func(s string) [32]byte { return sha256.Sum256([]byte(s)) }
	actor := func(pid int32, image string) CustodyPeer {
		return CustodyPeer{Cred: syscall.Ucred{Pid: pid}, Born: 91, Device: 7,
			Inode: uint64(pid), Changed: syscall.Timespec{Sec: 100}, SHA256: sum(image)}
	}
	owner, peer := actor(12, "owner"), actor(19, "capture")
	trust := fmt.Sprintf("%x%x%x%x", sum("a"), sum("b"), sum("c"), sum("d"))
	key, worker := sum("capture key"), sum("worker")
	profile := func(w, c, k [32]byte) string { return fmt.Sprintf("%x%x%x%x", sum(trust), w, c, k) }
	good := profile(worker, peer.SHA256, key)
	host := NativeOwnerHost{Capture: peer, PeerIDs: [2]uint32{11, 22}}
	accepted := func(h NativeOwnerHost) NativeOwnerHost {
		t.Helper()
		got, err := bindOwnerProfile(good, trust, owner, peer, h)
		if err != nil || got.Capture != peer || got.WorkerSHA256 != worker || got.CaptureKey != key ||
			got.PeerIDs != host.PeerIDs || got.ready() {
			t.Fatal("wrong profile merge or installed trust in stock test", err)
		}
		return got
	}
	explicit := accepted(host)
	accepted(explicit)
	reject := func(raw, roots string, self, other CustodyPeer, h NativeOwnerHost) {
		t.Helper()
		got, err := bindOwnerProfile(raw, roots, self, other, h)
		if err != ErrNoLabProvider || got.Capture != (CustodyPeer{}) || got.WorkerSHA256 != [32]byte{} ||
			got.CaptureKey != [32]byte{} {
			t.Fatal("mismatch did not fail closed")
		}
	}
	for _, bad := range []string{"", good[:255], good + " ", strings.ToUpper(good),
		"g" + good[1:], trust, profile(worker, worker, key), profile(worker, peer.SHA256, sum("a")),
		profile(worker, peer.SHA256, [32]byte{}), profile(worker, peer.SHA256, [32]byte{1}),
		profile(worker, peer.SHA256, worker), profile(owner.SHA256, peer.SHA256, key),
		profile([32]byte{}, peer.SHA256, key), profile(worker, sum("different service"), key)} {
		reject(bad, trust, owner, peer, explicit)
	}
	for _, bad := range []string{"", trust[64:] + trust[:64], trust[:192] + trust[:64]} {
		reject(good, bad, owner, peer, explicit)
	}
	stale := peer
	stale.Born++
	reject(good, trust, owner, stale, explicit)
	reject(good, trust, owner, peer, NativeOwnerHost{})
	reject(good, trust, peer, peer, explicit)
	clone := owner
	clone.Inode = peer.Inode
	reject(good, trust, clone, peer, explicit)
	clone = owner
	clone.SHA256 = peer.SHA256
	reject(good, trust, clone, peer, explicit)
	bad := explicit
	bad.CaptureKey[1] ^= 1
	reject(good, trust, owner, peer, bad)
	bad = explicit
	bad.WorkerSHA256[1] ^= 1
	reject(good, trust, owner, peer, bad)
	if nativeOwnerPins != "" {
		t.Fatal("stock build must not enroll a host")
	}
}
