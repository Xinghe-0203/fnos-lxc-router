package lxcnic

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
)

// Optional linker constant for the independently reviewed owner executable
// ONLY. Never read from the panel, a request, the peer, or a runtime file.
// The controlled build pins four consecutive 64-character lowercase hex
// values with no separators: SHA256 of the exact nativeTrust ASCII string,
// SHA256 of the installed worker image, SHA256 of the capture service image,
// and the separate Ed25519 capture public key. No private material.
//
// The digest ties the three installation pins to one specific, ordered
// four-authority build. It is not approval of a round. The caller still
// has to provision the original peer identity (including process birth)
// out of band and pass the preconnected, authenticated packet channel.
var nativeOwnerPins string

// bindOwnerProfile is all-or-nothing. An explicit host pin can narrow but
// never override a build pin. In particular an incomplete configured build
// may not silently fall back to the service's own configuration.
func bindOwnerProfile(raw, trust string, owner, peer CustodyPeer, h NativeOwnerHost) (NativeOwnerHost, error) {
	var fields [4][sha256.Size]byte
	const width = sha256.Size * 2
	pins := decodeNativePins(trust)
	if pins == (labPins{}) || len(raw) != width*len(fields) ||
		!owner.configured() || !peer.configured() || h.Capture != peer ||
		owner.Cred.Pid == peer.Cred.Pid || sameSwitchObject(owner.image(), peer.image()) {
		return NativeOwnerHost{}, ErrNoLabProvider
	}
	for i := range fields {
		value := raw[i*width : (i+1)*width]
		if _, err := hex.Decode(fields[i][:], []byte(value)); err != nil ||
			hex.EncodeToString(fields[i][:]) != value || fields[i] == [32]byte{} ||
			fields[i] == [32]byte{1} || slices.Contains(fields[:i], fields[i]) ||
			slices.Contains(pins[:], fields[i]) {
			return NativeOwnerHost{}, ErrNoLabProvider
		}
	}
	worker, capture, key := fields[1], fields[2], fields[3]
	if fields[0] != sha256.Sum256([]byte(trust)) || capture != peer.SHA256 ||
		capture == owner.SHA256 || worker == owner.SHA256 ||
		h.WorkerSHA256 != [32]byte{} && h.WorkerSHA256 != worker ||
		h.CaptureKey != [32]byte{} && h.CaptureKey != key {
		return NativeOwnerHost{}, ErrNoLabProvider
	}
	h.WorkerSHA256, h.CaptureKey = worker, key
	return h, nil
}
