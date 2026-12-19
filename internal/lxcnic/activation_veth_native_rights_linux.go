package lxcnic

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"os"
	"slices"
	"syscall"
)

// This receive path is restricted to the dedicated birth channel. Neither
// OVS worker nor the ordinary CustodyLink challenge accepts SCM_RIGHTS.
const birthProofSize = 4*8 + ed25519.SignatureSize

func birthControlSize() int {
	return syscall.CmsgSpace(syscall.SizeofUcred) + syscall.CmsgSpace(2*4)
}

// Consume only the kernel ancillary buffer from ReadMsgUnix (which sets
// MSG_CMSG_CLOEXEC on Linux). Even a rejected/truncated datagram can have
// installed descriptors: gather and close those before returning an error.
func birthRights(oob []byte, flags int, want syscall.Ucred) ([2]*os.File, bool) {
	const scmPIDFD = 4 // Linux include/linux/socket.h
	messages, err := syscall.ParseSocketControlMessage(oob)
	valid := err == nil && len(oob) == birthControlSize() && len(messages) == 2 &&
		flags&^syscall.MSG_CMSG_CLOEXEC == 0 && want.Pid > 1 && want.Uid == 0 && want.Gid == 0
	var rights []int
	for i, msg := range messages {
		if msg.Header.Level != syscall.SOL_SOCKET {
			valid = false
			continue
		}
		switch msg.Header.Type {
		case syscall.SCM_CREDENTIALS:
			if i != 0 || len(msg.Data) != syscall.SizeofUcred {
				valid = false
				continue
			}
			cred, err := syscall.ParseUnixCredentials(&msg)
			valid = valid && err == nil && cred != nil && *cred == want
		case syscall.SCM_RIGHTS, scmPIDFD:
			valid = valid && i == 1 && msg.Header.Type == syscall.SCM_RIGHTS && len(msg.Data) == 8
			for data := msg.Data; len(data) >= 4; data = data[4:] {
				fd := int(int32(binary.NativeEndian.Uint32(data)))
				if fd < 0 || slices.Contains(rights, fd) {
					valid = false
					continue
				}
				rights = append(rights, fd)
			}
		default:
			valid = false
		}
	}
	for _, fd := range rights {
		fl, _, e := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_GETFD, 0)
		valid = valid && fd > 2 && e == 0 && fl&syscall.FD_CLOEXEC != 0
	}
	if !valid || len(rights) != 2 {
		for _, fd := range rights {
			_ = syscall.Close(fd)
		}
		return [2]*os.File{}, false
	}
	return [2]*os.File{os.NewFile(uintptr(rights[0]), "birth-host"), os.NewFile(uintptr(rights[1]), "birth-guest")}, true
}

// The source signs independently captured (st_dev, st_ino) pairs in
// host/guest order. The owner then compares both descriptors against these
// exact identities, their sysfs backing and all planned interface leaves.
func (s *nativeBirthSession) verifyOffer(q, proof []byte, devices [2]*os.File) (vethBirthOffer, bool) {
	if len(q) != birthArmSize || len(proof) != birthProofSize || !s.auth.valid() ||
		s.fence == nil || s.fence.digest == [32]byte{} || s.nonce == [32]byte{} {
		return vethBirthOffer{}, false
	}
	approval := digest(s.auth)
	if string(q[:8]) != birthArmMagic || !bytes.Equal(q[8:40], approval[:]) ||
		!bytes.Equal(q[40:72], s.nonce[:]) || !bytes.Equal(q[136:168], s.fence.digest[:]) ||
		!ed25519.Verify(s.auth.Key[:], q, s.armed[:]) {
		return vethBirthOffer{}, false
	}
	h := sha256.Sum256(q)
	statement := append([]byte("FVR-BP01"), h[:]...)
	statement = append(statement, proof[:32]...)
	if !ed25519.Verify(s.auth.Key[:], statement, proof[32:]) {
		return vethBirthOffer{}, false
	}
	p := s.auth.Plan
	g := vethGeneration{p.Owner, p.Init, p.Root, p.Ends}
	for i, f := range devices {
		b := proof[16*i:]
		want := vethNode{binary.BigEndian.Uint64(b), binary.BigEndian.Uint64(b[8:])}
		if !ownsVethPin(f, want) {
			return vethBirthOffer{}, false
		}
		g.Ends[i].Device = want
	}
	if !g.valid(p.Owner.Target, p.Owner.Epoch) {
		return vethBirthOffer{}, false
	}
	return vethBirthOffer{s.fence.digest, g, devices}, true
}

func (s *nativeBirthSession) collect(ctx context.Context, q []byte, take takeVethBirth) vethHandoff {
	var payload [birthProofSize]byte
	oob := make([]byte, birthControlSize())
	n, m, flags, _, err := s.channel.state.conn.ReadMsgUnix(payload[:], oob)
	if m < 0 || m > len(oob) {
		return vethHandoff{}
	}
	received, ok := birthRights(oob[:m], flags, s.auth.Source.Cred)
	if !ok {
		return vethHandoff{}
	}
	// Only these SCM_RIGHTS copies are ours to close. The independent
	// source must keep its originals even after this connection closes.
	defer received[0].Close()
	defer received[1].Close()
	if err != nil || n != len(payload) || ctx.Err() != nil || !s.current() {
		return vethHandoff{}
	}
	offer, ok := s.verifyOffer(q, payload[:], received)
	if !ok || ctx.Err() != nil {
		return vethHandoff{}
	}
	ticket, err := take(offer)
	if err != nil || ctx.Err() != nil {
		return vethHandoff{}
	}
	return ticket
}
