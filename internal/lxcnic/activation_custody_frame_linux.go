package lxcnic

import (
	"encoding/binary"
	"math"
	"slices"
	"time"
)

// One datagram, no optional fields. This is a challenge, not permission.
// The signature domain remains VethCustodyQuestion.SignatureInput; a
// server must never accept a caller-supplied digest in lieu of a question.
const custodyMagic = "FVR-CQ01"
const VethCustodyFrameSize = len(custodyMagic) + 1 + 4 + 8 + 4*32

func (q VethCustodyQuestion) validFrame() bool {
	left := time.Until(q.Until)
	if q.PID <= 1 || q.PID > math.MaxInt32 ||
		(writeRole(q.Role) != controllerInsert && writeRole(q.Role) != supervisorWithdraw) ||
		left <= 0 || left > 2*time.Minute || q.Until != time.Unix(0, q.Until.UnixNano()).UTC() {
		return false
	}
	ids := [4][32]byte{q.Round, q.Nonce, q.Transfer, q.Generation}
	for i, v := range ids {
		if v == [32]byte{} || slices.Contains(ids[:i], v) {
			return false
		}
	}
	return true
}

// MarshalBinary emits one fixed-width question. The UID, GID and process
// identity come from the kernel and independent pins, never these bytes.
func (q VethCustodyQuestion) MarshalBinary() ([]byte, error) {
	if !q.validFrame() {
		return nil, ErrPending
	}
	b := make([]byte, 0, VethCustodyFrameSize)
	b = append(b, custodyMagic...)
	b = append(b, q.Role)
	b = binary.BigEndian.AppendUint32(b, uint32(q.PID))
	b = binary.BigEndian.AppendUint64(b, uint64(q.Until.UnixNano()))
	b = append(b, q.Round[:]...)
	b = append(b, q.Nonce[:]...)
	b = append(b, q.Transfer[:]...)
	b = append(b, q.Generation[:]...)
	return b, nil
}

// DecodeVethCustodyQuestion rejects partial, expired or ambiguous messages.
// It does not check the authenticated sender, authorization or nonce reuse.
func DecodeVethCustodyQuestion(b []byte) (VethCustodyQuestion, error) {
	var q VethCustodyQuestion
	if len(b) != VethCustodyFrameSize || string(b[:len(custodyMagic)]) != custodyMagic {
		return q, ErrPending
	}
	b = b[len(custodyMagic):]
	q.Role = b[0]
	q.PID = int(binary.BigEndian.Uint32(b[1:5]))
	q.Until = time.Unix(0, int64(binary.BigEndian.Uint64(b[5:13]))).UTC()
	b = b[13:]
	for _, dst := range []*[32]byte{&q.Round, &q.Nonce, &q.Transfer, &q.Generation} {
		copy(dst[:], b[:32])
		b = b[32:]
	}
	if !q.validFrame() {
		return VethCustodyQuestion{}, ErrPending
	}
	return q, nil
}
