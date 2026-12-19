// Package lxcreview is the narrow wire boundary for one local operator
// rendezvous. The manager imports this package, never the native executor.
package lxcreview

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"syscall"
	"time"

	"fnos-router/internal/offlinerequest"
)

const (
	Socket     = "/run/fnos-router-review.sock"
	Protocol   = "local-once/v1"
	MaxReceipt = 256
	MaxWait    = offlinerequest.MaxAge + 100*time.Second
)

var ErrUnknown = errors.New("本次结果未确认，请由本机管理员核实，不要重复提交")

// Parse rejects even syntactically legal JSON variations. The ticket is
// never a lookup key for arbitrary targets and cannot select an argument.
func Parse(raw []byte) (offlinerequest.Action, error) {
	action, _, err := ParseBinding(raw)
	return action, err
}

// ParseBinding derives a local replay guard from the canonical ticket
// alone, so changing the action cannot make a second attempt admissible.
// This hash is private to the manager and is not an authorization.
func ParseBinding(raw []byte) (offlinerequest.Action, [32]byte, error) {
	var p struct {
		Ticket string
		Action offlinerequest.Action
	}
	if len(raw) > offlinerequest.MaxBytes || json.Unmarshal(raw, &p) != nil {
		return "", [32]byte{}, offlinerequest.ErrInvalid
	}
	expected, err := offlinerequest.Proposal(p.Ticket, p.Action)
	if err != nil || !bytes.Equal(raw, expected) {
		return "", [32]byte{}, offlinerequest.ErrInvalid
	}
	return p.Action, sha256.Sum256([]byte(p.Ticket)), nil
}

// Receipt is released to the panel only after the local terminal has
// approved the exact ticket and the backend has verified the final state.
// It reports a past observation, never a capability or routing readiness.
type Receipt struct {
	Action       offlinerequest.Action `json:"action"`
	State        string                `json:"state"`
	ObservedAtMS int64                 `json:"observedAtMs"`
}

func (r Receipt) Valid(action offlinerequest.Action, sent, now time.Time) bool {
	if r.Action != action || r.ObservedAtMS <= 0 || r.ObservedAtMS < sent.UnixMilli() ||
		r.ObservedAtMS > now.UnixMilli() || now.UnixMilli()-r.ObservedAtMS >= 30000 {
		return false
	}
	switch action {
	case offlinerequest.Prepared:
		return r.State == "disk-verified"
	case offlinerequest.Start:
		return r.State == "running"
	case offlinerequest.Create, offlinerequest.Stop:
		return r.State == "stopped"
	case offlinerequest.Status:
		return r.State == "running" || r.State == "stopped"
	}
	return false
}

type wireReceipt struct {
	Match string `json:"match"`
	Receipt
}

// Bind the response to this proposal as well as the kernel-authenticated
// socket. The digest never appears in an HTTP response.
func Encode(proposal []byte, r Receipt) ([]byte, error) {
	action, err := Parse(proposal)
	when := time.UnixMilli(r.ObservedAtMS)
	if err != nil || !r.Valid(action, when, when) {
		return nil, ErrUnknown
	}
	sum := sha256.Sum256(proposal)
	return json.Marshal(wireReceipt{hex.EncodeToString(sum[:]), r})
}

func decode(raw, proposal []byte, sent, now time.Time) (Receipt, error) {
	var w wireReceipt
	if len(raw) > MaxReceipt || json.Unmarshal(raw, &w) != nil {
		return Receipt{}, ErrUnknown
	}
	canonical, err := Encode(proposal, w.Receipt)
	if err != nil || !bytes.Equal(canonical, raw) || !w.Valid(w.Action, sent, now) {
		return Receipt{}, ErrUnknown
	}
	return w.Receipt, nil
}

// Peer obtains Linux credentials for this connected endpoint, not the
// filesystem owner, process command line or an application-provided UID.
func Peer(c *net.UnixConn) (syscall.Ucred, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return syscall.Ucred{}, ErrUnknown
	}
	var peer *syscall.Ucred
	var inner error
	if err = raw.Control(func(fd uintptr) {
		peer, inner = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil || inner != nil || peer == nil || peer.Pid <= 1 {
		return syscall.Ucred{}, ErrUnknown
	}
	return *peer, nil
}

type packetReader interface {
	ReadMsgUnix([]byte, []byte) (int, int, int, *net.UnixAddr, error)
}

func Packet(c packetReader, limit int) ([]byte, error) {
	if limit != offlinerequest.MaxBytes && limit != MaxReceipt {
		return nil, ErrUnknown
	}
	buf := make([]byte, limit+1)
	n, oob, flags, _, err := c.ReadMsgUnix(buf, nil)
	if err != nil || n <= 0 || n > limit || oob != 0 || flags&(syscall.MSG_TRUNC|syscall.MSG_CTRUNC) != 0 {
		return nil, ErrUnknown
	}
	return buf[:n], nil
}
