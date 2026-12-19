package lxcnic

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"time"
)

// Neither the parent nor its private re-exec peer supplies a path, verb,
// transaction bytes, or switch connection. The closure is an additional
// last-moment authority check, not a constructor for an RPC.
type patchChannel struct {
	open  switchDial
	check func(context.Context) bool
}

func (ch patchChannel) exchange(ctx context.Context, p patchCut, peer switchEndpoint, id string, change *patchState) ([]byte, switchEndpoint, error) {
	var none switchEndpoint
	if ctx == nil || ctx.Err() != nil || ch.open == nil || ch.check == nil || !p.valid() ||
		(peer == (switchEndpoint{}) && (change != nil || p.Stage != cutBefore || p.Nonce != [16]byte{})) ||
		(peer != (switchEndpoint{}) && !peer.valid()) {
		return nil, none, ErrActivationTopology
	}
	var wire []byte
	var err error
	if change == nil {
		wire, err = p.selectCut(id)
	} else if id == "" {
		var tx portTransaction
		tx, err = p.mutation(*change)
		wire = tx.request
	}
	if err != nil || len(wire) == 0 || !ch.check(ctx) {
		return nil, none, ErrActivationTopology
	}
	ctx, stop := context.WithTimeout(ctx, 2*time.Second)
	defer stop()
	c, current, e := ch.open(ctx)
	if c == nil {
		return nil, none, ErrActivationTopology
	}
	defer c.Close()
	end := context.AfterFunc(ctx, func() { c.Close() })
	defer end()
	until, _ := ctx.Deadline()
	if e != nil || current == nil || c.SetDeadline(until) != nil {
		return nil, none, ErrActivationTopology
	}
	first, e := current()
	if e != nil || !first.valid() || (peer != (switchEndpoint{}) && peer != first) || !ch.check(ctx) {
		return nil, none, ErrActivationTopology
	}
	same := func() bool {
		got, e := current()
		return e == nil && got == first && ctx.Err() == nil && time.Now().Before(until)
	}
	if !same() {
		return nil, none, ErrActivationTopology
	}
	// One write, no retransmission, including partial writes or a lost ACK.
	n, e := c.Write(wire)
	if e != nil || n != len(wire) || ctx.Err() != nil {
		return nil, none, ErrPending
	}
	raw, e := readSwitchFrame(c)
	if e != nil || !same() {
		return nil, none, ErrPending
	}
	return raw, first, nil
}

func (ch patchChannel) read(ctx context.Context, p patchCut, peer switchEndpoint) (patchState, switchEndpoint, error) {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil || nonce == [16]byte{} {
		return patchState{}, switchEndpoint{}, ErrPrivate
	}
	id := hex.EncodeToString(nonce[:])
	raw, current, err := ch.exchange(ctx, p, peer, id, nil)
	if err != nil {
		return patchState{}, switchEndpoint{}, err
	}
	s, err := p.observed(id, raw)
	if err != nil || !ch.check(ctx) || ctx.Err() != nil {
		return patchState{}, switchEndpoint{}, ErrActivationTopology
	}
	return s, current, nil
}

// Only wait for switchd while the committed shape is exactly present.
// Never retry a mutation, transport error, foreign row or changed endpoint.
// On a lagging/error patch, return the exact observed cut for withdrawal
// but never label it applied.
func (ch patchChannel) settle(ctx context.Context, p patchCut, peer switchEndpoint) (patchState, error) {
	if p.Stage != cutInserted && p.Stage != cutRemoved {
		return patchState{}, ErrPending
	}
	start := time.Now()
	for i := 0; ; i++ {
		s, _, err := ch.read(ctx, p, peer)
		if err != nil || s.Applied || i >= maxReadyReads-1 || time.Since(start) >= 1800*time.Millisecond {
			return s, err
		}
		select {
		case <-ctx.Done():
			return patchState{}, ErrPending
		case <-time.After(125 * time.Millisecond):
		}
	}
}
