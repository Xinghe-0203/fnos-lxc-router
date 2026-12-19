package lxclocal

import "context"

// FreshReceiver is the read-only preflight for a new restore. Receiver also
// accepts an exact existing allocation for readback; a fresh operation must
// reject both an occupied mapping and a digest already present elsewhere.
// This fingerprint is not a reservation: WithReviewedMapping must still
// check the actual allocation under its own lease before writing anything.
func (c *Client) FreshReceiver(ctx context.Context, digest string, uidBase, gidBase uint32) ([32]byte, error) {
	m := Mapping{uidBase, gidBase}
	if !validHex(digest, 64) || !m.valid() {
		return [32]byte{}, ErrInvalid
	}
	var out [32]byte
	err := c.locked(ctx, func(ctx context.Context) error {
		if !absent(c.prep(digest)) {
			return ErrOwnership
		}
		if err := c.available(ctx, m, allocation{}); err != nil {
			return err
		}
		var err error
		out, err = c.receiverLocation(ctx, m)
		return err
	})
	if err != nil {
		return [32]byte{}, err
	}
	return out, nil
}
