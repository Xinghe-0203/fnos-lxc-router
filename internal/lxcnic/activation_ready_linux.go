package lxcnic

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"time"
)

// ovs-vswitchd applies next_cfg in a separate transaction from the writer
// (OVS 3.5.0, vswitchd/bridge.c:3434-3455). Permit one logical observation
// to wait for that transaction. Never retry a mutation, a failed RPC, an
// uncertain identity, or a SELECT that follows an already-confirmed cut.
const maxReadyReads = 8

// One instance per synchronous observation. The supervisor can additionally
// reject collisions against its private archive before a new nonce is sent.
type readyWindow struct {
	check   func(context.Context) bool
	reserve func(prior, next string) bool
	last    string
}

func (q cycleSelection) finalID() string {
	if q.ready != nil && q.ready.last != "" {
		return q.ready.last
	}
	return q.id
}

func (read cycleReader) observeReady(ctx context.Context, i portIntent, cut cycleCut, rows ownedRows, check func(context.Context) bool) (removalPin, error) {
	if ctx == nil || ctx.Err() != nil || check == nil || (cut != cutInserted && cut != cutRemoved) {
		return removalPin{}, ErrActivationTopology
	}
	// No new four-second budget for each connection; the earlier lease,
	// recovery, cancellation or capture deadline continues to win.
	bounded, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	return read.observeWindow(bounded, i, cut, rows, &readyWindow{check: check})
}

// The strict archive parser is also the predicate here. A lagging projection
// is NEVER returned as a removal pin. Its only use is checking continuity
// between read-only samples of the exact same post-transaction topology.
type reloadSample struct {
	pin        removalPin
	lag, empty bool
}

func (q cycleSelection) sampleReload(raw []byte) (reloadSample, error) {
	want, err := q.intent.cycleProjection(q.cut, q.rows)
	if err != nil || (q.cut != cutInserted && q.cut != cutRemoved) {
		return reloadSample{}, ErrActivationTopology
	}
	parse := func() (removalPin, error) {
		return parseCycleReply(q.intent, q.cut, q.rows, q.id, raw, want)
	}
	if pin, err := parse(); err == nil {
		return reloadSample{pin: pin}, nil
	}
	// next_cfg must be exactly the committed value, cur_cfg exactly its
	// predecessor. Never wait out an acknowledged but broken interface.
	previous := q.intent.Before.Sequence + int64(q.cut) - 1
	want[0]["cur_cfg"] = json.Number(strconv.FormatInt(previous, 10))
	if pin, err := parse(); err == nil {
		return reloadSample{pin: pin, lag: true}, nil
	}
	if q.cut == cutInserted {
		// The just-created Interface may still have the three untouched,
		// optional schema defaults. An omitted, partial, zero, incorrect or
		// errored link is not a default. No other field may be substituted.
		for _, key := range []string{"ifindex", "mac_in_use", "mtu"} {
			want[7][key] = emptySet()
		}
		if pin, err := parse(); err == nil {
			return reloadSample{pin: pin, lag: true, empty: true}, nil
		}
	}
	return reloadSample{}, ErrActivationTopology
}

// Original member versions are pinned by parseCycleReply. Between samples
// the bridge and new Port cannot change, the Interface can advance only when
// its empty projection becomes exact, and the DB only when cur_cfg catches
// up. Unexplained version changes, regressions and recycling are terminal.
func (s reloadSample) follows(old reloadSample, used map[string]bool) bool {
	if !old.lag || (!old.empty && s.empty) {
		return false
	}
	advance := func(dst *string, version string) bool {
		if used[version] {
			return false
		}
		used[version] = true
		*dst = version
		return true
	}
	expected := old.pin
	if old.empty && !s.empty && !advance(&expected.IntfVersion, s.pin.IntfVersion) {
		return false
	}
	if !s.lag && !advance(&expected.Current.Versions[0], s.pin.Current.Versions[0]) {
		return false
	}
	return s.pin == expected
}

func (open switchDial) readAfterCommit(ctx context.Context, q cycleSelection, peer switchEndpoint) ([]byte, error) {
	window := q.ready
	q.ready = nil // no observation state, permissions or callbacks on the wire
	if ctx == nil || ctx.Err() != nil || window == nil || window.last != "" || window.check == nil ||
		(q.cut != cutInserted && q.cut != cutRemoved) {
		return nil, ErrActivationTopology
	}
	var prev reloadSample
	used := make(map[string]bool)
	ids := map[string]bool{q.id: true}
	for n := 0; n < maxReadyReads; n++ {
		if n > 0 {
			// Total backoff 1.27 s, within a single transport budget.
			timer := time.NewTimer((10 * time.Millisecond) << (n - 1))
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil, ErrActivationTopology
			case <-timer.C:
			}
			if ctx.Err() != nil || !window.check(ctx) || ctx.Err() != nil {
				return nil, ErrActivationTopology
			}
			var nonce [16]byte
			if _, err := rand.Read(nonce[:]); err != nil || nonce == [16]byte{} {
				return nil, ErrActivationTopology
			}
			next := hex.EncodeToString(nonce[:])
			if ids[next] || (window.reserve != nil && !window.reserve(q.id, next)) {
				return nil, ErrActivationTopology
			}
			ids[next], q.id = true, next
		}
		// open.read reconstructs the UUID-based SELECT and authenticates
		// the exact endpoint on both sides of each fresh connection.
		raw, _, err := open.read(ctx, switchSelection{cycle: q}, peer)
		if err != nil || ctx.Err() != nil {
			return nil, ErrActivationTopology
		}
		sample, err := q.sampleReload(raw)
		if err != nil || (n > 0 && !sample.follows(prev, used)) || ctx.Err() != nil {
			return nil, ErrActivationTopology
		}
		if !sample.lag {
			window.last = q.id
			return raw, nil // only this exact request ID and frame reach capture
		}
		if n == 0 {
			for _, v := range sample.pin.Current.Versions {
				used[v] = true
			}
			used[sample.pin.PortVersion], used[sample.pin.IntfVersion] = true, true
		}
		prev = sample
	}
	return nil, ErrActivationTopology
}
