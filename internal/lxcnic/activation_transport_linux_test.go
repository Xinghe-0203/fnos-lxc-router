package lxcnic

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// The stream is in memory; it cannot dial a daemon or inspect a real port.
type selectStream struct {
	net.Conn
	t        *testing.T
	respond  func([]byte) []byte
	in       *bytes.Reader
	closed   atomic.Bool
	deadline time.Time
	short    bool
}

func (s *selectStream) SetDeadline(d time.Time) error { s.deadline = d; return nil }
func (s *selectStream) Close() error                  { s.closed.Store(true); return nil }
func (s *selectStream) Write(b []byte) (int, error) {
	if s.in != nil || s.closed.Load() || s.deadline.IsZero() || time.Until(s.deadline) > 4*time.Second {
		s.t.Fatal("reused or unbounded connection")
	}
	s.in = bytes.NewReader(s.respond(b))
	if s.short {
		return len(b) - 1, nil
	}
	return len(b), nil
}
func (s *selectStream) Read(b []byte) (int, error) {
	if s.short || s.in == nil || s.closed.Load() {
		s.t.Fatal("read after short or missing write")
	}
	return s.in.Read(b[:min(len(b), 23)])
}

func sampleEndpoint() switchEndpoint {
	return switchEndpoint{PID: 27, Start: 5270, NetNS: 1001, Socket: switchFile{Device: 7, Inode: 3},
		Executable: switchFile{Device: 31, Inode: 6102}}
}

func TestPinnedSwitchSelection(t *testing.T) {
	f := newCycleLab(t)
	i := f.target.Intent
	var streams []*selectStream
	checks := 0
	open := switchDial(func(ctx context.Context) (net.Conn, func() (switchEndpoint, error), error) {
		s := &selectStream{t: t}
		streams = append(streams, s)
		s.respond = func(b []byte) []byte {
			if len(streams) != 1 {
				// Checks every selector, column, row, and random request ID.
				return f.snapshotBytes(b)
			}
			q, err := strictActivationObject(b)
			check(t, err)
			id := q["id"].(string)
			want, err := selectOnly(i.Pin, id)
			check(t, err)
			if !bytes.Equal(b, want) || !validID(id) {
				t.Fatal("unexpected initial request")
			}
			f.seen[id] = true
			db := labDB()
			db["id"] = id
			return frame(db)
		}
		return s, func() (switchEndpoint, error) {
			checks++
			return sampleEndpoint(), nil
		}, nil
	})
	before, err := open.preflight(t.Context(), i.Pin)
	check(t, err)
	if before != (switchObservation{i.Pin, i.Before, sampleEndpoint()}) {
		t.Fatal("incorrect binding")
	}
	f.c.read = open.observer(before, i)
	proof, err := f.c.run(t.Context(), f.s, f.target)
	if proof == [32]byte{} || err != ErrPending || f.before != 1 || f.after != 1 || len(streams) != 5 || checks != 10 {
		t.Fatal("missing observation or wrong attachment count", err, f.events)
	}
	for _, s := range streams {
		if s.in == nil || !s.closed.Load() {
			t.Fatal("unused or unclosed stream")
		}
	}
}

func TestPinnedSwitchRejectsBeforeDial(t *testing.T) {
	f := newCycleLab(t)
	i := f.target.Intent
	open := switchDial(func(context.Context) (net.Conn, func() (switchEndpoint, error), error) {
		t.Fatal("invalid selection reached transport")
		return nil, nil, nil
	})
	p := switchObservation{i.Pin, i.Before, sampleEndpoint()}
	altered := i
	altered.Attempt[1]++
	q := cycleSelection{i, cutBefore, ownedRows{}, testID, nil}
	for _, edit := range []func(*switchObservation){
		func(v *switchObservation) { v.Endpoint.Start = 0 },
		func(v *switchObservation) { v.Pin.Uplink.IfIndex++ },
		func(v *switchObservation) { v.State.Sequence++ },
		func(v *switchObservation) { v.State.Versions[0] = rowID(879) },
	} {
		bad := p
		edit(&bad)
		if open.observer(bad, i) != nil {
			t.Fatal("bound unverified observation")
		}
	}
	read := open.observer(p, i)
	for _, edit := range []func(*cycleSelection){
		func(v *cycleSelection) { v.id = "transact" },
		func(v *cycleSelection) { v.intent = altered },
		func(v *cycleSelection) { v.cut = 3 },
		func(v *cycleSelection) { v.cut = cutInserted },
		func(v *cycleSelection) { v.rows = labRemoval(t, i).Rows },
		func(v *cycleSelection) { v.cut = cutRemoved; v.rows = labRemoval(t, altered).Rows },
	} {
		bad := q
		edit(&bad)
		if b, err := read(t.Context(), bad); b != nil || err != ErrActivationTopology {
			t.Fatal("malformed query was not rejected")
		}
	}
	mixed := switchSelection{preflight: i.Pin, id: testID, cycle: q}
	if b, _, err := open.read(t.Context(), mixed, p.Endpoint); b != nil || err != ErrActivationTopology {
		t.Fatal("mixed operation")
	}
	if b, _, err := open.read(t.Context(), switchSelection{cycle: q}, switchEndpoint{}); b != nil || err != ErrActivationTopology {
		t.Fatal("unpinned cycle")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if b, err := read(ctx, q); b != nil || err != ErrActivationTopology {
		t.Fatal("ignored cancellation")
	}
}

func TestPinnedSwitchRechecksPeer(t *testing.T) {
	f := newCycleLab(t)
	i := f.target.Intent
	before := switchObservation{i.Pin, i.Before, sampleEndpoint()}
	for _, tc := range []struct {
		name string
		edit func(p *switchEndpoint)
	}{
		{"socket", func(p *switchEndpoint) { p.Socket.Inode++ }},
		{"mode-change", func(p *switchEndpoint) { p.Socket.Changed.Sec++ }},
		{"pid", func(p *switchEndpoint) { p.PID++ }},
		{"birth", func(p *switchEndpoint) { p.Start++ }},
		{"namespace", func(p *switchEndpoint) { p.NetNS++ }},
		{"executable", func(p *switchEndpoint) { p.Executable.Inode++ }},
		{"binary-change", func(p *switchEndpoint) { p.Executable.Changed.Nsec++ }},
	} {
		for _, phase := range []string{"before", "after"} {
			t.Run(phase+"/"+tc.name, func(t *testing.T) {
				reads := 0
				s := &selectStream{t: t, respond: f.snapshotBytes}
				open := switchDial(func(context.Context) (net.Conn, func() (switchEndpoint, error), error) {
					return s, func() (switchEndpoint, error) {
						reads++
						p := sampleEndpoint()
						if phase == "before" || reads == 2 {
							tc.edit(&p)
						}
						return p, nil
					}, nil
				})
				got, err := open.observer(before, i).observe(t.Context(), i, cutBefore, ownedRows{})
				if err != ErrActivationTopology || got != (removalPin{}) || !s.closed.Load() || (s.in == nil) != (phase == "before") {
					t.Fatal("accepted replaced peer or wrote to unverified peer")
				}
			})
		}
	}
}

func TestPinnedSwitchAmbiguousStream(t *testing.T) {
	f := newCycleLab(t)
	i := f.target.Intent
	for _, fault := range []string{"short", "cutoff", "oversize", "stale", "no-peer", "dial", "remote-error"} {
		t.Run(fault, func(t *testing.T) {
			s := &selectStream{t: t, short: fault == "short", respond: func(b []byte) []byte {
				switch fault {
				case "oversize":
					return bytes.Repeat([]byte(" "), maxActivationReply+1)
				case "stale":
					return frame(labDB())
				case "remote-error":
					return []byte(`{"error":"private details"}`)
				}
				raw := f.snapshotBytes(b)
				return raw[:len(raw)-1]
			}}
			open := switchDial(func(context.Context) (net.Conn, func() (switchEndpoint, error), error) {
				if fault == "dial" {
					return s, nil, errors.New("private path")
				}
				return s, func() (switchEndpoint, error) {
					if fault == "no-peer" {
						return switchEndpoint{}, errors.New("private credentials")
					}
					return sampleEndpoint(), nil
				}, nil
			})
			read := open.observer(switchObservation{i.Pin, i.Before, sampleEndpoint()}, i)
			got, err := read.observe(t.Context(), i, cutBefore, ownedRows{})
			if err != ErrActivationTopology || got != (removalPin{}) || !s.closed.Load() {
				t.Fatal("accepted ambiguous frame or disclosed detail")
			}
		})
	}
}

func TestPinnedSwitchCancel(t *testing.T) {
	// net.Pipe is memory only. The peer never replies.
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	client, server := net.Pipe()
	defer server.Close()
	open := switchDial(func(context.Context) (net.Conn, func() (switchEndpoint, error), error) {
		return client, func() (switchEndpoint, error) { return sampleEndpoint(), nil }, nil
	})
	result := make(chan error, 1)
	go func() {
		_, err := open.preflight(ctx, labPin())
		result <- err
	}()
	check(t, server.SetReadDeadline(time.Now().Add(2*time.Second)))
	b := make([]byte, 16<<10)
	if n, err := server.Read(b); err != nil || n == 0 {
		t.Fatal("no initial read", err)
	}
	cancel()
	select {
	case err := <-result:
		if err != ErrActivationTopology {
			t.Fatal("unexpected cancellation result")
		}
	case <-time.After(time.Second):
		t.Fatal("cancel did not interrupt blocked read")
	}
	if _, err := server.Read(b); err != io.EOF {
		t.Fatal("left stream open", err)
	}
}

func TestSwitchPeerStart(t *testing.T) {
	const prefix = "27 (ovsdb-server) S "
	good := prefix + strings.Repeat("0 ", 18) + "5270 0\n"
	if switchStart(27, good) != 5270 {
		t.Fatal("wrong kernel field")
	}
	for _, bad := range []string{"", prefix, strings.Replace(good, "27 (", "29 (", 1),
		strings.Replace(good, ") S ", ") Z ", 1), strings.Replace(good, "5270", "0", 1),
		strings.Replace(good, "5270", "18446744073709551616", 1)} {
		if switchStart(27, bad) != 0 {
			t.Fatal("invalid stat accepted")
		}
	}
}

// Substitution between cuts must stop the coordinator before either the
// pending insert or removal, not cause a reconnect or a second mutation.
func TestPinnedSwitchRotationDuringCycle(t *testing.T) {
	for _, stage := range []cycleCut{cutBefore, cutInserted, cutRemoved} {
		t.Run([]string{"before-arm", "after-attach", "after-removal"}[stage], func(t *testing.T) {
			f := newCycleLab(t)
			i := f.target.Intent
			var changed *selectStream
			open := switchDial(func(context.Context) (net.Conn, func() (switchEndpoint, error), error) {
				if changed != nil {
					t.Fatal("reconnected after peer change")
				}
				s := &selectStream{t: t, respond: f.snapshotBytes}
				p := sampleEndpoint()
				if f.stage == stage {
					changed = s
					p.Start++
				}
				return s, func() (switchEndpoint, error) { return p, nil }, nil
			})
			f.c.read = open.observer(switchObservation{i.Pin, i.Before, sampleEndpoint()}, i)
			proof, err := f.c.run(t.Context(), f.s, f.target)
			if changed == nil || changed.in != nil || !changed.closed.Load() || proof != [32]byte{} || f.stage != stage {
				t.Fatal("continued after endpoint change")
			}
			if stage == cutBefore {
				if err != ErrChanged || f.before != 0 || f.after != 0 {
					t.Fatal("acted despite preflight drift")
				}
				return
			}
			if err != ErrPending || f.before != 1 || f.after != int(stage-cutInserted) ||
				!slices.Contains(f.events, "isolate") {
				t.Fatal("did not maintain hold after endpoint change")
			}
			checkActivationReport(t, f.s, f.watch.Plan.Hold.Digest)
		})
	}
}
