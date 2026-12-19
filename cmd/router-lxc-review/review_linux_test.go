package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"fnos-router/internal/lxclocal"
	"fnos-router/internal/lxcreview"
	"fnos-router/internal/offlinerequest"
)

const fixtureID = "123456789abcdef0123456789abcdef0"
const fixtureSHA = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"

func TestReviewCLIArgumentsAndNoImplicitPrivilege(t *testing.T) {
	good := []string{"123", "1001", "1001", fixtureSHA, "create", fixtureID, fixtureSHA, "100000", "100000"}
	if _, op, err := parse(good); err != nil || op.Mapping.UIDBase != 100000 {
		t.Fatal("valid local arguments rejected")
	}
	for i, replace := range []string{"1", "0", "-1", strings.ToUpper(fixtureSHA), "status", strings.Repeat("0", 32), strings.ToUpper(fixtureSHA), "65535", "4294967295"} {
		bad := append([]string{}, good...)
		bad[i] = replace
		if _, _, err := parse(bad); err == nil {
			t.Fatal("invalid argument", i)
		}
	}
	for _, v := range []string{"status", "start", "stop"} {
		one := append([]string{}, good[:6]...)
		one[4] = v
		if _, op, err := parse(one); err != nil || op.Action != v {
			t.Fatal("invalid short form")
		}
		if os.Getuid() != 0 {
			if err := run(t.Context(), one); !errors.Is(err, offlinerequest.ErrUnavailable) {
				t.Fatal("non-root helper was not rejected")
			}
		}
	}
	if _, _, err := parse(good[:6]); err == nil {
		t.Fatal("create requires local source and mappings")
	}
	auto := append([]string{}, good...)
	auto[5] = "new"
	_, first, err := parse(auto)
	_, second, other := parse(auto)
	if err != nil || other != nil || !exactHex(first.ID, 16) || !exactHex(second.ID, 16) || first.ID == second.ID {
		t.Fatal("fresh local instance ID not generated")
	}
	if _, _, err := parse(append(auto, strings.Repeat("1", 64))); err == nil {
		t.Fatal("accepted a disk identity in the process arguments")
	}
	for _, action := range []string{"status", "start", "stop"} {
		auto[4] = action
		if _, _, err := parse(auto[:6]); err == nil {
			t.Fatal("generated a new ID for an existing-instance action", action)
		}
	}
	good[1] = "100123"
	if _, _, err := parse(good); err == nil {
		t.Fatal("package uid overlaps mapping")
	}
}

type fixtureBackend struct {
	op                lxclocal.Request
	before            lxclocal.Snapshot
	fail              string
	reads, dispatches int
}

func (f *fixtureBackend) Snapshot(ctx context.Context, op lxclocal.Request) (lxclocal.Snapshot, error) {
	if op != f.op || ctx.Err() != nil {
		return lxclocal.Snapshot{}, lxclocal.ErrChanged
	}
	f.reads++
	b := f.before
	if f.fail == "changed-after-prompt" && f.reads == 3 {
		b.Revision++
	}
	if f.fail == "disk-after-prompt" && f.reads == 3 {
		b.PreparedIdentity[0]++
	}
	if f.fail == "pending" && f.reads == 1 {
		return lxclocal.Snapshot{}, lxclocal.ErrPending
	}
	return b, nil
}
func (f *fixtureBackend) CompareAndRunBefore(ctx context.Context, op lxclocal.Request, s lxclocal.Snapshot, validUntil time.Time) (lxclocal.Status, error) {
	f.dispatches++
	if time.Until(validUntil) <= 0 || time.Until(validUntil) > offlinerequest.MaxAge || op != f.op || s != f.before || f.reads != 3 || ctx.Err() != nil {
		return lxclocal.Status{}, lxclocal.ErrChanged
	}
	out := lxclocal.Status{ID: op.ID, Identity: s.Identity, Revision: s.Revision, State: "stopped"}
	if op.Action != "status" {
		out.Revision++
	}
	if op.Action == "start" {
		out.State = "running"
	}
	switch f.fail {
	case "wrong-id":
		out.ID = "other"
	case "wrong-identity":
		out.Identity[0]++
	case "wrong-revision":
		out.Revision++
	case "wrong-state":
		out.State = "stopping"
	case "lost":
		return out, lxclocal.ErrPending
	}
	return out, nil
}

func TestOperatorSessionAndReadback(t *testing.T) {
	for _, test := range []struct {
		a, fail string
		calls   int
	}{
		{"create", "", 1}, {"start", "", 1}, {"stop", "", 1}, {"status", "", 1},
		{"create", "missing-disk", 0}, {"create", "wrong-disk", 0}, {"create", "disk-after-prompt", 0},
		{"create", "denied", 0}, {"start", "unexpected-disk", 0},
		{"start", "wrong-action", 0}, {"start", "changed-after-prompt", 0}, {"start", "pending", 0},
		{"start", "revoked", 0}, {"start", "denied", 0}, {"start", "disk", 0}, {"start", "duplicate", 0},
		{"stop", "lost", 1}, {"start", "wrong-id", 1}, {"start", "wrong-identity", 1},
		{"create", "wrong-revision", 1}, {"stop", "wrong-state", 1}, {"start", "lost-receipt", 1}, {"stop", "manager-changed", 1},
	} {
		t.Run(test.a+"/"+test.fail, func(t *testing.T) {
			dir := t.TempDir()
			op := lxclocal.Request{Action: test.a, ID: fixtureID}
			if op.Action == "create" {
				op.RootfsSHA256 = fixtureSHA
				op.Mapping = lxclocal.Mapping{UIDBase: 100000, GIDBase: 100000}
			}
			state := map[string]string{"create": "create-checked", "start": "stopped", "stop": "running", "status": "bound"}[test.a]
			f := &fixtureBackend{op: op, before: lxclocal.Snapshot{Identity: [32]byte{42}, Revision: 2, State: state}, fail: test.fail}
			var disk [32]byte
			if op.Action == "create" {
				f.before.Revision = 1
				f.before.PreparedIdentity = [32]byte{91}
				disk = f.before.PreparedIdentity
			}
			switch test.fail {
			case "missing-disk":
				disk = [32]byte{}
			case "wrong-disk", "unexpected-disk":
				disk[0]++
			}
			consumed := false
			var wire []byte
			var ticket string
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			term := terminal{backend: f, operation: op, prepared: disk, stillSame: func() bool { return test.fail != "manager-changed" || f.dispatches == 0 },
				rendezvous: func(c context.Context, deadline time.Time, nonce string, process handler) error {
					if nonce == "" || !deadline.After(time.Now()) || time.Until(deadline) > time.Minute {
						t.Fatal("missing operator ticket or deadline")
					}
					ticket = nonce
					a := offlinerequest.Action(op.Action)
					if test.fail == "wrong-action" {
						a = offlinerequest.Stop
					}
					p, _ := offlinerequest.Proposal(nonce, a)
					if op.Action == "create" && bytes.Contains(p, []byte(fmt.Sprintf("%x", disk))) {
						t.Fatal("disk identifier crossed proposal boundary")
					}
					if test.fail == "duplicate" {
						if err := burn(dir, nonce); err != nil {
							t.Fatal(err)
						}
					}
					var err error
					wire, err = process(c, p)
					if test.fail == "lost-receipt" {
						return lxcreview.ErrUnknown
					}
					if _, again := process(c, p); again == nil {
						t.Fatal("ticket replay permitted")
					}
					return err
				},
				consume: func(nonce string) error {
					if test.fail == "disk" {
						return errors.New("fixture write failure")
					}
					if nonce != ticket {
						t.Fatal("wrong ticket")
					}
					if err := burn(dir, nonce); err != nil {
						return err
					}
					consumed = true
					return nil
				},
				confirm: func(c context.Context, item offlinerequest.Review) error {
					if !consumed || item.Ticket != ticket || string(item.Action) != op.Action ||
						item.Target.Identity != f.before.Identity || item.Target.Revision != f.before.Revision {
						t.Fatal("review binding")
					}
					if test.fail == "revoked" {
						cancel()
					}
					if test.fail == "denied" {
						return errors.New("declined")
					}
					return prompt(c, &fixtureTTY{answer: "expected"}, op, item)
				},
			}
			p, err := term.run(ctx)
			if f.dispatches != test.calls {
				t.Fatalf("dispatches %d, want %d", f.dispatches, test.calls)
			}
			if consumed && burn(dir, ticket) == nil {
				t.Fatal("reusable ticket after session end")
			}
			switch test.fail {
			case "missing-disk", "wrong-disk", "unexpected-disk":
				if consumed || ticket != "" {
					t.Fatal("unmatched disk reached the panel")
				}
			case "disk-after-prompt":
				if !consumed || len(wire) != 0 {
					t.Fatal("changed disk was acknowledged or ticket was not burned")
				}
			}
			if test.fail == "manager-changed" && (!errors.Is(err, lxcreview.ErrUnknown) || len(wire) != 0) {
				t.Fatal("manager changed after dispatch: must not release receipt or allow replay")
			}
			if test.fail != "" {
				if err == nil || p != (proof{}) {
					t.Fatal("false success")
				}
				return
			}
			if err != nil || p.Action != op.Action || p.Source != "native-lxc" || len(p.Identity) != 64 || p.ObservedAtMS <= 0 {
				t.Fatal("missing verified receipt", err)
			}
			var observed lxcreview.Receipt
			if json.Unmarshal(wire, &observed) != nil || string(observed.Action) != op.Action || observed.State != p.State ||
				bytes.Contains(wire, []byte(ticket)) || bytes.Contains(wire, []byte(fixtureID)) || bytes.Contains(wire, []byte(p.Identity)) ||
				bytes.Contains(wire, []byte(fmt.Sprintf("%x", disk))) {
				t.Fatal("invalid projection")
			}
			entries, err := os.ReadDir(dir)
			if err != nil || len(entries) != 1 || len(entries[0].Name()) != 64 {
				t.Fatal("durable ticket not committed")
			}
			name := filepath.Join(dir, entries[0].Name())
			st, err := os.Stat(name)
			b, e := os.ReadFile(name)
			if err != nil || st.Mode() != 0600 || e != nil || string(b) != "consumed\n" {
				t.Fatal("tombstone format")
			}
		})
	}
}

func TestPreparedDiskInputDoesNotApplyToBoundInstances(t *testing.T) {
	op := lxclocal.Request{Action: "create", ID: fixtureID, RootfsSHA256: fixtureSHA}
	correct := strings.Repeat("4f", 32)
	for _, value := range []string{correct, "", " ", fixtureID, fixtureSHA, strings.ToUpper(correct), correct + " ", correct + "\nmore", strings.Repeat("0", 64), strings.Repeat("a", 129)} {
		tty := &fixtureTTY{answer: value}
		disk, err := preparedInput(t.Context(), tty, op)
		if (err == nil) != (value == correct) || (err == nil && fmt.Sprintf("%x", disk) != value) ||
			(err != nil && disk != [32]byte{}) || strings.Contains(tty.String(), correct) {
			t.Fatal("wrong independent disk input handling")
		}
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if disk, err := preparedInput(canceled, &fixtureTTY{answer: correct}, op); err == nil || disk != [32]byte{} {
		t.Fatal("canceled input accepted")
	}
	for _, action := range []string{"status", "start", "stop"} {
		if disk, err := preparedInput(t.Context(), nil, lxclocal.Request{Action: action, ID: fixtureID}); err != nil || disk != [32]byte{} {
			t.Fatal("existing-instance action required a new disk")
		}
	}
	f, err := os.CreateTemp(t.TempDir(), "redirected")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if isControlTTY(f) {
		t.Fatal("accepted regular file as controlling terminal")
	}
}

type fixtureTTY struct {
	bytes.Buffer
	answer string
}

func (f *fixtureTTY) SetReadDeadline(time.Time) error { return nil }
func (f *fixtureTTY) Read(b []byte) (int, error) {
	text := f.answer
	if text == "expected" {
		_, rest, _ := strings.Cut(f.String(), "请逐字输入：")
		text, _, _ = strings.Cut(rest, "\n")
	}
	return copy(b, []byte(text+"\n")), nil
}

func TestInteractivePromptBindsActionTargetAndChallenge(t *testing.T) {
	op := lxclocal.Request{Action: "stop", ID: fixtureID}
	for _, answer := range []string{"YES", "stop " + fixtureID, "expected"} {
		tty := &fixtureTTY{answer: answer}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		err := prompt(ctx, tty, op, offlinerequest.Review{Action: "stop"})
		cancel()
		if (err == nil) != (answer == "expected") || !strings.Contains(tty.String(), fmt.Sprintf("stop %s ", op.ID)) {
			t.Fatal("exact interaction required")
		}
	}
}

// Uses the actual CLI parser, ticket, approval, durable burn and encoder.
// Only the root-owned filesystem reader and terminal transport are fakes.
func TestPreparedDiskReviewHasNoInstanceAndCannotDispatch(t *testing.T) {
	args := []string{"123", "1001", "1001", fixtureSHA, "prepared", fixtureSHA, "100000", "200000"}
	_, op, capture, err := reviewArgs(args)
	if err != nil || capture || op.ID != "" || op.RootfsSHA256 != fixtureSHA || op.Mapping != (lxclocal.Mapping{UIDBase: 100000, GIDBase: 200000}) {
		t.Fatal("unbound disk selection", err)
	}
	for _, bad := range [][]string{append([]string{"--acceptance-input"}, args...), append(args, "extra"), args[:7],
		append(append([]string{}, args[:5]...), fixtureID, fixtureSHA, "100000", "200000"),
		append(append([]string{}, args[:5]...), "/tmp/archive", "100000", "200000"),
		append(append([]string{}, args[:6]...), "100", "200000")} {
		if _, _, _, err := reviewArgs(bad); err == nil {
			t.Fatal("unexpected prepared input accepted")
		}
	}
	secret := strings.Repeat("3c", 32)
	id, err := preparedInput(t.Context(), &fixtureTTY{answer: secret}, op)
	if err != nil || fmt.Sprintf("%x", id) != secret {
		t.Fatal("independent local disk input lost")
	}
	for _, mode := range []string{"ok", "no-id", "mismatch", "changed-before", "changed-after", "wrong-mapping", "wrong-source", "no-receiver", "wrong-action", "declined", "lost-manager", "uncertain", "with-dispatcher", "capture"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			var wire []byte
			reads, asks, burns := 0, 0, 0
			term := terminal{operation: op, prepared: id,
				stillSame: func() bool { return mode != "lost-manager" || reads < 3 },
				checkDisk: func(ctx context.Context, digest string, uid, gid uint32) (lxclocal.Prepared, error) {
					reads++
					if digest != fixtureSHA || uid != 100000 || gid != 200000 || ctx.Err() != nil {
						t.Fatal("local selection changed")
					}
					p := lxclocal.Prepared{RootfsSHA256: digest, Mapping: op.Mapping, Identity: id, Receiver: [32]byte{42}}
					switch {
					case mode == "mismatch":
						p.Identity[0]++
					case mode == "changed-before" && reads == 2:
						p.Receiver[0]++
					case mode == "changed-after" && reads == 3:
						p.Identity[1]++
					case mode == "wrong-mapping" && reads == 3:
						p.Mapping.GIDBase++
					case mode == "wrong-source" && reads == 3:
						p.RootfsSHA256 = strings.Repeat("a", 64)
					case mode == "no-receiver":
						p.Receiver = [32]byte{}
					case mode == "uncertain" && reads == 3:
						return p, lxclocal.ErrPending
					}
					return p, nil
				},
				rendezvous: func(ctx context.Context, _ time.Time, ticket string, process handler) error {
					action := offlinerequest.Prepared
					if mode == "wrong-action" {
						action = offlinerequest.Create
					}
					proposal, err := offlinerequest.Proposal(ticket, action)
					if err != nil {
						t.Fatal(err)
					}
					wire, err = process(ctx, proposal)
					if _, again := process(ctx, proposal); again == nil {
						t.Fatal("resubmitted disk receipt")
					}
					return err
				},
				consume: func(ticket string) error { burns++; return burn(dir, ticket) },
				confirm: func(ctx context.Context, item offlinerequest.Review) error {
					asks++
					if reads != 2 || burns != 1 || item.Target.Identity != id || item.Target.Revision != 0 || item.Action != offlinerequest.Prepared {
						t.Fatal("unbound confirmation")
					}
					tty := &fixtureTTY{answer: "expected"}
					if mode == "declined" {
						tty.answer = "yes"
					}
					err := prompt(ctx, tty, op, item)
					if strings.Contains(tty.String(), secret) || !strings.Contains(tty.String(), "prepared "+fixtureSHA+" ") {
						t.Fatal("wrong local challenge")
					}
					return err
				},
			}
			switch mode {
			case "no-id":
				term.prepared = [32]byte{}
			case "with-dispatcher":
				term.backend = &fixtureBackend{}
			case "capture":
				term.handoff = &runtimeInput{}
			}
			got, err := term.run(t.Context())
			if asks > 1 || burns > 1 {
				t.Fatal("ticket reused")
			}
			if mode != "ok" {
				if err == nil || got != (proof{}) || len(wire) != 0 {
					t.Fatal("invalid receipt")
				}
				if (mode == "no-id" || mode == "mismatch" || mode == "no-receiver" || mode == "wrong-action" || mode == "with-dispatcher" || mode == "capture") && burns != 0 {
					t.Fatal("opened review without valid disk scope")
				}
				return
			}
			var out bytes.Buffer
			var receipt lxcreview.Receipt
			if err != nil || reads != 3 || asks != 1 || burns != 1 || writeReceipt(&out, got) != nil ||
				json.Unmarshal(wire, &receipt) != nil || receipt.Action != "prepared" || receipt.State != "disk-verified" || receipt.ObservedAtMS <= 0 || receipt.ObservedAtMS != got.ObservedAtMS {
				t.Fatal("disk receipt not observed", err)
			}
			for _, private := range []string{secret, fixtureSHA, "identity", "revision", "receiver", "mapping", "uidBase", "gidBase"} {
				if bytes.Contains(wire, []byte(private)) || strings.Contains(out.String(), private) {
					t.Fatal("private disk details escaped")
				}
			}
		})
	}
}
