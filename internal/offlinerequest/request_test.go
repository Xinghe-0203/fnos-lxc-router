package offlinerequest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func sample(state string) Snapshot {
	return Snapshot{Identity: [32]byte{9}, Revision: 1, State: state, NoPending: true, Unheld: true}
}

func accept(_ context.Context, r Review) (Decision, error) {
	return Decision{Item: r, Confirmed: true}, nil
}

func fixture(state string) Local {
	return Local{Read: func(context.Context, Action) (Snapshot, error) { return sample(state), nil }, Ask: accept}
}

func queued(t *testing.T, a Action, local Local, now func() time.Time) (Slot, []byte) {
	t.Helper()
	s, ticket, err := open(t.Context(), a, local, now)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Proposal(ticket, a)
	if err != nil || s.Submit(b) != nil {
		t.Fatal("could not submit exact proposal")
	}
	return s, b
}

func TestClosedVerbsAndStrictPreconditions(t *testing.T) {
	ctx := t.Context()
	for _, a := range []Action{Status, Create, Start, Stop, "", "inspect", "reserve", "reconcile", "init",
		"maintenance", "restart", "force", "delete", "exec", "--help", "start\n", "../start", "START"} {
		for _, state := range []string{"", "unknown", "reserved", "bound", "create-checked", "running", "stopped", "stopping"} {
			want := a == Status && (state == "reserved" || state == "bound") ||
				a == Create && state == "create-checked" || a == Start && state == "stopped" || a == Stop && state == "running"
			slot, ticket, err := Open(ctx, a, fixture(state))
			body, wireErr := Proposal(strings.Repeat("1", 32), a)
			valid := a == Status || a == Create || a == Start || a == Stop
			if valid != (wireErr == nil && len(body) > 0 && len(body) <= MaxBytes) {
				t.Fatal("wire accepted unrecognized action or lost a valid action")
			}
			if !want {
				if err != ErrUnavailable || ticket != "" || slot != (Slot{}) {
					t.Fatalf("matched %q in %q", a, state)
				}
				continue
			}
			body, wireErr = Proposal(ticket, a)
			if err != nil || wireErr != nil || slot.Submit(body) != nil || slot.Validate(ctx) != nil {
				t.Fatalf("valid %q lost in %q", a, state)
			}
		}
	}
}

func TestDefaultUnavailableAndMissingEvidence(t *testing.T) {
	ctx := t.Context()
	var empty Slot
	if empty.Submit(nil) != ErrUnavailable || empty.Validate(ctx) != ErrUnavailable {
		t.Fatal("zero slot enabled")
	}
	local := fixture("stopped")
	for _, mode := range []string{"reader", "reviewer", "identity", "revision", "held", "pending", "read-error", "canceled"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(ctx)
			defer cancel()
			l := local
			target := sample("stopped")
			l.Read = func(context.Context, Action) (Snapshot, error) {
				switch mode {
				case "identity":
					target.Identity = [32]byte{}
				case "revision":
					target.Revision = 0
				case "held":
					target.Unheld = false
				case "pending":
					target.NoPending = false
				case "read-error":
					return target, errors.New("private reader details")
				default:
					t.Fatal("unnecessary read")
				}
				return target, nil
			}
			switch mode {
			case "reader":
				l.Read = nil
			case "reviewer":
				l.Ask = nil
			case "canceled":
				cancel()
			}
			if s, ticket, err := Open(ctx, Start, l); s != (Slot{}) || ticket != "" || err != ErrUnavailable {
				t.Fatal("missing evidence or authorization accepted")
			}
		})
	}
}

func TestOnlyExactWireQueuesAndSubmitNeverCallsLocal(t *testing.T) {
	ctx := t.Context()
	for _, id := range []string{"", strings.Repeat("0", 32), strings.Repeat("A", 32), strings.Repeat("g", 32),
		strings.Repeat("a", 31), strings.Repeat("1", 33), strings.Repeat("7", 30) + "/."} {
		if b, err := Proposal(id, Start); b != nil || err != ErrInvalid {
			t.Fatal("bad ticket")
		}
	}
	reads, asks := 0, 0
	l := Local{
		Read: func(context.Context, Action) (Snapshot, error) {
			reads++
			return sample("stopped"), nil
		},
		Ask: func(ctx context.Context, r Review) (Decision, error) {
			asks++
			return accept(ctx, r)
		},
	}
	slot, id, err := Open(ctx, Start, l)
	if err != nil {
		t.Fatal(err)
	}
	good := `{"schema":"router-offline-request/v1","ticket":"` + id + `","action":"start"}`
	b, err := Proposal(id, Start)
	if err != nil || string(b) != good {
		t.Fatal("unexpected protocol")
	}
	for _, bad := range []string{
		"", "null", "{}", good + "\n", " " + good, good + good, good[:len(good)-1],
		strings.Repeat("x", MaxBytes+1), strings.Replace(good, "v1", "v2", 1),
		strings.Replace(good, id, strings.Repeat("0", 32), 1),
		strings.Replace(good, "action", "Action", 1), strings.Replace(good, "start", "stop", 1),
		strings.Replace(good, "start", `st\u0061rt`, 1),
		strings.Replace(good, `"action"`, `"action":"stop","action"`, 1),
		strings.Replace(good, `"action"`, `"action":"start","action"`, 1),
		strings.Replace(good, `"action"`, `"review":true,"action"`, 1),
		strings.Replace(good, `"action"`, `"path":"/tmp","action"`, 1),
		strings.Replace(good, `"action"`, `"id":"other","action"`, 1),
	} {
		if slot.Submit([]byte(bad)) != ErrInvalid || slot.Validate(ctx) != ErrUnavailable {
			t.Fatal("invalid input queued")
		}
	}
	if slot.Submit(b) != nil || reads != 1 || asks != 0 {
		t.Fatal("submit reached an adapter")
	}
	// No retained reference to caller memory or acceptance of a second body.
	copy(b, bytes.Repeat([]byte("x"), len(b)))
	if slot.Submit([]byte(good)) != ErrUnavailable || slot.Validate(ctx) != nil || reads != 3 || asks != 1 {
		t.Fatal("input alias, extra queueing, or no independent review")
	}
	if slot.Submit([]byte(good)) != ErrUnavailable || slot.Validate(ctx) != ErrUnavailable || reads != 3 || asks != 1 {
		t.Fatal("replay")
	}
	other, newID, err := Open(ctx, Start, l)
	if err != nil || newID == id || other.Submit([]byte(good)) != ErrInvalid {
		t.Fatal("old request accepted on a new slot")
	}
}

func TestReviewMustMatchAndBeFresh(t *testing.T) {
	for _, mode := range []string{"before", "after", "state", "revision", "held", "pending", "wrong-verb", "wrong-id",
		"wrong-target", "denied", "canceled", "late-error", "review-error", "lost-identity", "late-cancel"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			reads, asks := 0, 0
			secret := errors.New("private error from local provider")
			local := Local{
				Read: func(ctx context.Context, a Action) (Snapshot, error) {
					if _, ok := ctx.Deadline(); !ok || a != Stop {
						t.Fatal("missing timeout or wrong action")
					}
					reads++
					seen := sample("running")
					if reads == 2 && mode == "before" {
						seen.Identity[0]++
					}
					if reads == 3 {
						switch mode {
						case "after":
							seen.Identity[1]++
						case "state":
							seen.State = "stopped"
						case "revision":
							seen.Revision++
						case "held":
							seen.Unheld = false
						case "pending":
							seen.NoPending = false
						case "lost-identity":
							seen.Identity = [32]byte{}
						case "late-error":
							return seen, secret
						case "late-cancel":
							cancel()
						}
					}
					return seen, nil
				},
				Ask: func(ctx context.Context, r Review) (Decision, error) {
					asks++
					if _, ok := ctx.Deadline(); !ok || r.Target != sample("running") || r.Action != Stop || r.Ticket == "" {
						t.Fatal("unauditable item")
					}
					switch mode {
					case "wrong-verb":
						r.Action = Start
					case "wrong-id":
						r.Ticket = ""
					case "wrong-target":
						r.Target.Revision++
					case "denied":
						return Decision{Item: r}, nil
					case "canceled":
						cancel()
					case "review-error":
						return Decision{Item: r, Confirmed: true}, secret
					}
					return accept(ctx, r)
				},
			}
			s, b := queued(t, Stop, local, time.Now)
			err := s.Validate(ctx)
			if err != ErrUnavailable && err != ErrDeclined {
				t.Fatal("unverified approval accepted or adapter error leaked")
			}
			if (mode == "before" && asks != 0) || (mode != "before" && asks != 1) {
				t.Fatal("unexpected confirmation count")
			}
			if s.Validate(t.Context()) != ErrUnavailable || s.Submit(b) != ErrUnavailable {
				t.Fatal("failed validation reusable")
			}
		})
	}
}

func TestExpiryAtEachStepAndObservedRollback(t *testing.T) {
	for _, step := range []string{"opening", "submit", "validate", "before-ask", "during-ask", "after-ask", "rollback", "just-in-time"} {
		t.Run(step, func(t *testing.T) {
			clock := time.Unix(1800000000, 0)
			current := clock
			advance := func(at string) {
				if step == at {
					current = clock.Add(MaxAge)
				}
			}
			reads, asks := 0, 0
			l := Local{
				Read: func(context.Context, Action) (Snapshot, error) {
					reads++
					advance([]string{"opening", "before-ask", "after-ask"}[reads-1])
					return sample("bound"), nil
				},
				Ask: func(ctx context.Context, r Review) (Decision, error) {
					asks++
					advance("during-ask")
					if step == "rollback" {
						current = clock.Add(time.Second)
					} else if step == "just-in-time" {
						current = clock.Add(MaxAge - time.Nanosecond)
					}
					return accept(ctx, r)
				},
			}
			s, id, err := open(t.Context(), Status, l, func() time.Time { return current })
			if step == "opening" {
				if err != ErrUnavailable || id != "" {
					t.Fatal("expired opening")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			body, _ := Proposal(id, Status)
			current = current.Add(2 * time.Second)
			advance("submit")
			err = s.Submit(body)
			if step == "submit" {
				current = clock
				if err != ErrUnavailable || s.Submit(body) != ErrUnavailable {
					t.Fatal("expired submission revived")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			advance("validate")
			err = s.Validate(t.Context())
			if (step == "just-in-time") != (err == nil) || s.Validate(t.Context()) != ErrUnavailable {
				t.Fatal("expiry/replay mismatch")
			}
			if (step == "validate" || step == "before-ask") && asks != 0 {
				t.Fatal("expired request prompted operator")
			}
		})
	}
}

func TestCopiedSlotOneWinnerEvenOnReentry(t *testing.T) {
	var s Slot
	var body []byte
	var asks atomic.Int32
	local := fixture("create-checked")
	local.Ask = func(ctx context.Context, r Review) (Decision, error) {
		if asks.Add(1) != 1 || s.Submit(body) != ErrUnavailable || s.Validate(ctx) != ErrUnavailable {
			t.Error("reentrant approval")
		}
		return accept(ctx, r)
	}
	s, id, err := Open(t.Context(), Create, local)
	if err != nil {
		t.Fatal(err)
	}
	body, _ = Proposal(id, Create)
	for _, attempt := range []func(Slot) error{
		func(copy Slot) error { return copy.Submit(body) },
		func(copy Slot) error { return copy.Validate(t.Context()) },
	} {
		var wg sync.WaitGroup
		var successes atomic.Int32
		for range 48 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if attempt(s) == nil {
					successes.Add(1)
				}
			}()
		}
		wg.Wait()
		if successes.Load() != 1 {
			t.Fatal("multiple or missing winners")
		}
	}
	if asks.Load() != 1 {
		t.Fatal("reviewed more than once")
	}
}

func TestNoSerializedReviewAuthority(t *testing.T) {
	item := Review{Ticket: strings.Repeat("a", 32), Target: sample("stopped"), Action: Start}
	for _, v := range []any{item, item.Target, Decision{Item: item, Confirmed: true}} {
		b, err := json.Marshal(v)
		plain := fmt.Sprintf("%+v %#v", v, v)
		if err != nil || string(b) != "{}" || strings.Contains(plain, item.Ticket) || strings.Contains(plain, "stopped") {
			t.Fatal("operator data escaped")
		}
	}
	var d Decision
	if json.Unmarshal([]byte(`{"Confirmed":true,"Item":{"Action":"start"}}`), &d) != nil || d != (Decision{}) {
		t.Fatal("panel JSON supplied a confirmation")
	}
}

func TestLossOfLocalSessionInvalidatesAllCopies(t *testing.T) {
	for _, stage := range []string{"before-submit", "before-review", "during-review"} {
		t.Run(stage, func(t *testing.T) {
			operator, revoke := context.WithCancel(t.Context())
			defer revoke()
			local := fixture("running")
			local.Ask = func(ctx context.Context, r Review) (Decision, error) {
				if stage != "during-review" {
					t.Fatal("prompt after session was revoked")
				}
				revoke()
				return accept(ctx, r)
			}
			slot, ticket, err := Open(operator, Stop, local)
			if err != nil {
				t.Fatal(err)
			}
			alias := slot
			body, _ := Proposal(ticket, Stop)
			if stage == "before-submit" {
				revoke()
				if alias.Submit(body) != ErrUnavailable {
					t.Fatal("proposal queued after session closed")
				}
			} else if slot.Submit(body) != nil {
				t.Fatal("missing proposal")
			}
			if stage == "before-review" {
				revoke()
			}
			if alias.Validate(t.Context()) != ErrUnavailable || slot.Submit(body) != ErrUnavailable {
				t.Fatal("revoked review usable")
			}
		})
	}
}

func TestDiskSealAndInstanceSnapshotsAreDisjoint(t *testing.T) {
	disk := Snapshot{Identity: [32]byte{9}, State: "disk-verified"}
	for _, a := range []Action{Prepared, Status, Create, Start, Stop} {
		if disk.allows(a) != (a == Prepared) {
			t.Fatal("disk became an instance action")
		}
	}
	for _, s := range []Snapshot{{State: "disk-verified"}, sample("disk-verified"), sample("bound"), sample("stopped"), sample("create-checked"), sample("running")} {
		if s.allows(Prepared) {
			t.Fatal("instance or missing seal authorized a disk observation")
		}
	}
}
