package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"fnos-router/internal/lxclocal"
	"fnos-router/internal/lxcreview"
	"fnos-router/internal/offlinerequest"
)

func handoffFile(t *testing.T, flags int) *os.File {
	t.Helper()
	f, err := os.OpenFile(filepath.Join(t.TempDir(), "private"), os.O_CREATE|os.O_EXCL|flags, 0600)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return f
}

func TestHandoffOptIn(t *testing.T) {
	for _, action := range []string{"create", "start", "stop", "status"} {
		args := []string{"123", "1001", "1001", fixtureSHA, action, fixtureID}
		if action == "create" {
			args[5] = "new"
			args = append(args, fixtureSHA, "100000", "100000")
		}
		if _, _, capture, err := reviewArgs(args); err != nil || capture {
			t.Fatal("default output changed")
		}
		option := append([]string{"--acceptance-input"}, args...)
		_, op, capture, err := reviewArgs(option)
		if action == "status" {
			if err == nil || capture {
				t.Fatal("status cannot substitute for an operator receipt")
			}
			continue
		}
		if err != nil || !capture || !exactHex(op.ID, 16) {
			t.Fatal("missing operator handoff")
		}
		if os.Getuid() != 0 && !errors.Is(run(t.Context(), option), offlinerequest.ErrUnavailable) {
			t.Fatal("non-root session accepted")
		}
		for _, bad := range [][]string{append(option, "file"), append([]string{"--acceptance-input"}, option...), append(args, "--acceptance-input")} {
			if _, _, capture, err := reviewArgs(bad); err == nil || capture {
				t.Fatal("permitted alternate path, duplicate or misplaced option")
			}
		}
	}
}

func TestHandoffPrivateFile(t *testing.T) {
	owner := uint32(os.Getuid())
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	for _, f := range []*os.File{nil, w, handoffFile(t, os.O_WRONLY|os.O_APPEND), handoffFile(t, os.O_RDONLY), handoffFile(t, os.O_RDWR)} {
		if bindRuntimeInput(f, owner) != nil {
			t.Fatal("accepted wrong descriptor")
		}
	}
	for _, mode := range []string{"permissions", "links", "not-empty", "offset", "closed"} {
		t.Run(mode, func(t *testing.T) {
			f := handoffFile(t, os.O_WRONLY)
			out := bindRuntimeInput(f, owner)
			if out == nil || bindRuntimeInput(f, owner+1) != nil {
				t.Fatal("wrong file owner check")
			}
			var err error
			switch mode {
			case "permissions":
				err = f.Chmod(0644)
			case "links":
				err = os.Link(f.Name(), f.Name()+".alias")
			case "not-empty":
				_, err = f.WriteString("occupied")
			case "offset":
				_, err = f.Seek(1, 0)
			case "closed":
				err = f.Close()
			}
			if err != nil {
				t.Fatal(err)
			}
			if out.empty() || bindRuntimeInput(f, owner) != nil {
				t.Fatal("invalid destination remained usable")
			}
			if !errors.Is(out.write(lxclocal.Request{Action: "start", ID: fixtureID}, proof{Action: "start", Revision: 3}), lxcreview.ErrUnknown) {
				t.Fatal("lost private output reported success")
			}
		})
	}
}

func TestHandoffFirstCycle(t *testing.T) {
	for _, scenario := range []string{"create", "start", "stop", "later-start", "changed-after-confirmation", "changed-after-dispatch"} {
		t.Run(scenario, func(t *testing.T) {
			op := lxclocal.Request{ID: "1234567890abcdef1234567890abcdef", Action: scenario}
			if scenario == "later-start" || scenario == "changed-after-confirmation" || scenario == "changed-after-dispatch" {
				op.Action = "start"
			}
			f := handoffFile(t, os.O_WRONLY)
			out := bindRuntimeInput(f, uint32(os.Getuid()))
			if out == nil {
				t.Fatal("binding failed")
			}
			before := lxclocal.Snapshot{Identity: sha256.Sum256([]byte("private identity")), Revision: 2, State: "stopped"}
			switch scenario {
			case "create":
				op.RootfsSHA256, op.Mapping = fixtureSHA, lxclocal.Mapping{UIDBase: 100000, GIDBase: 200000}
				before.PreparedIdentity, before.Revision, before.State = [32]byte{3}, 1, "create-checked"
			case "stop":
				before.Revision, before.State = 3, "running"
			case "later-start":
				before.Revision = 4
			}
			backend := &fixtureBackend{op: op, before: before}
			windows, confirmations := 0, 0
			term := terminal{operation: op, backend: backend, prepared: before.PreparedIdentity, handoff: out,
				stillSame: func() bool {
					if scenario == "changed-after-dispatch" && backend.dispatches == 1 {
						if err := f.Chmod(0644); err != nil {
							t.Fatal(err)
						}
					}
					return true
				},
				rendezvous: func(ctx context.Context, _ time.Time, ticket string, handle handler) error {
					windows++
					raw, _ := offlinerequest.Proposal(ticket, offlinerequest.Action(op.Action))
					wire, err := handle(ctx, raw)
					if scenario == "changed-after-dispatch" && len(wire) != 0 {
						t.Fatal("acknowledged action without trusted output")
					}
					if bytes.Contains(wire, []byte(op.ID)) || bytes.Contains(wire, []byte(hex.EncodeToString(before.Identity[:]))) {
						t.Fatal("private material leaked to panel")
					}
					return err
				},
				consume: func(string) error { return nil },
				confirm: func(ctx context.Context, item offlinerequest.Review) error {
					confirmations++
					if scenario == "changed-after-confirmation" {
						if err := f.Chmod(0644); err != nil {
							t.Fatal(err)
						}
					}
					return prompt(ctx, &fixtureTTY{answer: "expected"}, op, item)
				},
			}
			result, err := term.run(t.Context())
			if scenario == "changed-after-dispatch" {
				if !errors.Is(err, lxcreview.ErrUnknown) || backend.dispatches != 1 || result != (proof{}) {
					t.Fatal("missing unknown-result hold after dispatch")
				}
				return
			}
			if scenario == "later-start" || scenario == "changed-after-confirmation" {
				if err == nil || backend.dispatches != 0 || scenario == "later-start" && windows != 0 || scenario == "changed-after-confirmation" && confirmations != 1 {
					t.Fatal("review or dispatch after invalidation")
				}
				return
			}
			if err != nil || backend.dispatches != 1 || confirmations != 1 || windows != 1 {
				t.Fatal("unexpected dispatch", err)
			}
			// Freeze the fixture clock only after simulated dispatch.
			result.ObservedAtMS = 1799999999950
			if err := out.write(op, result); err != nil {
				t.Fatal(err)
			}
			var single bytes.Buffer
			if writeReceipt(&single, result) != nil || bytes.Count(single.Bytes(), []byte("\n")) != 1 || bytes.Contains(single.Bytes(), []byte(op.ID)) {
				t.Fatal("default JSON changed")
			}
			got, err := os.ReadFile(f.Name())
			if err != nil || string(got) != op.ID+"\n"+single.String() || !errors.Is(out.write(op, result), lxcreview.ErrUnknown) {
				t.Fatal("receipt not preserved exactly or written twice")
			}
			if scenario == "create" {
				want, err := os.ReadFile("../router-lxc-acceptance/testdata/operator-created.synthetic.txt")
				if err != nil || !bytes.Equal(got, want) {
					t.Fatal("producer differs from observer fixture")
				}
			}
		})
	}
}
