package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"fnos-router/internal/lxclocal"
)

func TestInitStorageSeparateTerminalAndArguments(t *testing.T) {
	args := setupValues()
	var stdout, stderr bytes.Buffer
	for _, bad := range [][]string{args[:6], append(args, "/path"), append([]string{"--check-setup"}, args...), append([]string{"--acceptance-input"}, args...)} {
		stdout.Reset()
		stderr.Reset()
		if initStorageCLI(t.Context(), bad, &stdout, &stderr) != 2 || stdout.Len() != 0 || stderr.String() != initUsage+"\n" {
			t.Fatal("wrong input accepted")
		}
	}
	if os.Geteuid() != 0 && runtime.GOARCH == "amd64" {
		stdout.Reset()
		stderr.Reset()
		if initStorageCLI(t.Context(), args, &stdout, &stderr) != 3 || !strings.Contains(stdout.String(), "root_console_unverified") || stderr.Len() != 0 {
			t.Fatal("unprivileged storage attempt")
		}
	}
	s, err := setupArgs(args)
	if err != nil {
		t.Fatal(err)
	}
	for _, answer := range []string{"yes", "init-storage 131072 262144", "expected"} {
		tty := &fixtureTTY{answer: answer}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		ok := storagePrompt(ctx, tty, s)
		cancel()
		if ok != (answer == "expected") || !strings.Contains(tty.String(), "init-storage 131072 262144 ") ||
			!strings.Contains(tty.String(), args[3]) || !strings.Contains(tty.String(), args[4]) {
			t.Fatal("exact scope and one-time challenge required")
		}
	}
}

func TestInitStorageFixedResultsAndRevalidation(t *testing.T) {
	s, _ := setupArgs(setupValues())
	for _, tc := range []struct{ name, status, reason string }{
		{"new", "new_empty_storage", ""}, {"existing", "existing_empty_storage", ""},
		{"pending", "hold", "storage_pending"}, {"busy", "hold", "storage_busy"},
		{"late", "hold", "storage_pending"}, {"wrong-helper", "hold", "operator_image_unverified"},
		{"manager-changed", "hold", "changed_or_expired"}, {"decline", "hold", "changed_or_expired"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			managerChecks := 0
			c := setupChecks{
				console: permitConsole, idle: permitConsole,
				image: func(hash [32]byte) bool { return tc.name != "wrong-helper" && hash == s.helper },
				manager: func(m *managerRef) bool {
					managerChecks++
					if managerChecks == 1 {
						m.birth = "original"
					}
					return m.birth == "original" && !(tc.name == "manager-changed" && managerChecks > 1)
				},
				layout: func(ctx context.Context, m lxclocal.Mapping) error {
					if tc.name == "late" {
						return lxclocal.ErrState
					}
					return nil
				},
			}
			act := func(ctx context.Context, m lxclocal.Mapping, confirm, current func() bool) (bool, error) {
				if m != s.ids || tc.name == "wrong-helper" {
					t.Fatal("bad operator or mapping")
				}
				switch tc.name {
				case "existing":
					return false, nil
				case "busy":
					return false, lxclocal.ErrBusy
				}
				if !current() || !confirm() {
					return false, lxclocal.ErrChanged
				}
				if tc.name == "pending" {
					return false, lxclocal.ErrPending
				}
				return true, nil
			}
			var out bytes.Buffer
			code := c.initialize(t.Context(), s, &out, act, func(_ context.Context, req setupRequest) bool {
				if req.manager.birth != "original" {
					t.Fatal("lost process identity")
				}
				return tc.name != "decline"
			})
			var report map[string]any
			if json.Unmarshal(out.Bytes(), &report) != nil || len(report) != 7 || report["reason"] != tc.reason ||
				report["status"] != tc.status || (code == 0) != (tc.reason == "") || strings.Contains(out.String(), fixtureSHA) {
				t.Fatal("unsafe or misleading result", out.String())
			}
			for _, key := range []string{"platformApproved", "installationVerified", "executionAuthorized", "lifecycleVerified", "releaseAuthorized"} {
				if report[key] != false {
					t.Fatal("storage incorrectly implies authorization")
				}
			}
		})
	}
}
func permitConsole() bool { return true }
