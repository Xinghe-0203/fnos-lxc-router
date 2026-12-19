package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"fnos-router/internal/lxclocal"
)

func setupValues() []string {
	return []string{"243", "1001", "1022", fixtureSHA, strings.Repeat("fa", 32), "131072", "262144"}
}

func TestSetupCLISeparatedFromApproval(t *testing.T) {
	args := setupValues()
	req, err := setupArgs(args)
	if err != nil || req.manager.pid != 243 || req.ids.UIDBase != 131072 || req.ids.GIDBase != 262144 {
		t.Fatal("valid setup rejected")
	}
	if _, _, _, err := reviewArgs(args); err == nil {
		t.Fatal("diagnostic parsed as operation")
	}
	invalid := [][]string{args[:6], append(args, "create"), append([]string{"--acceptance-input"}, args...)}
	for n, bad := range []string{"1", "0", "-1", strings.ToUpper(fixtureSHA), fixtureSHA, "65535", "4294901760"} {
		a := append([]string{}, args...)
		a[n] = bad
		invalid = append(invalid, a)
	}
	for _, bad := range []struct {
		i int
		v string
	}{{4, strings.Repeat("0", 64)}, {4, "/path"}, {1, "131072"}, {2, "262145"}} {
		a := append([]string{}, args...)
		a[bad.i] = bad.v
		invalid = append(invalid, a)
	}
	var out, diag bytes.Buffer
	for _, a := range invalid {
		out.Reset()
		diag.Reset()
		if setupCLI(t.Context(), a, &out, &diag) != 2 || out.Len() > 0 || diag.String() != setupUsage+"\n" {
			t.Fatal("ambiguous or unsafe setup accepted")
		}
	}
	if os.Geteuid() != 0 {
		out.Reset()
		diag.Reset()
		reason := "root_console_unverified"
		if runtime.GOARCH != "amd64" {
			reason = "unsupported_architecture"
		}
		if setupCLI(t.Context(), args, &out, &diag) != 3 || !strings.Contains(out.String(), reason) || diag.Len() != 0 {
			t.Fatal("ordinary operator not stopped")
		}
	}
}

func TestSetupPrivateBinary(t *testing.T) {
	data := []byte("inert byte comparison, not executable code")
	pin := sha256.Sum256(data)
	for _, name := range []string{"ok", "wrong-pin", "mode", "owner", "gid", "symlink", "alias", "replaced", "xattr", "oversize"} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			file := filepath.Join(dir, "router-lxc-review")
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			must(os.WriteFile(file, data, 0700))
			f, err := os.Open(file)
			must(err)
			defer f.Close()
			uid, gid := uint32(os.Geteuid()), uint32(os.Getegid())
			want := pin
			switch name {
			case "wrong-pin":
				want[0]++
			case "mode":
				must(os.Chmod(file, 0750))
			case "owner":
				uid++
			case "gid":
				gid++
			case "symlink":
				must(os.Symlink(file, file+"-link"))
				file += "-link"
			case "alias":
				must(os.Link(file, file+"-link"))
			case "replaced":
				must(os.Rename(file, file+"-old"))
				must(os.WriteFile(file, data, 0700))
			case "xattr":
				if err := syscall.Setxattr(file, "user.fnos-test", []byte("extra"), 0); err == syscall.ENOTSUP || err == syscall.EPERM {
					t.Skip("filesystem cannot set fixture xattr")
				} else {
					must(err)
				}
			case "oversize":
				must(os.Truncate(file, (128<<20)+1))
			}
			if privateImage(f, file, uid, gid, want) != (name == "ok") {
				t.Fatal("wrong executable comparison")
			}
		})
	}
}

func TestSetupRejectsStaleAndReplacedSockets(t *testing.T) {
	path := filepath.Join(t.TempDir(), "endpoint")
	if !noReviewEntry(path) {
		t.Fatal("clean slot rejected")
	}
	if err := os.Symlink("missing", path); err != nil {
		t.Fatal(err)
	}
	if noReviewEntry(path) {
		t.Fatal("dangling endpoint accepted")
	}
	if _, err := os.Lstat(path); err != nil {
		t.Fatal("stale endpoint removed")
	}
	var p gatewayPin
	sock := syscall.Stat_t{Mode: syscall.S_IFSOCK | 0600, Uid: 1001, Nlink: 1, Dev: 1, Ino: 2}
	if !p.matches(sock, 1001) || !p.matches(sock, 1001) {
		t.Fatal("unchanged gateway slot rejected")
	}
	for _, change := range []func(*syscall.Stat_t){
		func(s *syscall.Stat_t) { s.Mode |= 0004 }, func(s *syscall.Stat_t) { s.Mode = syscall.S_IFREG | 0600 },
		func(s *syscall.Stat_t) { s.Uid++ }, func(s *syscall.Stat_t) { s.Nlink++ },
		func(s *syscall.Stat_t) { s.Ino++ }, func(s *syscall.Stat_t) { s.Dev++ }, func(s *syscall.Stat_t) { s.Ctim.Nsec++ },
	} {
		altered := sock
		change(&altered)
		if p.matches(altered, 1001) {
			t.Fatal("changed gateway slot accepted")
		}
	}
}

func TestSetupFailureReasonsAndNoProofLeak(t *testing.T) {
	for _, tc := range []struct {
		failure   string
		layoutErr error
		reason    string
	}{
		{"", nil, ""}, {"console", nil, "root_console_unverified"}, {"image", nil, "operator_image_unverified"},
		{"manager", nil, "package_manager_unverified"}, {"idle", nil, "review_endpoint_unavailable"},
		{"layout", lxclocal.ErrState, "fresh_storage_unverified"}, {"layout", lxclocal.ErrOwnership, "id_ranges_unverified"},
		{"layout", lxclocal.ErrUnavailable, "runtime_prerequisites_unverified"},
		{"layout", errors.New("never-log-this"), "changed_or_expired"},
		{"drift-console", nil, "changed_or_expired"}, {"drift-manager", nil, "changed_or_expired"},
		{"drift-image", nil, "changed_or_expired"}, {"drift-idle", nil, "changed_or_expired"},
		{"cancel", nil, "changed_or_expired"},
	} {
		t.Run(tc.failure, func(t *testing.T) {
			s, err := setupArgs(setupValues())
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			calls := map[string]int{}
			step := func(part string) bool {
				calls[part]++
				return tc.failure != part && !(tc.failure == "drift-"+part && calls[part] == 2)
			}
			check := setupChecks{
				console: func() bool { return step("console") },
				image:   func(pin [32]byte) bool { return pin == s.helper && step("image") },
				manager: func(m *managerRef) bool { return m.digest == s.manager.digest && step("manager") },
				idle:    func() bool { return step("idle") },
				layout: func(ctx context.Context, ids lxclocal.Mapping) error {
					if ids != s.ids || ctx.Err() != nil {
						t.Fatal("wrong mapping")
					}
					if tc.failure == "cancel" {
						cancel()
					}
					return tc.layoutErr
				},
			}
			reason := check.inspect(ctx, s)
			if reason != tc.reason {
				t.Fatalf("got %q want %q", reason, tc.reason)
			}
			var buf bytes.Buffer
			code := setupResult(&buf, reason)
			var report map[string]any
			if json.Unmarshal(buf.Bytes(), &report) != nil || len(report) != 7 || report["reason"] != reason {
				t.Fatal("bad report")
			}
			if reason == "" && (code != 0 || report["status"] != "setup_metadata_only") ||
				reason != "" && (code != 3 || report["status"] != "hold") {
				t.Fatal("misleading status")
			}
			for _, key := range []string{"platformApproved", "installationVerified", "executionAuthorized", "lifecycleVerified", "releaseAuthorized"} {
				if report[key] != false {
					t.Fatal("diagnostic implied approval")
				}
			}
		})
	}
}
func TestSetupProcReadBounded(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "status")
	if err := os.WriteFile(path, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	data, err := procRecord(path)
	if err != nil || string(data) != "fixture" {
		t.Fatal("bounded record rejected")
	}
	if err := os.Symlink(path, path+".link"); err != nil {
		t.Fatal(err)
	}
	if _, err := procRecord(path + ".link"); err == nil {
		t.Fatal("linked record accepted")
	}
	if err := os.Truncate(path, (1<<20)+1); err != nil {
		t.Fatal(err)
	}
	if _, err := procRecord(path); err == nil {
		t.Fatal("oversize process record accepted")
	}
}
