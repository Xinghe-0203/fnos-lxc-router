package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"
)

func loadNames(t *testing.T, name string) []string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name+".json"))
	var v []string
	if err != nil || json.Unmarshal(b, &v) != nil || len(v) == 0 {
		t.Fatal("missing synthetic target fixture")
	}
	return v
}

func storeNames(t *testing.T, items []string) string {
	t.Helper()
	b, err := json.Marshal(items)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "private-list.json")
	write(t, path, b)
	return path
}

func TestTargetEvidenceIsNotAuthority(t *testing.T) {
	s := newSample(t)
	t.Setenv("PATH", t.TempDir())
	base := append(s.args(), "--expected-sha256", sha(s.wire))
	var original bytes.Buffer
	if err := execute(t.Context(), base, &original); err != nil || strings.Contains(original.String(), "targetEvidence") {
		t.Fatal("default report changed", err)
	}
	api := loadNames(t, "target-extensions-no-copy")
	flags := loadNames(t, "target-import-flags")
	complete := append(slices.Clone(api), "backup_import_copy")
	withoutExtras := slices.DeleteFunc(slices.Clone(complete), func(s string) bool {
		return s == "dependent" || s == "nic_attached_connected"
	})
	noCopy := slices.DeleteFunc(slices.Clone(flags), func(s string) bool { return s == "--copy" })
	observed, unknown := observation{Status: "observed"}, observation{Status: "not-checked"}
	missing := func(names ...string) observation { return observation{Status: "missing", Missing: names} }
	for _, tc := range []struct {
		name                string
		extensions, options []string
		server, client      observation
	}{
		{"server absent", nil, flags, unknown, observed},
		{"client absent", api, nil, missing("backup_import_copy"), unknown},
		{"new client not sufficient", api, flags, missing("backup_import_copy"), observed},
		{"exact flag names only", complete, append(noCopy, "--copy-extra"), observed, missing("--copy")},
		{"signed guest needs extra devices", withoutExtras, flags, missing("dependent", "nic_attached_connected"), observed},
		{"all listed but no preflight", complete, flags, observed, observed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := slices.Clone(base)
			if tc.extensions != nil {
				args = append(args, "--target-extensions", storeNames(t, append(slices.Clone(tc.extensions), "private_extension_name")))
			}
			if tc.options != nil {
				args = append(args, "--target-import-flags", storeNames(t, append(slices.Clone(tc.options), "--private-option-name")))
			}
			var out bytes.Buffer
			if err := execute(t.Context(), args, &out); err != nil {
				t.Fatal(err)
			}
			s.private(t, out.String())
			for _, hidden := range []string{"private_extension_name", "--private-option-name", "private-list.json", "incus import", "boot.autostart", "--copy-extra"} {
				if strings.Contains(out.String(), hidden) {
					t.Fatal("input or executable details in report")
				}
			}
			var got report
			want := &targetEvidence{
				Source: "unverified-static-lists", ServerExtensions: tc.server, ImportFlags: tc.client,
				ExportFlags: "not-checked", Preflight: "not-checked", RestoreAuthorized: false,
			}
			if json.Unmarshal(out.Bytes(), &got) != nil || !reflect.DeepEqual(got.Target, want) || !bytes.Contains(out.Bytes(), []byte(`"restoreAuthorized":false`)) {
				t.Fatalf("incorrect static assessment: %+v", got.Target)
			}
			got.Target = nil
			var archiveOnly bytes.Buffer
			if json.NewEncoder(&archiveOnly).Encode(got) != nil || !bytes.Equal(archiveOnly.Bytes(), original.Bytes()) {
				t.Fatal("target evidence affected signed archive checks")
			}
			s.clean(t)
		})
	}
}

func TestTargetEvidenceRequiresVerifiedArchive(t *testing.T) {
	s := newSample(t)
	api := storeNames(t, loadNames(t, "target-extensions-no-copy"))
	flags := storeNames(t, loadNames(t, "target-import-flags"))
	args := append(s.args(), "--target-extensions", api, "--target-import-flags", flags)
	deny(t, s, append(args, "--expected-sha256", strings.Repeat("0", 64)), errChecksum)
	deny(t, s, append(args, "--target-extensions", api), errArgs)
	deny(t, s, append(args, "--target-import-flags", flags), errArgs)
	deny(t, s, append(s.args(), "--target-extensions", ""), errArgs)
	deny(t, s, append(s.args(), "--target-import-flags"), errArgs)
	bad := bytes.Clone(s.wire)
	bad[512] ^= 1
	write(t, s.archive, bad)
	deny(t, s, args, errIntegrity)
	s.clean(t)
}

func TestTargetEvidenceIsBoundedAndPrivate(t *testing.T) {
	s := newSample(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "private-evidence.json")
	for _, tc := range []struct {
		option, sample, wrong string
		want                  error
	}{
		{"--target-extensions", "container_backup", "--copy", errExtensions},
		{"--target-import-flags", "--copy", "container_backup", errImportFlags},
	} {
		t.Run(tc.option, func(t *testing.T) {
			args := append(s.args(), tc.option, path)
			valid := fmt.Sprintf("[%q]", tc.sample)
			for _, invalid := range []string{
				"", "[]", "null", "[null]", "[true]", `{"api_extensions":["container_backup"]}`,
				valid + " []", fmt.Sprintf("[%q,%q]", tc.sample, tc.sample), fmt.Sprintf("[%q]", tc.wrong),
				fmt.Sprintf("[%q]", tc.sample+"=value"), fmt.Sprintf("[%q]", tc.sample+"\n--copy"),
				fmt.Sprintf("[%q]", tc.sample+strings.Repeat("x", 129)), fmt.Sprintf("[%q]", "incus import --copy"),
				valid + strings.Repeat(" ", maxEvidenceBytes+1-len(valid)),
			} {
				write(t, path, []byte(invalid))
				deny(t, s, args, tc.want)
			}
			values := make([]string, maxEvidenceItems+1)
			for i := range values {
				values[i] = fmt.Sprintf("%s%d", tc.sample, i)
			}
			deny(t, s, append(s.args(), tc.option, storeNames(t, values)), tc.want)
			// Exactly the documented count and byte limits are permitted.
			atLimit, err := json.Marshal(values[:maxEvidenceItems])
			if err != nil {
				t.Fatal(err)
			}
			write(t, path, append(atLimit, bytes.Repeat([]byte(" "), maxEvidenceBytes-len(atLimit))...))
			var boundary bytes.Buffer
			if err := execute(t.Context(), args, &boundary); err != nil || !json.Valid(boundary.Bytes()) {
				t.Fatal("rejected a bounded list", err)
			}
			write(t, path, []byte(valid))
			if err := os.Chmod(path, 0644); err != nil {
				t.Fatal(err)
			}
			deny(t, s, args, tc.want)
			if err := os.Chmod(path, 0400); err != nil {
				t.Fatal(err)
			}
			var out bytes.Buffer
			if err := execute(t.Context(), args, &out); err != nil {
				t.Fatal(err)
			}
			if body, err := os.ReadFile(path); err != nil || string(body) != valid {
				t.Fatal("capture modified")
			}
			if err := os.Chmod(path, 0600); err != nil {
				t.Fatal(err)
			}
		})
	}
	link, fifo := filepath.Join(dir, "link"), filepath.Join(dir, "fifo")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{link, fifo, "relative", dir, dir + "/missing"} {
		deny(t, s, append(s.args(), "--target-import-flags", bad), errImportFlags)
	}
	if err := os.Link(path, filepath.Join(dir, "hardlink")); err != nil {
		t.Fatal(err)
	}
	deny(t, s, append(s.args(), "--target-import-flags", path), errImportFlags)
	s.clean(t)
}

func TestTargetEvidenceEntryPoint(t *testing.T) {
	s := newSample(t)
	api := storeNames(t, loadNames(t, "target-extensions-no-copy"))
	flags := storeNames(t, loadNames(t, "target-import-flags"))
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, valid := range []bool{true, false} {
		if !valid {
			write(t, flags, []byte(`["not a flag"]`))
		}
		args := append(s.args(), "--target-import-flags", flags, "--target-extensions", api, "--expected-sha256", sha(s.wire))
		cmd := exec.CommandContext(t.Context(), exe, append([]string{"-test.run=^TestEntryPoint$", "--"}, args...)...)
		cmd.Env = append(os.Environ(), "ROUTER_VERIFY_TEST_MAIN=1", "PATH=/nonexistent")
		var out, diagnostics bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &diagnostics
		err := cmd.Run()
		if valid {
			var r report
			if err != nil || diagnostics.Len() != 0 || json.Unmarshal(out.Bytes(), &r) != nil || r.Target == nil ||
				r.Target.ImportFlags.Status != "observed" || !slices.Equal(r.Target.ServerExtensions.Missing, []string{"backup_import_copy"}) ||
				r.Target.Preflight != "not-checked" || !r.ExpectedSHA256Matched {
				t.Fatal("unexpected exit or lost static assessment", err)
			}
		} else if err == nil || out.Len() != 0 || strings.TrimSpace(diagnostics.String()) != errImportFlags.Error() {
			t.Fatal("invalid list produced a success or leaked content")
		}
		s.private(t, out.String()+diagnostics.String())
		s.clean(t)
	}
}
