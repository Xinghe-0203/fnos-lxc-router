package guest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// A synthetic BIOS disk. The kernel partition is intentionally also ext4.
// The data partition is not a provisioning target.
func fixture(squash bool) []byte {
	b := make([]byte, 64*512)
	b[510], b[511] = 0x55, 0xaa
	for i, start := range []uint32{8, 24, 40} {
		entry := b[446+16*i:]
		entry[4] = 0x83
		binary.LittleEndian.PutUint32(entry[8:], start)
		binary.LittleEndian.PutUint32(entry[12:], 16)
		binary.LittleEndian.PutUint16(b[start*512+1080:], 0xef53)
	}
	if squash {
		copy(b[24*512:], "hsqs")
	}
	return b
}
func files(t *testing.T, b []byte) (string, string) {
	t.Helper()
	dir := t.TempDir()
	src := filepath.Join(dir, "source.raw")
	if err := os.WriteFile(src, b, 0600); err != nil {
		t.Fatal(err)
	}
	return src, filepath.Join(dir, "disk0.raw")
}
func assertUnchanged(t *testing.T, path string, want []byte) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatal("unexpected file change", path, err)
	}
}
func assertNoOutput(t *testing.T, dest string) {
	t.Helper()
	if _, err := os.Lstat(dest); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unexpected output: %v", err)
	}
	assertClean(t, dest)
}
func assertClean(t *testing.T, dest string) {
	t.Helper()
	if paths, err := filepath.Glob(filepath.Join(filepath.Dir(dest), ".guest-*")); err != nil || len(paths) != 0 {
		t.Fatalf("staging files: %v", paths)
	}
}

func TestSquashfsRequiresIsolatedBoot(t *testing.T) {
	data := append(fixture(true), make([]byte, 2<<20)...)
	src, dest := files(t, data)
	ctx := context.Background()
	if err := Prepare(ctx, src, dest, lan()); !errors.Is(err, ErrManual) {
		t.Fatalf("not blocked: %v", err)
	}
	assertNoOutput(t, dest)
	if err := PrepareIsolated(ctx, src, dest, lan()); err != nil {
		t.Fatal(err)
	}
	assertUnchanged(t, src, data)
	assertUnchanged(t, dest, data)
	a, _ := os.Stat(src)
	b, _ := os.Stat(dest)
	if os.SameFile(a, b) || b.Mode().Perm() != 0600 {
		t.Error("disk is not a private copy")
	}
	if err := PrepareIsolated(ctx, src, dest, lan()); !errors.Is(err, os.ErrExist) {
		t.Error("existing disk not protected")
	}
	if err := PrepareIsolated(ctx, src, src, lan()); !errors.Is(err, os.ErrExist) {
		t.Error("source not protected")
	}
	assertClean(t, dest)
}

func TestRejectForeignOrDamagedImage(t *testing.T) {
	for name, mutate := range map[string]func([]byte){
		"badSignature":  func(p []byte) { p[511] = 0 },
		"qcow2":         func(p []byte) { copy(p, "QFI\xfb") },
		"gpt":           func(p []byte) { p[450] = 0xee },
		"overlap":       func(p []byte) { p[462+8] = 12 },
		"truncatedData": func(p []byte) { p[478+12] = 30 },
		"unknownRoot":   func(p []byte) { p[24*512+1080] = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			data := fixture(false)
			mutate(data)
			src, dest := files(t, data)
			if err := PrepareIsolated(context.Background(), src, dest, lan()); !errors.Is(err, errLayout) {
				t.Fatalf("expected layout error: %v", err)
			}
			assertUnchanged(t, src, data)
			assertNoOutput(t, dest)
		})
	}
}

const inspected = "ext4\ntrue\ntrue\ntrue\ntrue\ntrue\ntrue\nfalse\nDISTRIB_TARGET='x86/64'\n"

func TestOfflineProvisioning(t *testing.T) {
	for _, scenario := range []string{"ok", "wrongArchitecture", "symlink", "writeError", "badReadback", "cancelAfterWrite", "race", "noGuestfish"} {
		t.Run(scenario, func(t *testing.T) {
			data := fixture(false)
			src, dest := files(t, data)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			calls := 0
			fake := func(_ context.Context, args ...string) (string, error) {
				calls++
				stage := args[3]
				if args[1] != "--format=raw" || args[2] != "-a" || filepath.Dir(stage) != filepath.Dir(dest) || stage == src || stage == dest || !slices.Contains(args, "/dev/sda2") || slices.Contains(args, "/dev/sda1") || slices.Contains(args, "/dev/sda3") || slices.Contains(args, "--network") {
					t.Fatalf("unsafe arguments: %q", args)
				}
				switch calls {
				case 1:
					if args[0] != "--ro" || !slices.Contains(args, "mount-ro") {
						t.Fatal("no read-only inspection")
					}
					assertUnchanged(t, stage, data)
					switch scenario {
					case "wrongArchitecture":
						return strings.Replace(inspected, "x86/64", "armvirt/64", 1), nil
					case "symlink":
						return strings.Replace(inspected, "false", "true", 1), nil
					case "noGuestfish":
						return "", ErrManual
					}
					return inspected, nil
				case 2:
					if args[0] != "--rw" || !slices.Contains(args, dhcpFile) || !slices.Contains(args, networkFile(lan())) || !slices.Contains(args, "sync") {
						t.Fatal("incorrect writes")
					}
					if scenario == "writeError" {
						return "", errors.New("test write failure")
					}
					if scenario == "cancelAfterWrite" {
						cancel()
					}
					return "", nil
				case 3:
					if args[0] != "--ro" || !slices.Contains(args, "checksum") {
						t.Fatal("no independent verification")
					}
					if scenario == "badReadback" {
						return "stale hashes", nil
					}
					if scenario == "race" {
						if err := os.WriteFile(dest, []byte("other"), 0600); err != nil {
							t.Fatal(err)
						}
					}
					return fmt.Sprintf("%x\n%x\n", sha256.Sum256([]byte(dhcpFile)), sha256.Sum256([]byte(networkFile(lan())))), nil
				}
				t.Fatal("unexpected guestfish call")
				return "", nil
			}
			err := prepare(ctx, src, dest, lan(), fake)
			assertUnchanged(t, src, data)
			if scenario == "ok" {
				if err != nil || calls != 3 {
					t.Fatalf("provision failed: calls=%d err=%v", calls, err)
				}
				assertUnchanged(t, dest, data)
				assertClean(t, dest)
				return
			}
			if err == nil {
				t.Error("failed open")
			}
			if errors.Is(err, ErrManual) != (scenario == "noGuestfish") {
				t.Errorf("incorrect fallback: %v", err)
			}
			if (scenario == "wrongArchitecture" || scenario == "symlink" || scenario == "noGuestfish") && calls != 1 {
				t.Error("attempted unsafe write")
			}
			if scenario == "race" {
				assertUnchanged(t, dest, []byte("other"))
				assertClean(t, dest)
			} else {
				assertNoOutput(t, dest)
			}
		})
	}
}

func TestCancellationAndSymlinks(t *testing.T) {
	src, dest := files(t, fixture(false))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := PrepareIsolated(ctx, src, dest, lan()); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	link := src + ".link"
	if err := os.Symlink(src, link); err != nil {
		t.Skip("symlinks not supported")
	}
	if err := PrepareIsolated(context.Background(), link, dest, lan()); err == nil {
		t.Fatal("followed source symlink")
	}
	assertNoOutput(t, dest)
	if err := os.Symlink(src, dest); err != nil {
		t.Fatal(err)
	}
	if err := PrepareIsolated(context.Background(), src, dest, lan()); !errors.Is(err, os.ErrExist) {
		t.Error("followed destination symlink")
	}
	assertUnchanged(t, src, fixture(false))
}

// Map only the synthetic firmware header blocks to their expected offsets.
// Access to any other partition is a test failure, not a sparse multi-GiB file.
type headerBlocks map[int64][]byte

func (m headerBlocks) ReadAt(p []byte, offset int64) (int, error) {
	if len(m[offset]) != len(p) {
		return 0, errors.New("unexpected partition read")
	}
	return copy(p, m[offset]), nil
}

// The streamed 25.12.6-2026112721 BIOS build has a third data partition.
// Only its layout is simulated; no firmware is included or booted.
func TestIStoreLegacyLayout(t *testing.T) {
	var header [512]byte
	header[446], header[510], header[511] = 0x80, 0x55, 0xaa
	for i, p := range [][2]uint32{{512, 262144}, {263168, 524288}, {787968, 4194304}} {
		entry := header[446+16*i:]
		entry[4] = 0x83
		binary.LittleEndian.PutUint32(entry[8:], p[0])
		binary.LittleEndian.PutUint32(entry[12:], p[1])
	}
	super := make([]byte, 2048)
	copy(super, "hsqs")
	image := headerBlocks{0: header[:], 263168 * 512: super}
	squash, err := inspectRaw(image, 2550923264)
	if err != nil || !squash {
		t.Fatalf("unexpected layout: squash=%v err=%v", squash, err)
	}
}
