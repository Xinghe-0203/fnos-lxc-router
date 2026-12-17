package lxclinks

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestClosedGroupContinuity(t *testing.T) {
	for _, act := range []string{"stable", "outside-before", "outside-after", "moved-inode", "missing", "duplicate", "cancel", "mode", "symlink-group", "changed-mount"} {
		t.Run(act, func(t *testing.T) {
			root := t.TempDir()
			a, b, out := filepath.Join(root, "a"), filepath.Join(root, "b"), filepath.Join(t.TempDir(), "foreign")
			d, e := os.Open(root)
			must(t, e)
			defer d.Close()
			must(t, os.WriteFile(a, []byte("test"), 0600))
			must(t, os.Link(a, b))
			switch act {
			case "outside-before":
				must(t, os.Link(a, out))
			case "symlink-group":
				must(t, os.Symlink("a", filepath.Join(root, "link")))
				must(t, os.Link(filepath.Join(root, "link"), filepath.Join(root, "other-link")))
			}
			info, e := os.Lstat(a)
			must(t, e)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var groups Tracker
			first, ok := groups.Observe(ctx, d, "a", info)
			if act == "outside-before" || act == "symlink-group" {
				if ok {
					t.Fatal("unsafe group read before census")
				}
				return
			}
			if !ok || first != "" {
				t.Fatal("first member")
			}
			if act == "duplicate" {
				if _, ok = groups.Observe(ctx, d, "a", info); ok {
					t.Fatal("recounted a name")
				}
				return
			}
			if act != "missing" {
				if target, ok := groups.Observe(ctx, d, "b", info); !ok || target != "a" {
					t.Fatal("second member")
				}
			}
			switch act {
			case "outside-after":
				must(t, os.Link(a, out))
			case "moved-inode":
				must(t, os.Rename(b, out))
				must(t, os.WriteFile(b, []byte("test"), 0600))
			case "cancel":
				cancel()
			case "mode":
				must(t, os.Chmod(a, 0644))
			case "changed-mount":
				groups.mount++ // simulate an inconsistent metadata read, no mount operation
			}
			if groups.Complete(ctx, d) != (act == "stable") {
				t.Fatal("late topology change not detected")
			}
			names, err := d.Readdirnames(-1)
			must(t, err)
			if len(names) != 2 {
				t.Fatal("census moved caller's directory offset")
			}
		})
	}
}
