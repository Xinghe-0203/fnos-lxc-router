package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"fnos-router/internal/lxcroot"
)

func TestArchivePageBeyondSocketCapacity(t *testing.T) {
	dir := t.TempDir()
	ids := []string{testArchiveID, "router-1111111111"}
	for i := range 421 {
		path := filepath.Join(dir, fmt.Sprintf("%s-%d.tar.gz", ids[i%2], 1700000000+i))
		if err := os.WriteFile(path, []byte("fixture"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []string{"", ids[0]} {
		want := 421
		if id != "" {
			want = 211
		}
		seen := map[string]bool{}
		for n := 1; ; n++ {
			page, err := listArchivePage(context.Background(), dir, id, n)
			if err != nil {
				t.Fatal(err)
			}
			if page.Page != n || page.Total != want || page.Bytes != int64(want*7) || len(page.Items) > lxcroot.ArchivePageSize {
				t.Fatal("wrong totals", page)
			}
			b, _ := json.Marshal(lxcroot.Result{Page: &page, OK: true})
			if len(b)+len(lxcroot.CommandPrefix) > lxcroot.MaxResponse {
				t.Fatal("oversized reply")
			}
			for _, item := range page.Items {
				if seen[item.Name] || (id != "" && item.Container != id) || item.SHA256 != "" || item.Version == "" {
					t.Fatal("wrong metadata", item)
				}
				seen[item.Name] = true
			}
			if page.Pages == n {
				break
			}
		}
		if len(seen) != want {
			t.Fatal("lost entries", len(seen))
		}
	}
}

func TestArchiveBudgetCannotOutliveClient(t *testing.T) {
	for _, op := range []string{"export", "restore", "snapshot", "import", "create"} {
		for _, left := range []time.Duration{lxcroot.ArchiveWait, 90 * time.Second, 2 * time.Second} {
			end := time.Now().Add(left)
			ctx, cancel := commandContext(context.Background(), lxcroot.Command{Op: op, DeadlineMS: end.UnixMilli()})
			deadline, _ := ctx.Deadline()
			if deadline.After(end.Add(-lxcroot.ReplyMargin+time.Millisecond)) || (left < lxcroot.ReplyMargin && ctx.Err() == nil) {
				t.Fatalf("operation %s permitted past budget %s", op, left)
			}
			cancel()
		}
	}
}

func TestExpiredCommitNeverReplacesTarget(t *testing.T) {
	parent := t.TempDir()
	target := filepath.Join(parent, "target")
	src := filepath.Join(parent, "source")
	if os.Mkdir(target, 0700) != nil || os.Mkdir(src, 0700) != nil || os.WriteFile(filepath.Join(target, "keep"), []byte("ok"), 0600) != nil {
		t.Fatal("fixture")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := replaceStoppedContainer(ctx, target, src); err == nil {
		t.Fatal("committed after cancellation")
	}
	if b, _ := os.ReadFile(filepath.Join(target, "keep")); string(b) != "ok" {
		t.Fatal("lost target")
	}
}

func TestRepeatedStartRequiresReadiness(t *testing.T) {
	for _, d := range []lxcroot.Diagnose{
		{State: "running", Problems: []string{"OVS link down"}},
		{State: "running", Problems: []string{"no IPv4"}},
		{State: "stopped"},
	} {
		if _, err := runningNetworkResult(d, nil); err == nil {
			t.Fatal("false positive")
		}
	}
	if state, err := runningNetworkResult(lxcroot.Diagnose{State: "running"}, nil); err != nil || state != "running" {
		t.Fatal(state, err)
	}
}
