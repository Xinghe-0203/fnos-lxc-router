package main

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"fnos-router/internal/lxcroot"
)

func TestArchiveJobAdmissionAndReplay(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := &Server{jobContext: ctx, jobs: map[string]*Job{}}
	spec := Job{Target: "router-0123456789", Kind: "lxc-restore", operation: strings.Repeat("a", 32), selection: "snapshot-a"}
	resume := make(chan struct{})
	run := func(ctx context.Context, j *Job) (string, error) {
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-resume:
		}
		return "", lxcroot.ErrUnconfirmed
	}
	if !s.beginInstanceWrite(spec.Target) {
		t.Fatal("initial write blocked")
	}
	if _, err := s.launchJob(spec, run); err == nil {
		t.Fatal("archive raced edit")
	}
	s.endInstanceWrite(spec.Target)
	j, err := s.launchJob(spec, run)
	if err != nil || j.Status != "running" || j.Target != spec.Target || j.Started == 0 {
		t.Fatal(j, err)
	}
	if s.beginInstanceWrite(spec.Target) {
		t.Fatal("edit raced archive")
	}
	if replay, err := s.launchJob(spec, run); err != nil || replay.ID != j.ID {
		t.Fatal("lost idempotency", err)
	}
	changed := spec
	changed.selection = "snapshot-b"
	if _, err := s.launchJob(changed, run); err == nil {
		t.Fatal("reused operation for different snapshot")
	}
	changed.operation = ""
	if _, err := s.launchJob(changed, run); err == nil {
		t.Fatal("concurrent write accepted")
	}
	if pending := s.archiveJobs(); len(pending) != 1 || pending[0].ID != j.ID {
		t.Fatal("job missing after refresh")
	}
	close(resume)
	select {
	case <-j.finished:
	case <-time.After(3 * time.Second):
		t.Fatal("lost job")
	}
	info, ok := s.jobInfo(j.ID)
	if !ok || info.Status != "unconfirmed" {
		t.Fatal(info)
	}
	if replay, err := s.launchJob(spec, run); err != nil || replay.ID != j.ID || replay.Status != "unconfirmed" {
		t.Fatal("late replay", err)
	}
	if !s.beginInstanceWrite(spec.Target) {
		t.Fatal("stuck gate")
	}
	s.endInstanceWrite(spec.Target)
}

func TestRestoreHTTPRequiresSnapshotDigestAndOwner(t *testing.T) {
	s := &Server{cfg: Config{Runtime: "lxc", fpk: true}}
	const id = "router-0123456789"
	const name = id + "-1700000000.tar.gz"
	for _, body := range []string{
		`{"snapshot":"` + name + `"}`,
		`{"snapshot":"` + name + `","sha256":"abc"}`,
		`{"snapshot":"router-1123456789-1700000000.tar.gz","sha256":"` + strings.Repeat("a", 64) + `"}`,
	} {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
		s.lxcArchiveJob(w, req, id, "restore")
		if w.Code != 400 {
			t.Errorf("%d: %s", w.Code, w.Body.String())
		}
	}
}

func TestLazyArchiveDigestBindsSelection(t *testing.T) {
	name := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(name, []byte("one"), 0600); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(name)
	if err != nil {
		t.Fatal(err)
	}
	version := lxcroot.ArchiveVersion(fi)
	sum, err := selectedDigest(context.Background(), name, version)
	if err != nil || sum != fmt.Sprintf("%x", sha256.Sum256([]byte("one"))) {
		t.Fatal(sum, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := selectedDigest(ctx, name, version); err == nil {
		t.Fatal("ignored cancellation")
	}
	if err := os.WriteFile(name+".new", []byte("two"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(name+".new", name); err != nil {
		t.Fatal(err)
	}
	if _, err := selectedDigest(context.Background(), name, version); err == nil {
		t.Fatal("replacement matched old selection")
	}
}

func TestArchiveQuery(t *testing.T) {
	for _, raw := range []string{"kind=other", "kind=exports&kind=snapshots", "container=bad", "page=-2", "page=0", "page=one", "page=2&other=1"} {
		query, _ := url.ParseQuery(raw)
		if _, _, _, ok := archiveQuery(query); ok {
			t.Error("accepted", raw)
		}
	}
	query, _ := url.ParseQuery("kind=snapshots&container=router-0123456789&page=7")
	kind, id, page, ok := archiveQuery(query)
	if !ok || kind != "snapshots" || id != "router-0123456789" || page != 7 {
		t.Fatal(kind, id, page, ok)
	}
}
