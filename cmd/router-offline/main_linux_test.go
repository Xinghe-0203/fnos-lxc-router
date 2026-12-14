package main

import (
	"bytes"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"fnos-router/internal/offlinejournal"
)

func TestStatusCLIIsLocalAdminOnly(t *testing.T) {
	id := strings.Repeat("a", 32)
	for _, args := range [][]string{{"status"}, {"status", id, "--clear"}, {"status", id, "--root", t.TempDir()}} {
		if err := execute(args); err == nil || err.Error() != help {
			t.Fatal("unexpected flag accepted")
		}
	}
	if os.Getuid() != 0 || os.Geteuid() != 0 {
		if err := execute([]string{"status", id}); err == nil || !strings.Contains(err.Error(), "本地管理员") {
			t.Fatal("ordinary user reached the journal")
		}
	}
}

func TestStatusCLIReportsOnlyLocalBinding(t *testing.T) {
	root := filepath.Join(t.TempDir(), "ledger")
	s, err := offlinejournal.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	id, err := s.Reserve(strings.Repeat("a", 64), "private-pool")
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := writeStatus(&out, root, id); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"source": "local-journal", "runtime": "not-checked", "id": id, "binding": "reserved"}
	var got map[string]string
	if json.Unmarshal(out.Bytes(), &got) != nil || !maps.Equal(got, want) {
		t.Fatal("unsafe or ambiguous status output")
	}
	out.Reset()
	if err := writeStatus(&out, root, "../"+id); err == nil || out.Len() != 0 {
		t.Fatal("printed unverified data")
	}
}
