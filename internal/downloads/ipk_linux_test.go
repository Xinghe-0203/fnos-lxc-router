package downloads

import (
	"bytes"
	"context"
	"errors"
	"os"
	"testing"
)

func TestReadPinnedIPK(t *testing.T) {
	m := New(t.TempDir())
	m.client = nil
	ctx := t.Context()
	for _, id := range []string{"openclash-apk", "local-rootfs-x86-64", "../../tmp", "istoreos-x86-64"} {
		if b, err := m.ReadPinnedIPK(ctx, id); b != "" || !errors.Is(err, ErrUnknown) {
			t.Fatalf("%s unexpectedly read: %v", id, err)
		}
	}
	a := Ruby24Packages()[0]
	data := []byte("fixture bytes, no binary package")
	a.SHA256 = digest(data)
	a.Size = int64(len(data))
	m.items = []Artifact{a}
	if _, err := m.ReadPinnedIPK(ctx, a.ID); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	path, err := m.Import(ctx, a.ID, "", bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.begin(a.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := m.ReadPinnedIPK(ctx, a.ID); !errors.Is(err, ErrBusy) {
		t.Fatal(err)
	}
	m.end(a.ID)
	captured, err := m.ReadPinnedIPK(ctx, a.ID)
	if err != nil || captured != string(data) {
		t.Fatal("snapshot mismatch", err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := m.ReadPinnedIPK(canceled, a.ID); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	data[0] ^= 1
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if captured == string(data) {
		t.Fatal("snapshot changed with underlying cache")
	}
	if s, err := m.ReadPinnedIPK(ctx, a.ID); s != "" || !errors.Is(err, ErrChecksum) {
		t.Fatal("read bad digest", err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("absent", path); err != nil {
		t.Fatal(err)
	}
	if _, err := m.ReadPinnedIPK(ctx, a.ID); err == nil || errors.Is(err, os.ErrNotExist) {
		t.Fatal("followed symlink")
	}
}
