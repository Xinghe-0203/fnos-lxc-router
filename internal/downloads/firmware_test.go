package downloads

import (
	"bufio"
	"bytes"
	"io"
	"os"
	"testing"
)

func TestDiskTailRequiresExactReleaseRecord(t *testing.T) {
	m := New(t.TempDir())
	a, _ := m.find("istoreos-24-x86-64")
	fake := make([]byte, 532)
	copy(fake[516:], "FWx0")
	fake[530], fake[531] = 2, 20
	for _, data := range [][]byte{nil, fake[:531], fake, append(bytes.Clone(fake), 1)} {
		if err := checkDiskTail(a, bufio.NewReader(bytes.NewReader(data))); err == nil {
			t.Fatalf("accepted invalid firmware trailer of %d bytes", len(data))
		}
	}
	for _, id := range []string{"local-x86-64", "istoreos-x86-64"} {
		b, _ := m.find(id)
		b.SHA256 = a.SHA256
		if err := checkDiskTail(b, bufio.NewReader(bytes.NewReader(nil))); err != nil {
			t.Fatal(err)
		}
		if err := checkDiskTail(b, bufio.NewReader(bytes.NewReader(fake))); err == nil {
			t.Fatalf("%s accepted extra bytes", id)
		}
	}
}

// Local test only: import the complete, pinned compressed image, then read
// through gzip EOF and the release-specific trailer without writing a disk.
func TestOfficialFirmwareDisk(t *testing.T) {
	for id, env := range map[string]string{"istoreos-24-x86-64": "ISTOREOS_24_FIXTURE", "istoreos-x86-64": "ISTOREOS_25_FIXTURE"} {
		t.Run(id, func(t *testing.T) {
			path := os.Getenv(env)
			if path == "" {
				t.Skip("set " + env + " to the pinned Legacy .img.gz")
			}
			f, err := os.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			m := New(t.TempDir())
			if _, err := m.Import(t.Context(), id, "", f); err != nil {
				t.Fatal(err)
			}
			if err := m.Extract(t.Context(), id, io.Discard); err != nil {
				t.Fatal(err)
			}
		})
	}
}
