package lxcmigrate

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	prng "math/rand"
	"os"
	"testing"
)

// Opt-in only: use -benchtime=1x. About 200 MiB of temporary disk is needed.
// The low-memory exercise covers the full synthetic byte path; Incus itself
// and NAS throughput are not measured. No guest files are extracted.
func BenchmarkPortableStream(b *testing.B) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	store := Store{Dir: b.TempDir()}
	if err := os.Chmod(store.Dir, 0700); err != nil {
		b.Fatal(err)
	}
	outer, err := os.CreateTemp(b.TempDir(), "transfer-")
	if err != nil {
		b.Fatal(err)
	}
	defer outer.Close()
	prefix := tarData(b, files())
	prefix = prefix[:len(prefix)-1024] // add generated members before the two end blocks
	source := sha256.New()
	export := func(_ context.Context, _ []string, w io.Writer) error {
		gz, err := gzip.NewWriterLevel(io.MultiWriter(w, source), gzip.BestSpeed)
		if err != nil {
			return err
		}
		if _, err := gz.Write(prefix); err != nil {
			return err
		}
		tw := tar.NewWriter(gz)
		const blob = 96 << 20
		if err := tw.WriteHeader(header("backup/data/volume/synthetic.db", blob)); err != nil {
			return err
		}
		// Deterministic, non-secret data: don't let trivial compression hide buffering.
		if _, err := io.CopyN(tw, prng.New(prng.NewSource(123)), blob); err != nil {
			return err
		}
		const rule = "rules: []\n"
		for i := range 32768 {
			name := fmt.Sprintf("backup/config/volume/rule-%08d", i)
			if err := tw.WriteHeader(header(name, int64(len(rule)))); err != nil {
				return err
			}
			if _, err := io.WriteString(tw, rule); err != nil {
				return err
			}
		}
		if err := tw.Close(); err != nil {
			return err
		}
		return gz.Close()
	}
	for b.Loop() {
		source.Reset()
		if err := outer.Truncate(0); err != nil {
			b.Fatal(err)
		}
		if _, err := outer.Seek(0, io.SeekStart); err != nil {
			b.Fatal(err)
		}
		m, err := store.Export(b.Context(), capture(), key, export, outer)
		if err != nil {
			b.Fatal(err)
		}
		if m.SHA256 != hex.EncodeToString(source.Sum(nil)) {
			b.Fatal("export bytes changed")
		}
		if _, err := outer.Seek(0, io.SeekStart); err != nil {
			b.Fatal(err)
		}
		v, err := store.Verify(b.Context(), outer, pub)
		if err != nil {
			b.Fatal(err)
		}
		p, err := v.Preflight(receiver())
		if err != nil {
			v.Close()
			b.Fatal(err)
		}
		received := sha256.New()
		_, err = v.Restore(b.Context(), Approval{Reference: p.Reference, ApproveOffline: true}, probe,
			func(_ context.Context, _ []string, r io.Reader) (Instance, error) {
				_, err := io.Copy(received, r)
				return restored(), err
			})
		v.Close()
		if err != nil || hex.EncodeToString(received.Sum(nil)) != m.SHA256 {
			b.Fatal("readback mismatch", err)
		}
		b.SetBytes(m.NativeBytes)
		b.ReportMetric(float64(m.ExpandedBytes), "expanded-bytes/op")
	}
}
