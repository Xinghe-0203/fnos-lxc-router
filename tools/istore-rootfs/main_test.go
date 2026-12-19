package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"fnos-router/internal/downloads"
)

func TestWindowBoundaries(t *testing.T) {
	for chunk := 1; chunk < 28; chunk++ {
		var result bytes.Buffer
		w := &window{start: 5, size: 8, dst: &result}
		src := []byte("boot!rootfs!!paddinguserdata")
		for len(src) > 0 {
			n := min(chunk, len(src))
			if wrote, err := w.Write(src[:n]); err != nil || wrote != n {
				t.Fatal(wrote, err)
			}
			src = src[n:]
		}
		if result.String() != "rootfs!!" {
			t.Fatal(chunk, result.String())
		}
	}
	sink := &window{start: 1, size: 2, dst: shortSink{}}
	if _, err := sink.Write([]byte("abc")); !errors.Is(err, io.ErrShortWrite) {
		t.Fatal(err)
	}
}

type shortSink struct{}

func (shortSink) Write([]byte) (int, error) { return 0, nil }

func rawFixture(t *testing.T, alter func([]tar.Header)) ([]byte, profile) {
	t.Helper()
	entries := []tar.Header{{Name: "./dev/console", Typeflag: tar.TypeChar, Devmajor: 5, Devminor: 1, Mode: 0600},
		{Name: "./bin/sh", Typeflag: tar.TypeSymlink, Linkname: "busybox", Mode: 0777},
		{Name: "./etc/version", Typeflag: tar.TypeReg, Size: 3, Mode: 0644}}
	for _, base := range strings.Fields("chage chfn chsh expiry gpasswd newgidmap newgrp newuidmap passwd su") {
		entries = append(entries, tar.Header{Name: "./usr/bin/" + base, Typeflag: tar.TypeReg, Mode: 04755})
	}
	if alter != nil {
		alter(entries)
	}
	var buf bytes.Buffer
	w := tar.NewWriter(&buf)
	for _, h := range entries {
		if err := w.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if h.Size != 0 {
			if _, err := w.Write([]byte("abc")); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes(), profile{tarSize: int64(buf.Len()), tarHash: fmt.Sprintf("%x", sha256.Sum256(buf.Bytes())), entries: len(entries)}
}
func TestOnlyAuditedChanges(t *testing.T) {
	b, p := rawFixture(t, nil)
	convertOnce := func() []byte {
		var out bytes.Buffer
		if err := convert(t.Context(), t.TempDir(), p, bytes.NewReader(b), &out); err != nil {
			t.Fatal(err)
		}
		return out.Bytes()
	}
	first := convertOnce()
	if !bytes.Equal(first, convertOnce()) {
		t.Fatal("non-deterministic archive")
	}
	g, err := gzip.NewReader(bytes.NewReader(first))
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	r := tar.NewReader(g)
	count := 0
	for {
		h, err := r.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if h.Typeflag == tar.TypeChar || h.Mode&06000 != 0 {
			t.Fatal(h.Name, h.Mode)
		}
		if strings.HasPrefix(h.Name, "./usr/bin/") && h.Mode != 0755 {
			t.Fatal(h.Name, h.Mode)
		}
		if h.Name == "./bin/sh" && h.Linkname != "busybox" {
			t.Fatal(h.Linkname)
		}
		if h.Name == "./etc/version" {
			data, err := io.ReadAll(r)
			if err != nil || string(data) != "abc" {
				t.Fatal(err, string(data))
			}
		}
		count++
	}
	if count != p.entries-1 {
		t.Fatal(count)
	}
}
func TestConversionFailClosed(t *testing.T) {
	b, p := rawFixture(t, nil)
	tampered := bytes.Clone(b)
	tampered[0] ^= 1
	for _, input := range [][]byte{b[:len(b)-1], append(bytes.Clone(b), 0), tampered} {
		var buf bytes.Buffer
		err := convert(t.Context(), t.TempDir(), p, bytes.NewReader(input), &buf)
		if err == nil || buf.Len() != 0 {
			t.Fatal("parsed unverified stream", err)
		}
	}
	for name, alter := range map[string]func([]tar.Header){
		"unexpected-device": func(f []tar.Header) { f[0].Devminor = 2 },
		"symlink-device":    func(f []tar.Header) { f[0].Typeflag = tar.TypeSymlink },
		"extra-special":     func(f []tar.Header) { f[1].Typeflag = tar.TypeFifo; f[1].Linkname = "" },
		"unexpected-setuid": func(f []tar.Header) { f[3].Name = "./usr/bin/unknown" },
		"missing-setuid":    func(f []tar.Header) { f[4].Mode = 0755 },
		"duplicate-setuid":  func(f []tar.Header) { f[5].Name = f[6].Name },
	} {
		t.Run(name, func(t *testing.T) {
			data, record := rawFixture(t, alter)
			if err := convert(t.Context(), t.TempDir(), record, bytes.NewReader(data), io.Discard); err == nil {
				t.Fatal("accepted invalid profile")
			}
		})
	}
}
func TestPrepareRejectsInputAndNeverOverwrites(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "invalid")
	out := filepath.Join(dir, "candidate.squashfs")
	if err := os.WriteFile(src, []byte("wrong"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(src, src+"-link"); err != nil {
		t.Fatal(err)
	}
	const id = "istoreos-x86-64"
	for _, c := range [][4]string{
		{"unknown", "squashfs", src, out},
		{id, "squashfs", src + "-link", out},
		{id, "squashfs", src, out},
		{id, "rootfs", src, out},
		{id, "rootfs", src, out + ".tar.gz"},
		{id, "squashfs", "-", out},
	} {
		if _, err := prepare(t.Context(), c[0], c[1], c[2], c[3]); err == nil {
			t.Fatal(c)
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 2 {
		t.Fatalf("leftover files: %v %v", entries, err)
	}
	if err := os.Symlink(src, out); err != nil {
		t.Fatal(err)
	}
	if _, err := prepare(t.Context(), id, "squashfs", src, out); !errors.Is(err, os.ErrExist) {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(src); err != nil || string(data) != "wrong" {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := prepare(ctx, id, "rootfs", src, out+".tar.gz"); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

// Real pinned files are supplied by an operator; ordinary tests stay offline.
func TestOfficialInputs(t *testing.T) {
	for id, version := range map[string]string{"istoreos-x86-64": "25", "istoreos-24-x86-64": "24"} {
		for stage, suffix := range map[string]string{"squashfs": "FIXTURE", "rootfs": "RAW_TAR"} {
			t.Run(version+"-"+stage, func(t *testing.T) {
				env := "ISTOREOS_" + version + "_" + suffix
				src := os.Getenv(env)
				if src == "" {
					t.Skip("set " + env + " to a local fixture")
				}
				dir := t.TempDir()
				out := filepath.Join(dir, "candidate.squashfs")
				if stage == "rootfs" {
					out = filepath.Join(dir, "candidate.tar.gz")
				}
				hash, err := prepare(t.Context(), id, stage, src, out)
				if err != nil {
					t.Fatal(err)
				}
				st, err := os.Stat(out)
				if err != nil || st.Mode().Perm() != 0600 {
					t.Fatal(st, err)
				}
				t.Logf("bytes=%d sha256=%s", st.Size(), hash)
				if stage == "squashfs" {
					if hash != profiles[id].sqHash || st.Size() != profiles[id].sqSize {
						t.Fatal("mismatched SquashFS")
					}
					return
				}
				m := downloads.New(filepath.Join(dir, "readback"))
				f, err := os.Open(out)
				if err != nil {
					t.Fatal(err)
				}
				defer f.Close()
				const local = "local-rootfs-x86-64"
				if _, err := m.Import(t.Context(), local, hash, f); err != nil {
					t.Fatal(err)
				}
				g, err := m.OpenRootFS(t.Context(), local)
				if err != nil {
					t.Fatal(err)
				}
				defer g.Close()
				got := sha256.New()
				if _, err := io.Copy(got, g); err != nil || fmt.Sprintf("%x", got.Sum(nil)) != hash {
					t.Fatal("read-back mismatch", err)
				}
			})
		}
	}
}
