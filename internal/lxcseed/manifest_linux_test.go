package lxcseed

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

const exampleManifest = `{"version":1,"sourceSHA256":"` + SourceSHA256 + `","uidBase":131072,"gidBase":262144,"network":{"mac":"02:ab:cd:10:20:30","addressMode":"dhcp"}}`

func TestOneProtectedRequest(t *testing.T) {
	for _, data := range []string{exampleManifest, "\n " + strings.ReplaceAll(exampleManifest, ",", ",\n  ") + " \n"} {
		r, e := parseManifest([]byte(data))
		must(t, e)
		if r.UIDBase != 131072 || r.GIDBase != 262144 || r.Network.AddressMode != "dhcp" || r.Network.MAC != "02:ab:cd:10:20:30" {
			t.Fatal("wrong request")
		}
	}
	static := strings.Replace(exampleManifest, `"dhcp"`, `"static","address":"192.168.50.2/24","gateway":"192.168.50.1","dns":["192.168.50.1","1.1.1.1"]`, 1)
	r, e := parseManifest([]byte(static))
	must(t, e)
	if len(r.Network.DNS) != 2 || r.Network.DNS[1] != "1.1.1.1" {
		t.Fatal("lost DNS order")
	}
	for name, data := range map[string]string{
		"empty": "", "overlong": strings.Repeat(" ", manifestLimit) + exampleManifest,
		"trailing": exampleManifest + " {}", "multiple": exampleManifest + "\n" + exampleManifest,
		"bom": "\ufeff" + exampleManifest, "array": "[" + exampleManifest + "]", "null": "null",
		"bad-json":         exampleManifest[:len(exampleManifest)-1],
		"version":          strings.Replace(exampleManifest, "version\":1", "version\":2", 1),
		"source":           strings.Replace(exampleManifest, SourceSHA256, archiveSHA256, 1),
		"unknown":          strings.Replace(exampleManifest, "{", `{"path":"/tmp/local",`, 1),
		"pin-from-file":    strings.Replace(exampleManifest, "{", `{"approved":true,`, 1),
		"runtime-action":   strings.Replace(exampleManifest, "{", `{"action":"start",`, 1),
		"nic-field":        strings.Replace(exampleManifest, `"mac"`, `"bridge":"br0","mac"`, 1),
		"duplicate":        strings.Replace(exampleManifest, "{", `{"version":2,`, 1),
		"nested-duplicate": strings.Replace(exampleManifest, `"mac"`, `"mac":"aa:bb:cc:dd:ee:ff","mac"`, 1),
		"case":             strings.Replace(exampleManifest, "uidBase", "UIDBASE", 1),
		"number":           strings.Replace(exampleManifest, "131072", "131072.0", 1),
		"negative":         strings.Replace(exampleManifest, "131072", "-1", 1),
		"ranges":           strings.Replace(exampleManifest, "131072", "1", 1),
		"escaped":          strings.Replace(exampleManifest, "uidBase", `uid\u0042ase`, 1),
		"reordered":        strings.Replace(exampleManifest, `"uidBase":131072,"gidBase":262144`, `"gidBase":262144,"uidBase":131072`, 1),
		"null-dns":         strings.Replace(exampleManifest, `"dhcp"`, `"dhcp","dns":null`, 1),
		"extra-blank":      strings.Replace(exampleManifest, `"dhcp"`, `"dhcp","gateway":""`, 1),
		"noncanonical-mac": strings.Replace(exampleManifest, "ab:cd", "AB:CD", 1),
		"self":             strings.Replace(static, "192.168.50.1", "192.168.50.2", 1),
	} {
		t.Run(name, func(t *testing.T) {
			if _, e := parseManifest([]byte(data)); e != ErrRequest {
				t.Fatal("invalid input accepted")
			}
		})
	}
}

func TestManifestBoundToBothPrivateFiles(t *testing.T) {
	l := sandbox(t)
	seed := seedPath(l)
	sparseFile(t, seed)
	req := filepath.Join(filepath.Dir(seed), manifestFile)
	must(t, os.WriteFile(req, []byte(exampleManifest), 0400))
	r, stamp, e := l.manifest()
	must(t, e)
	if stamp == [32]byte{} {
		t.Fatal("missing generation")
	}
	_, same, e := l.manifest()
	must(t, e)
	if stamp != same {
		t.Fatal("unstable identity")
	}
	if _, e = l.inspect(context.Background(), r); e != ErrSeed {
		t.Fatal("manifest alone trusted unverified bytes")
	}
	must(t, os.Rename(req, req+".old"))
	must(t, os.WriteFile(req, []byte(exampleManifest), 0400))
	_, next, e := l.manifest()
	must(t, e)
	if next == same {
		t.Fatal("identical request on new inode not detected")
	}
	must(t, os.Rename(seed, seed+".old"))
	sparseFile(t, seed)
	_, newSeed, e := l.manifest()
	must(t, e)
	if newSeed == next {
		t.Fatal("replaced source not detected")
	}
	if os.Geteuid() != 0 {
		if _, _, e := Manifest(); e != ErrLocal {
			t.Fatal("unprivileged request")
		}
	}
}

func TestManifestRejectsUntrustedInputs(t *testing.T) {
	for _, kind := range []string{"missing", "empty", "oversize", "symlink", "hardlink", "fifo", "owner", "mode", "parent", "seed", "bad-json", "ancestor-link"} {
		t.Run(kind, func(t *testing.T) {
			l := sandbox(t)
			seed := seedPath(l)
			sparseFile(t, seed)
			dir := filepath.Dir(seed)
			path := filepath.Join(dir, manifestFile)
			switch kind {
			case "missing":
			case "empty":
				must(t, os.WriteFile(path, nil, 0400))
			case "oversize":
				must(t, os.WriteFile(path, make([]byte, manifestLimit+1), 0400))
			case "bad-json":
				must(t, os.WriteFile(path, []byte("{"), 0400))
			case "symlink":
				must(t, os.WriteFile(path+".data", []byte(exampleManifest), 0400))
				must(t, os.Symlink(path+".data", path))
			case "fifo":
				must(t, syscall.Mkfifo(path, 0400))
			default:
				must(t, os.WriteFile(path, []byte(exampleManifest), 0400))
				switch kind {
				case "hardlink":
					must(t, os.Link(path, path+".linked"))
				case "owner":
					l.admin.uid++
				case "mode":
					must(t, os.Chmod(path, 0600))
				case "parent":
					must(t, os.Chmod(dir, 0755))
				case "seed":
					must(t, os.Chmod(seed, 0600))
				case "ancestor-link":
					must(t, os.Rename(dir, dir+".old"))
					must(t, os.Symlink(dir+".old", dir))
				}
			}
			if _, stamp, e := l.manifest(); e == nil || stamp != [32]byte{} {
				t.Fatal("trusted invalid input")
			}
		})
	}
}

func TestPinnedFixtureManifestReview(t *testing.T) {
	b := fixture(t)
	l := sandbox(t)
	seed := seedPath(l)
	must(t, os.WriteFile(seed, b, 0400))
	must(t, os.WriteFile(filepath.Join(filepath.Dir(seed), manifestFile), []byte(exampleManifest), 0400))
	r, stamp, e := l.manifest()
	must(t, e)
	p, e := l.inspect(context.Background(), r)
	must(t, e)
	_, next, e := l.manifest()
	must(t, e)
	if next != stamp || p.recipe.Fingerprint() == SourceSHA256 || p.recipe.UIDBase != 131072 || p.recipe.GIDBase != 262144 {
		t.Fatal("review changed protected request")
	}
}
