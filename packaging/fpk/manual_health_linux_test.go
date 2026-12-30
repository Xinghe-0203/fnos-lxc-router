package main

import (
	"context"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestHealthPrivilegeBoundary(t *testing.T) {
	c := call{identity: fixture(), action: "status"}
	cmd := c.probeCommand(context.Background(), "1337")
	want := []string{"/usr/bin/setpriv", "--reuid=1234", "--regid=2345", "--clear-groups", "--bounding-set=-all", "--inh-caps=-all", "--ambient-caps=-all", "--no-new-privs",
		outer + "/router-root-ctl", "probe-manager", c.Dest, c.Data, "1337"}
	if !slices.Equal(cmd.Args, want) || !slices.Equal(cmd.Env, []string{safePath, "LC_ALL=C"}) || cmd.Dir != "/" || len(cmd.ExtraFiles) > 0 {
		t.Fatal("status child must run as package user with no inherited state")
	}
	for _, args := range [][]string{nil, {c.Dest, c.Data, "1"}, {c.Dest, c.Data, "0"}, {c.Dest, "/tmp", "123"}, {"/tmp", c.Data, "123"}, {c.Dest, c.Data, "333", "override"}} {
		if runProbe(args) != badProbe {
			t.Fatal("accepted unexpected probe arguments")
		}
	}
	if os.Geteuid() == 0 && runProbe([]string{c.Dest, c.Data, "1337"}) != badProbe {
		t.Fatal("root cannot run the package-side probe")
	}
}

// A real local Unix socket, no fnOS paths, health overrides or fake admin.
func healthFixture(t *testing.T, handler http.HandlerFunc) (string, string) {
	t.Helper()
	dir, err := os.MkdirTemp("", "fnr-h-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	state := dir + "/.manager"
	for _, d := range []string{state, dir + "/server"} {
		if err := os.Mkdir(d, 0700); err != nil {
			t.Fatal(err)
		}
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Symlink(exe, dir+"/server/router-manager"); err != nil {
		t.Fatal(err)
	}
	pid := strconv.Itoa(os.Getpid())
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		t.Fatal(err)
	}
	id := pid + " " + managerBirth(pid) + "\n"
	lease := "active " + strings.TrimSpace(string(boot)) + " aaaaaaaa-0000-0000-0000-000000000001 " + id
	for n, s := range map[string]string{"lock": "", "lifecycle": lease, "pid": id, "manager.log": ""} {
		if err := os.WriteFile(state+"/"+n, []byte(s), 0600); err != nil {
			t.Fatal(err)
		}
	}
	l, err := net.Listen("unix", filepath.Join(dir, "app.sock"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir+"/app.sock", 0600); err != nil {
		t.Fatal(err)
	}
	srv := http.Server{Handler: handler, ReadHeaderTimeout: time.Second}
	done := make(chan struct{})
	go func() { defer close(done); _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Close(); <-done })
	return dir, pid
}

func TestHealthGateway(t *testing.T) {
	for _, tc := range []struct{ httpCode, want int }{{403, 0}, {200, wrongResponse}, {500, wrongResponse}, {301, wrongResponse}, {401, wrongResponse}} {
		t.Run(strconv.Itoa(tc.httpCode), func(t *testing.T) {
			dir, peer := healthFixture(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "GET" || r.URL.Path != "/app/fnos-router/" || r.Host != "localhost" || r.Header.Get("X-Trim-Isadmin") != "" || r.Header.Get("Authorization") != "" {
					t.Error("probe sent a privileged or invalid request")
				}
				w.WriteHeader(tc.httpCode)
			})
			if got := probeManager(dir, dir, peer, time.Second); got != tc.want {
				t.Errorf("probe=%d, want %d", got, tc.want)
			}
			st, err := os.Lstat(dir + "/app.sock")
			if err != nil {
				t.Fatal(err)
			}
			if probeGateway(dir+"/app.sock", st, "2"+peer, time.Second) != wrongManager {
				t.Fatal("accepted another socket owner PID")
			}
		})
	}
}

func TestHealthConcurrent(t *testing.T) {
	dir, peer := healthFixture(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(403) })
	result := make(chan int, 12)
	for range cap(result) {
		go func() { result <- probeManager(dir, dir, peer, 2*time.Second) }()
	}
	for range cap(result) {
		if code := <-result; code != 0 {
			t.Errorf("concurrent probe: %d", code)
		}
	}
	f, e := os.Open(dir + "/.manager/lock")
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	if syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		t.Fatal("leaked status lock")
	}
	if probeManager(dir, dir, peer, time.Second) != busyManager {
		t.Fatal("ignored exclusive lock")
	}
}

func TestHealthRejectsStaleAndUnsafe(t *testing.T) {
	for _, tc := range []struct {
		name string
		want int
	}{
		{"ack", badLease}, {"birth", wrongManager}, {"missing", badLease}, {"symlink", badLease}, {"wrong-peer", wrongManager},
		{"pid-mode", badLease}, {"pid-link", badLease}, {"socket", badEndpoint}, {"phase", badLease}, {"boot", badLease}, {"run", badLease},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, peer := healthFixture(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(403) })
			state := dir + "/.manager/"
			ok := func(err error) {
				if err != nil {
					t.Fatal(err)
				}
			}
			b, err := os.ReadFile(state + "lifecycle")
			ok(err)
			parts := strings.Fields(string(b))
			switch tc.name {
			case "ack":
				ok(os.WriteFile(state+"stop.ack", nil, 0600))
			case "birth":
				parts[4] += "123"
				ok(os.WriteFile(state+"pid", []byte(peer+" "+parts[4]+"\n"), 0600))
			case "missing":
				ok(os.Remove(state + "lock"))
			case "symlink":
				ok(os.Rename(state+"pid", state+"original"))
				ok(os.Symlink("original", state+"pid"))
			case "wrong-peer":
				peer = "2" + peer
			case "pid-mode":
				ok(os.Chmod(state+"pid", 0644))
			case "pid-link":
				ok(os.Link(state+"pid", state+"copy"))
			case "socket":
				ok(os.Chmod(dir+"/app.sock", 0660))
			case "phase":
				parts[0] = "stop"
			case "boot":
				parts[1] = "00000000-0000-0000-0000-000000000000"
			case "run":
				parts[2] = "broken"
			}
			ok(os.WriteFile(state+"lifecycle", []byte(strings.Join(parts, " ")+"\n"), 0600))
			if code := probeManager(dir, dir, peer, time.Second); code != tc.want {
				t.Fatalf("unexpected stage %d", code)
			}
			if tc.name == "missing" && !missing(state+"lock") {
				t.Fatal("health check recreated state")
			}
		})
	}
}

func TestHealthStalledGatewayAndRecovery(t *testing.T) {
	release := make(chan struct{})
	dir, peer := healthFixture(t, func(w http.ResponseWriter, r *http.Request) {
		<-release
		w.WriteHeader(403)
	})
	got := probeManager(dir, dir, peer, 45*time.Millisecond)
	close(release)
	if got != gatewayTimeout {
		t.Fatal("stalled gateway was accepted", got)
	}
	if got = probeManager(dir, dir, peer, time.Second); got != 0 {
		t.Fatal("failed recovery", got)
	}
}

func TestHealthSocketReplaced(t *testing.T) {
	var path string
	ready := make(chan struct{})
	dir, peer := healthFixture(t, func(w http.ResponseWriter, r *http.Request) {
		<-ready
		if err := os.Rename(path, path+".old"); err != nil {
			t.Error(err)
		}
		w.WriteHeader(403)
	})
	path = dir + "/app.sock"
	close(ready)
	if got := probeManager(dir, dir, peer, time.Second); got != badEndpoint {
		t.Fatal("socket name changed", got)
	}
}
