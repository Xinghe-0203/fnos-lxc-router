package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestGuestShutdownAfterRepeatedBoot(t *testing.T) {
	dir := t.TempDir()
	script := strings.NewReplacer("/tmp/.fnos-rcs-done", dir+"/mark", "/etc/rc.d/", dir+"/").Replace(guestRCS)
	for _, file := range []string{"S90probe", "K90probe"} {
		if err := os.WriteFile(filepath.Join(dir, file), []byte("#!/bin/sh\necho \"$1\" >> "+dir+"/events\n"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	for _, op := range []string{"S", "S", "K", "S", "K"} {
		if out, err := exec.Command("/bin/sh", "-c", script, "rcS", op).CombinedOutput(); err != nil {
			t.Fatalf("%s: %v %s", op, err, out)
		}
	}
	data, err := os.ReadFile(dir + "/events")
	if err != nil || string(data) != "boot\nshutdown\nboot\nshutdown\n" {
		t.Fatalf("events: %q, %v", data, err)
	}
	if _, err := os.Stat(dir + "/mark"); !os.IsNotExist(err) {
		t.Fatal("stale start marker")
	}
}

func TestGuestFirstBootCommitAndRollback(t *testing.T) {
	if out, err := exec.Command("/bin/sh", "-n", "guest/boot.sh").CombinedOutput(); err != nil {
		t.Fatalf("syntax: %s %v", out, err)
	}
	_, body, ok := strings.Cut(guestBoot, "\tfirst_boot() {")
	if !ok {
		t.Fatal("missing first boot block")
	}
	body, _, ok = strings.Cut(body, "\n' >/dev/null")
	if !ok {
		t.Fatal("missing script terminator")
	}
	for _, failure := range []string{"", "network", "dhcp", "restart", "interrupt", "marker", "second-rename"} {
		t.Run(failure, func(t *testing.T) {
			dir := t.TempDir()
			base := dir + "/rootfs/etc"
			write := func(name, value string) {
				if err := writeGuestScript(dir, "rootfs/etc/"+name, []byte(value)); err != nil {
					t.Fatal(err)
				}
			}
			write(firstBoot, "pending\n")
			for _, name := range []string{"network", "dhcp"} {
				write("config/"+name, "generated "+name)
				if failure != name {
					write("fnos-router-"+name, "planned "+name)
				}
			}
			restart := "#!/bin/sh\nexit 0\n"
			if failure == "restart" {
				restart = "#!/bin/sh\nexit 1\n"
			}
			write("init.d/network", restart)
			script := strings.ReplaceAll("first_boot() {"+body, "/etc/", base+"/")
			switch failure {
			case "interrupt":
				if err := os.Mkdir(base+"/.fnos-router-network-stage", 0700); err != nil {
					t.Fatal(err)
				}
				if checkFirstBootStage(dir) == nil {
					t.Fatal("ignored interrupted stage")
				}
			case "marker":
				script = strings.Replace(script, "rm \"$marker\"", "false", 1)
			case "second-rename":
				script = strings.Replace(script, "mv -f \"$work/new-dhcp\"", "false", 1)
			}
			out, err := exec.Command("/bin/sh", "-c", script).CombinedOutput()
			done, reason := bootStatus(dir)
			success := failure == ""
			if (err == nil) != success || done != success || (reason == "") != success {
				t.Fatalf("exit %v status %t %q %s", err, done, reason, out)
			}
			if _, err := os.Stat(base + "/" + firstBoot); os.IsNotExist(err) != success {
				t.Fatal("incorrect marker state")
			}
			if failure != "interrupt" && checkFirstBootStage(dir) != nil {
				t.Fatal("unnecessary transaction residue")
			}
			want := "generated "
			if success {
				want = "planned "
			}
			for _, name := range []string{"network", "dhcp"} {
				data, err := os.ReadFile(base + "/config/" + name)
				if err != nil || string(data) != want+name {
					t.Fatalf("%s=%s, err=%v", name, data, err)
				}
			}
		})
	}
}

func TestBootMigrationPreservesNativeRCS(t *testing.T) {
	boot, err := os.ReadFile("testdata/boot-1.1.4.sh")
	if err != nil {
		t.Fatal(err)
	}
	rcs, err := os.ReadFile("testdata/rcS-1.1.4.sh")
	if err != nil {
		t.Fatal(err)
	}
	for _, native := range []bool{true, false} {
		dir := t.TempDir()
		old := rcs
		want := guestRCS
		if native {
			old = []byte("#!/bin/sh\n# distribution script\n")
			want = string(old)
		}
		if writeGuestScript(dir, "rootfs/etc/init.d/rcS", old) != nil || writeGuestScript(dir, "rootfs/etc/fnos-router-boot", boot) != nil {
			t.Fatal("fixture")
		}
		for range 2 {
			if err := prepareGuestBoot(dir); err != nil {
				t.Fatal(err)
			}
			for name, expected := range map[string]string{"init.d/rcS": want, "fnos-router-boot": guestBoot} {
				b, err := readGuestFile(dir, "rootfs/etc/"+name, 64<<10)
				if err != nil || string(b) != expected {
					t.Fatal("script mismatch", name, err)
				}
			}
		}
	}
}

// Test exactly the early hook. It must complete before the distribution's
// own boot services and must never follow a guest-controlled link.
func guestTunHook(t *testing.T) string {
	t.Helper()
	hook, _, ok := strings.Cut(guestBoot, "\nsetsid /bin/sh -c")
	if !ok || !strings.Contains(hook, "prepare_tun") {
		t.Fatal("missing pre-init TUN setup")
	}
	return hook + "\n"
}

func TestGuestTunSetup(t *testing.T) {
	for _, mode := range []string{"fresh", "volume", "link", "dangling", "existing", "denied"} {
		t.Run(mode, func(t *testing.T) {
			base := t.TempDir()
			dev := base + "/dev"
			if err := os.Mkdir(dev, 0755); err != nil {
				t.Fatal(err)
			}
			raw := "lxc /dev tmpfs rw 0 0\n"
			if mode == "volume" {
				raw = "lxc /dev ext4 rw 0 0\n"
			}
			if err := os.WriteFile(base+"/mounts", []byte(raw), 0600); err != nil {
				t.Fatal(err)
			}
			if mode == "link" {
				if err := os.Symlink(base, dev+"/net"); err != nil {
					t.Fatal(err)
				}
			}
			if mode == "dangling" || mode == "existing" {
				if err := os.Mkdir(dev+"/net", 0755); err != nil {
					t.Fatal(err)
				}
				if mode == "dangling" {
					if err := os.Symlink(base+"/target", dev+"/net/tun"); err != nil {
						t.Fatal(err)
					}
				} else if err := os.WriteFile(dev+"/net/tun", []byte("keep"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			// Stub mknod even under root. Only the opt-in LXC test creates a device.
			hook := strings.NewReplacer("/proc/mounts", base+"/mounts", "/dev/net", dev+"/net", "[ ! -L /dev ]", "[ ! -L "+dev+" ]", "/etc/fnos-boot.log", base+"/log").Replace(guestTunHook(t))
			stub := "mknod() { echo \"$*\" > " + base + "/attempt; umask > " + base + "/mode; [ " + mode + " != denied ]; }\n"
			if out, err := exec.Command("/bin/sh", "-c", stub+hook).CombinedOutput(); err != nil {
				t.Fatalf("%v %s", err, out)
			}
			b, e := os.ReadFile(base + "/attempt")
			if mode == "fresh" || mode == "denied" {
				if e != nil || strings.TrimSpace(string(b)) != dev+"/net/tun c 10 200" {
					t.Fatal("unexpected node creation", string(b))
				}
				if m, _ := os.ReadFile(base + "/mode"); strings.Trim(string(m), "0\n") != "77" {
					t.Fatal("node not private")
				}
			} else if !os.IsNotExist(e) {
				t.Fatal("unsafe mknod")
			}
			if mode == "existing" {
				if b, _ := os.ReadFile(dev + "/net/tun"); string(b) != "keep" {
					t.Fatal("overwrote existing file")
				}
			}
			if _, err := os.Stat(base + "/log"); (mode == "fresh") != os.IsNotExist(err) {
				t.Error("unexpected TUN warning")
			}
		})
	}
}

func TestBootMigration115(t *testing.T) {
	dir := t.TempDir()
	prev, err := os.ReadFile("testdata/boot-1.1.5.sh")
	if err != nil || configRevision(prev) != boot115 {
		t.Fatal("old hook differs")
	}
	const file = "rootfs/etc/fnos-router-boot"
	if writeGuestScript(dir, file, prev) != nil {
		t.Fatal("old hook")
	}
	if err := prepareGuestBoot(dir); err != nil {
		t.Fatal(err)
	}
	if b, _ := readGuestFile(dir, file, 64<<10); string(b) != guestBoot {
		t.Fatal("migration missed")
	}
	custom := append(prev, []byte("# custom\n")...)
	if writeGuestScript(dir, file, custom) != nil || prepareGuestBoot(dir) == nil {
		t.Fatal("accepted custom hook")
	}
	if b, _ := readGuestFile(dir, file, 64<<10); string(b) != string(custom) {
		t.Fatal("changed custom hook")
	}
}
