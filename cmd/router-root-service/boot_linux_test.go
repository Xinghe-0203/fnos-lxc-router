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
