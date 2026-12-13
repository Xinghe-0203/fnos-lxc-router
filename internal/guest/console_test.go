package guest

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Exercise the manual path on a tiny offline filesystem fixture. Remap every
// absolute guest path, stub the init system and uci, and expose only ordinary
// file tools on PATH. No guest service, host interface or host config is used.
func TestIsolatedConsoleFixture(t *testing.T) {
	shell, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("POSIX shell unavailable")
	}
	script, err := ConsoleScript(lan())
	if err != nil {
		t.Fatal(err)
	}
	fixture := strings.NewReplacer("/etc/", "./etc/", "/sys/", "./sys/", "/sbin/", "./sbin/").Replace(script)
	for _, token := range strings.Fields(fixture) {
		if strings.HasPrefix(strings.TrimLeft(token, "\"'="), "/") && token != "'/tmp/resolv.conf.d/resolv.conf.auto'" && !strings.HasSuffix(token, "/dev/null") {
			t.Fatalf("unexpected absolute path %q", token)
		}
	}
	for _, tc := range []string{"ok", "wrong-mac", "carrier-up", "pending", "parse-error"} {
		t.Run(tc, func(t *testing.T) {
			dir := t.TempDir()
			put := func(name, value string) {
				path := filepath.Join(dir, name)
				if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(value), 0700); err != nil {
					t.Fatal(err)
				}
			}
			for _, tool := range []string{"cat", "cp", "grep", "mkdir", "mv"} {
				path, e := exec.LookPath(tool)
				if e != nil {
					t.Skip("missing file tool")
				}
				if e := os.MkdirAll(filepath.Join(dir, "sbin"), 0700); e != nil {
					t.Fatal(e)
				}
				if e := os.Symlink(path, filepath.Join(dir, "sbin", tool)); e != nil {
					t.Skip("symlinks unavailable")
				}
			}
			const stub = "#!/bin/sh\n"
			put("sbin/uci", stub+`if test "$1" = changes; then
  if test "$CASE" = pending; then echo pending; fi
  exit 0
fi
test "$CASE" != parse-error
`)
			put("sbin/sync", stub+"exit 0\n")
			put("sbin/pidof", stub+"exit 0\n")
			for _, service := range []string{"odhcpd", "dnsmasq", "network"} {
				put("etc/init.d/"+service, stub+"echo "+service+" \"$1\" >> operations\n")
			}
			put("etc/openwrt_release", "DISTRIB_TARGET='x86/64'\n")
			put("etc/config/network", "old network")
			put("etc/config/dhcp", "old dhcp")
			mac, carrier := lan().MAC, "0"
			if tc == "wrong-mac" {
				mac = "02:00:00:00:00:01"
			}
			if tc == "carrier-up" {
				carrier = "1"
			}
			put("sys/class/net/eth0/address", mac)
			put("sys/class/net/eth0/carrier", carrier)
			invoke := func() error {
				cmd := exec.Command(shell)
				cmd.Dir = dir
				cmd.Stdin = strings.NewReader(fixture)
				cmd.Env = []string{"CASE=" + tc, "PATH=" + filepath.Join(dir, "sbin")}
				return cmd.Run()
			}
			err := invoke()
			if tc != "ok" {
				if err == nil {
					t.Fatal("unsafe invocation succeeded")
				}
				assertUnchanged(t, filepath.Join(dir, "etc/config/network"), []byte("old network"))
				assertUnchanged(t, filepath.Join(dir, "etc/config/dhcp"), []byte("old dhcp"))
				if _, e := os.Stat(filepath.Join(dir, "operations")); !os.IsNotExist(e) {
					t.Fatal("a service was touched")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if invoke() == nil {
				t.Fatal("repeat application should fail")
			}
			assertUnchanged(t, filepath.Join(dir, "etc/config/network"), []byte(networkFile(lan())))
			assertUnchanged(t, filepath.Join(dir, "etc/config/dhcp"), []byte(dhcpFile))
			assertUnchanged(t, filepath.Join(dir, "etc/fnos-router-original/network"), []byte("old network"))
			assertUnchanged(t, filepath.Join(dir, "etc/fnos-router-original/dhcp"), []byte("old dhcp"))
			assertUnchanged(t, filepath.Join(dir, "operations"), []byte("odhcpd disable\nodhcpd stop\ndnsmasq stop\nnetwork restart\ndnsmasq start\n"))
		})
	}
}
