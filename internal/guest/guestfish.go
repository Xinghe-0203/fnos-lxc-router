package guest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

// Exactly one offline appliance disk. No guest execution, host mount, network
// option, automatic format detection, shell expansion, or user-defined paths.
type fishRunner func(context.Context, ...string) (string, error)

func provision(ctx context.Context, path string, n Network, run fishRunner) error {
	fish := func(mode string, args ...string) (string, error) {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		argv := []string{mode, "--format=raw", "-a", path, "run", ":"}
		out, err := run(ctx, append(argv, args...)...)
		return strings.TrimSpace(out), err
	}
	const root = "/dev/sda2"
	const network = "/etc/config/network"
	const dhcp = "/etc/config/dhcp"
	inspect, err := fish("--ro", "vfs-type", root, ":", "mount-ro", root, "/",
		":", "is-dir", "/etc", ":", "is-dir", "/etc/config",
		":", "is-file", "/etc/openwrt_release", ":", "is-file", "/sbin/uci", "followsymlinks:true",
		":", "is-file", "/etc/init.d/network", ":", "is-file", dhcp,
		":", "is-symlink", network, ":", "grep", "^DISTRIB_TARGET=", "/etc/openwrt_release")
	if err != nil {
		return err
	}
	const expected = "ext4\ntrue\ntrue\ntrue\ntrue\ntrue\ntrue\nfalse\nDISTRIB_TARGET="
	if !strings.HasPrefix(inspect, expected) {
		return errLayout
	}
	switch strings.TrimPrefix(inspect, expected) {
	case "'x86/64'", "\"x86/64\"", "x86/64":
	default:
		return errLayout
	}

	content := networkFile(n)
	if _, err = fish("--rw", "mount", root, "/",
		":", "write", dhcp, dhcpFile, ":", "chmod", "0600", dhcp,
		":", "write", network, content, ":", "chmod", "0600", network,
		":", "sync", ":", "umount-all", ":", "shutdown"); err != nil {
		return err
	}
	// Reopen read-only. Successful exit from a writer alone does not prove
	// that the changes survived closing the appliance.
	readback, err := fish("--ro", "mount-ro", root, "/",
		":", "checksum", "sha256", dhcp, ":", "checksum", "sha256", network)
	if err != nil {
		return err
	}
	want := fmt.Sprintf("%x\n%x", sha256.Sum256([]byte(dhcpFile)), sha256.Sum256([]byte(content)))
	if readback != want {
		return errors.New("来宾配置写入后校验失败，已取消发布系统盘")
	}
	return nil
}

type limitedOutput struct{ buf bytes.Buffer }

func (b *limitedOutput) Write(p []byte) (int, error) {
	if len(p) > 4096-b.buf.Len() {
		return 0, errors.New("guestfish 输出过长")
	}
	return b.buf.Write(p)
}

func runGuestfish(ctx context.Context, args ...string) (string, error) {
	const bin = "/usr/bin/guestfish"
	if _, err := os.Stat(bin); errors.Is(err, os.ErrNotExist) {
		return "", ErrManual
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.WaitDelay = 2 * time.Second
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C", "LIBGUESTFS_BACKEND=direct"}
	var out limitedOutput
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		// Never relay appliance logs, file contents, or raw CLI diagnostics.
		return "", errors.New("guestfish 离线配置失败，请检查主机工具、权限和固件格式")
	}
	return out.buf.String(), nil
}
