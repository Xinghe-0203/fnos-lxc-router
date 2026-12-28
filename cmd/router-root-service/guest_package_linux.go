package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"fnos-router/internal/lxcroot"
)

// installGuestPackage copies a verified package into a running container and
// installs it with the guest's own package manager. Dependencies are resolved
// by the guest from its configured feeds.
func installGuestPackage(ctx context.Context, id string, pkg *lxcroot.PackageSpec) (lxcroot.InstallResult, error) {
	if pkg == nil || !lxcID.MatchString(id) {
		return lxcroot.InstallResult{}, errors.New("安装参数无效")
	}
	if pkg.ID != "openclash-"+pkg.Format || (pkg.Format != "ipk" && pkg.Format != "apk") {
		return lxcroot.InstallResult{}, errors.New("仅支持 ipk 或 apk 软件包")
	}
	if state := lxcState(ctx, id); state != "running" {
		return lxcroot.InstallResult{}, errors.New("请先启动容器再安装插件")
	}
	dir := filepath.Join(lxcStore, id)
	if st, err := os.Lstat(dir); err != nil || !st.IsDir() {
		return lxcroot.InstallResult{}, errors.New("实例不存在")
	}
	src, err := openVerifiedArtifact(pkg.Path, pkg.SHA256, pkg.Size)
	if err != nil {
		return lxcroot.InstallResult{}, err
	}
	defer src.Close()
	root := filepath.Join(dir, "rootfs")
	if openClashState(root) == "installed" {
		return lxcroot.InstallResult{}, errors.New("OpenClash 已安装，请刷新实例状态")
	}
	// Never truncate an existing path supplied by the running guest.
	parent, err := openInRoot(root, "root", syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_RDONLY, 0, false)
	if err != nil {
		return lxcroot.InstallResult{}, errors.New("无法打开来宾软件包目录")
	}
	defer syscall.Close(parent)
	name := "fnos-openclash-" + randomSuffix() + "." + pkg.Format
	fd, err := syscall.Openat(parent, name, syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_WRONLY, 0600)
	if err != nil {
		return lxcroot.InstallResult{}, errors.New("无法写入来宾软件包")
	}
	defer syscall.Unlinkat(parent, name)
	out := os.NewFile(uintptr(fd), name)
	n, err := out.ReadFrom(src)
	if closeErr := out.Close(); err != nil || closeErr != nil || n != pkg.Size {
		return lxcroot.InstallResult{}, errors.New("复制来宾软件包失败")
	}
	attach := toolPath("lxc-attach")
	if attach == "" {
		return lxcroot.InstallResult{}, errors.New("系统缺少 lxc-attach")
	}
	manager, err := runFixed(ctx, attach, "-P", lxcStore, "-n", id, "--clear-env", "--", "/bin/sh", "-c", "command -v apk || command -v opkg")
	if err != nil {
		return lxcroot.InstallResult{}, errors.New("无法检测来宾包管理器")
	}
	manager = strings.TrimSpace(manager)
	command := ""
	switch {
	case strings.HasSuffix(manager, "apk") && pkg.Format == "apk":
		command = "apk add --allow-untrusted /root/" + name
	case strings.HasSuffix(manager, "opkg") && pkg.Format == "ipk":
		command = "opkg install /root/" + name
	default:
		return lxcroot.InstallResult{}, errors.New("来宾包管理器与所选软件包格式不匹配（来宾使用 " + filepath.Base(manager) + "）")
	}
	// OpenClash uses UTF-8 literals in Ruby snippets run by its init scripts.
	// The host helper uses LC_ALL=C for parsing host output only.
	output, err := runFixed(ctx, attach, "-P", lxcStore, "-n", id, "--clear-env", "--", "/bin/sh", "-c", "export LC_ALL=C.UTF-8; "+command)
	if err != nil {
		return lxcroot.InstallResult{Manager: filepath.Base(manager), Output: tailText(output, 600)},
			errors.New("来宾安装失败：" + tailText(output, 200))
	}
	return lxcroot.InstallResult{Manager: filepath.Base(manager), Installed: openClashState(root) == "installed", Output: tailText(output, 600)}, nil
}

func tailText(s string, max int) string {
	s = strings.TrimSpace(s)
	if len(s) > max {
		return s[len(s)-max:]
	}
	return s
}

// Read only the package databases on persistent storage. No attach or guest
// commands on refresh, including for powered-off instances.
func openClashState(root string) string {
	const limit = 8 << 20
	if b, err := readGuestFile(root, "lib/apk/db/installed", limit); err == nil {
		known := false
		for line := range bytes.SplitSeq(b, []byte("\n")) {
			if bytes.Equal(line, []byte("P:luci-app-openclash")) {
				return "installed"
			}
			known = known || bytes.HasPrefix(line, []byte("P:"))
		}
		if known {
			return "absent"
		}
	}
	if b, err := readGuestFile(root, "usr/lib/opkg/status", limit); err == nil {
		known, match := false, false
		for line := range bytes.SplitSeq(b, []byte("\n")) {
			if len(line) == 0 {
				match = false
			}
			if bytes.HasPrefix(line, []byte("Package: ")) {
				match = bytes.Equal(line, []byte("Package: luci-app-openclash"))
				known = true
			}
			if match && bytes.HasPrefix(line, []byte("Status: ")) {
				fields := bytes.Fields(line)
				if len(fields) == 4 && string(fields[3]) == "installed" {
					return "installed"
				}
			}
		}
		if known {
			return "absent"
		}
	}
	return "unknown"
}

// Inspect persistent state only. A UCI switch is not a process health check.
// Never evaluate guest configuration or return guest-provided text.
func openClashDetails(root string) (core, setting string) {
	raw, err := readGuestFile(root, "etc/config/openclash", 512<<10)
	if err != nil {
		return "unknown", "unknown"
	}
	setting = "unknown"
	var main, seen, temporary, enabledSeen, storageSeen bool
	for line := range strings.SplitSeq(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if fields[0] == "config" {
			main = len(fields) == 3 && fields[1] == "openclash" && uciToken(fields[2]) == "config"
			if main && seen {
				return "unknown", "unknown"
			}
			seen = seen || main
			continue
		}
		if !main || fields[0] != "option" || len(fields) < 2 {
			continue
		}
		name := uciToken(fields[1])
		if name != "enable" && name != "small_flash_memory" {
			continue
		}
		if len(fields) != 3 {
			return "unknown", "unknown"
		}
		value := uciToken(fields[2])
		if value != "0" && value != "1" {
			return "unknown", "unknown"
		}
		if name == "small_flash_memory" {
			if storageSeen {
				return "unknown", "unknown"
			}
			storageSeen, temporary = true, value == "1"
		} else {
			if enabledSeen {
				return "unknown", "unknown"
			}
			enabledSeen = true
			setting = "disabled"
			if value == "1" {
				setting = "enabled"
			}
		}
	}
	if !seen {
		return "unknown", "unknown"
	}
	if temporary {
		return "temporary", setting
	}
	// O_PATH lets us inspect metadata without opening a device or blocking on a FIFO.
	const oPath = 0x200000
	fd, err := openInRoot(root, "etc/openclash/core/clash_meta", oPath|syscall.O_NOFOLLOW, 0, false)
	if errors.Is(err, syscall.ENOENT) {
		return "missing", setting
	}
	if err != nil {
		return "unknown", setting
	}
	defer syscall.Close(fd)
	var st syscall.Stat_t
	if syscall.Fstat(fd, &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return "unknown", setting
	}
	if st.Size == 0 || st.Mode&0111 == 0 {
		return "invalid", setting
	}
	return "present", setting
}

func uciToken(s string) string {
	if len(s) >= 2 && (s[0] == '\'' || s[0] == '"') && s[len(s)-1] == s[0] {
		return s[1 : len(s)-1]
	}
	return s
}
