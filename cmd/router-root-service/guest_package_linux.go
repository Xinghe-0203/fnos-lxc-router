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
	manager, err := runFixed(ctx, attach, "-P", lxcStore, "-n", id, "--", "sh", "-c", "command -v apk || command -v opkg")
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
	output, err := runFixed(ctx, attach, "-P", lxcStore, "-n", id, "--", "sh", "-c", command)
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
