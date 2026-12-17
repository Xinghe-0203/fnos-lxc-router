package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"fnos-router/internal/lxcroot"
)

// installGuestPackage copies a verified package into a running container and
// installs it with the guest's own package manager. Dependencies are resolved
// by the guest from its configured feeds.
func installGuestPackage(ctx context.Context, id string, pkg *lxcroot.PackageSpec) (lxcroot.InstallResult, error) {
	if pkg == nil || !lxcID.MatchString(id) {
		return lxcroot.InstallResult{}, errors.New("安装参数无效")
	}
	if pkg.Format != "ipk" && pkg.Format != "apk" {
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
	target := filepath.Join(dir, "rootfs", "root", "fnos-openclash."+pkg.Format)
	if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
		return lxcroot.InstallResult{}, errors.New("无法准备来宾目录")
	}
	out, err := os.OpenFile(target, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0644)
	if err != nil {
		return lxcroot.InstallResult{}, errors.New("无法写入来宾软件包")
	}
	if _, err := out.ReadFrom(src); err != nil {
		out.Close()
		os.Remove(target)
		return lxcroot.InstallResult{}, errors.New("复制来宾软件包失败")
	}
	out.Close()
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
		command = "apk add --allow-untrusted /root/fnos-openclash.apk"
	case strings.HasSuffix(manager, "opkg") && pkg.Format == "ipk":
		command = "opkg install /root/fnos-openclash.ipk"
	default:
		return lxcroot.InstallResult{}, errors.New("来宾包管理器与所选软件包格式不匹配（来宾使用 " + filepath.Base(manager) + "）")
	}
	output, err := runFixed(ctx, attach, "-P", lxcStore, "-n", id, "--", "sh", "-c", command)
	if err != nil {
		return lxcroot.InstallResult{Manager: filepath.Base(manager), Output: tailText(output, 600)},
			errors.New("来宾安装失败：" + tailText(output, 200))
	}
	verify, verr := runFixed(ctx, attach, "-P", lxcStore, "-n", id, "--", "sh", "-c",
		"(opkg list-installed 2>/dev/null || apk info 2>/dev/null) | grep -i openclash | head -3")
	return lxcroot.InstallResult{Manager: filepath.Base(manager), Installed: verr == nil && strings.TrimSpace(verify) != "",
		Output: tailText(output+"\n"+verify, 600)}, nil
}

func tailText(s string, max int) string {
	s = strings.TrimSpace(s)
	if len(s) > max {
		return s[len(s)-max:]
	}
	return s
}
