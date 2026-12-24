package main

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"syscall"
	"time"

	"fnos-router/internal/lxcroot"
)

const managedLXCStore = "/var/lib/fnos-router-lxc/instances"

var managedLXC = regexp.MustCompile(`^router-[a-f0-9]{10}$`)

// Fixed root-owned system tools only. Never resolve through PATH or accept a
// path from the package account.
func systemTool(name string) string {
	if name == "" || strings.Contains(name, "/") || name == "." || name == ".." {
		return ""
	}
	for _, dir := range []string{"/usr/sbin/", "/usr/bin/", "/sbin/", "/bin/"} {
		candidate := dir + name
		info, err := os.Lstat(candidate)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 ||
			info.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0 {
			continue
		}
		raw, ok := info.Sys().(*syscall.Stat_t)
		if !ok || raw.Uid != 0 {
			continue
		}
		return candidate
	}
	return ""
}

func runSystemTool(name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	return runSystemToolContext(ctx, name, args...)
}

func runSystemToolContext(ctx context.Context, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = []string{safePath, "LC_ALL=C"}
	cmd.WaitDelay = time.Second
	var out limitedText
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	return strings.TrimSpace(string(out.b)), err
}

type limitedText struct{ b []byte }

func (l *limitedText) Write(p []byte) (int, error) {
	if len(l.b) > 2048 {
		return len(p), nil
	}
	l.b = append(l.b, p[:min(len(p), 2048-len(l.b))]...)
	return len(p), nil
}

func managedState(info string, id string) string {
	out, err := runSystemTool(info, "-P", managedLXCStore, "-n", id, "-s")
	if err != nil {
		return "unknown"
	}
	line := strings.ToUpper(strings.TrimSpace(out))
	if i := strings.Index(line, "STATE:"); i >= 0 {
		line = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line[i:]), "STATE:"))
	}
	switch line {
	case "RUNNING":
		return "running"
	case "STOPPED":
		return "stopped"
	case "STARTING":
		return "starting"
	case "STOPPING":
		return "stopping"
	}
	return "unknown"
}

// stopManagedContainers stops every LXC container owned by this application
// before the manager or the package is stopped. Leaving an OpenWrt router
// running after "stop" or "uninstall" would silently keep its OVS port active.
func stopManagedContainers() error {
	entries, err := os.ReadDir(managedLXCStore)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return refused
	}
	ids := []string{}
	for _, entry := range entries {
		if !managedLXC.MatchString(entry.Name()) {
			continue
		}
		if !entry.IsDir() {
			return refused
		}
		ids = append(ids, entry.Name())
	}
	if len(ids) == 0 {
		return nil
	}
	info := systemTool("lxc-info")
	stop := systemTool("lxc-stop")
	if info == "" || stop == "" {
		return refused
	}
	for _, id := range ids {
		err := lxcroot.GracefulStop(context.Background(), managedLXCStore, id, func() string { return managedState(info, id) }, func(ctx context.Context, args ...string) error {
			_, err := runSystemToolContext(ctx, stop, args...)
			return err
		})
		if err != nil {
			return err
		}
	}
	if !allContainersStopped() {
		return errors.New("复核时仍有容器运行或状态未知，已中止维护")
	}
	return nil
}

func (m machine) containers() error { return stopManagedContainers() }

// Installation must never stop a guest to make a stale enrollment fit.
func (m machine) installationStopped() bool {
	names, err := m.dir.Readdirnames(2)
	if (err != nil && err != io.EOF) || len(names) > 1 || (len(names) == 1 && names[0] != "enrollment") {
		return false
	}
	return allContainersStopped()
}

func (m machine) containersStopped() bool { return allContainersStopped() }

// Always take a new directory snapshot, including any newly published IDs.
func allContainersStopped() bool {
	entries, err := os.ReadDir(managedLXCStore)
	if errors.Is(err, os.ErrNotExist) {
		return true
	}
	if err != nil {
		return false
	}
	info := systemTool("lxc-info")
	for _, e := range entries {
		if managedLXC.MatchString(e.Name()) && (!e.IsDir() || info == "" || managedState(info, e.Name()) != "stopped") {
			return false
		}
	}
	return true
}
