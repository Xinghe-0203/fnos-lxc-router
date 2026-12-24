package main

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"fnos-router/internal/lxcroot"
)

type restoreTarget struct {
	store, snapshots, id string
	stopped              func() bool
	bridges              bridgeProbe
	saveCurrent          func() (lxcroot.Archive, error)
}

func restoreSnapshot(ctx context.Context, id, name, sum string, gid int) (lxcroot.Archive, error) {
	t := restoreTarget{
		store: lxcStore, snapshots: snapshotDir, id: id,
		stopped:     func() bool { return lxcState(ctx, id) == "stopped" },
		bridges:     rootBridges,
		saveCurrent: func() (lxcroot.Archive, error) { return writeArchive(ctx, id, snapshotDir, gid) },
	}
	return t.restore(ctx, name, sum)
}

// Verify the exact selected snapshot in private staging. A displaced tree
// always has an independently published, verified recovery point.
func (t restoreTarget) restore(ctx context.Context, name, sum string) (lxcroot.Archive, error) {
	var saved lxcroot.Archive
	if !lxcID.MatchString(t.id) || !archiveName.MatchString(name) || !strings.HasPrefix(name, t.id+"-") {
		return saved, errors.New("快照名称无效")
	}
	if b, err := hex.DecodeString(sum); err != nil || len(b) != 32 || strings.ToLower(sum) != sum {
		return saved, errors.New("必须提供选定快照的完整 SHA-256")
	}
	target := filepath.Join(t.store, t.id)
	if err := checkStoppedTree(target, t.stopped); err != nil {
		return saved, err
	}
	if _, err := os.Lstat(target + ".restore-old"); !errors.Is(err, os.ErrNotExist) {
		return saved, errors.New("存在未清理的 .restore-old，请先核对上次恢复结果")
	}
	tmp, err := os.MkdirTemp(t.store, ".restore-")
	if err != nil {
		return saved, errors.New("无法创建恢复目录")
	}
	defer os.RemoveAll(tmp)
	dir, spec, err := extractArchive(ctx, filepath.Join(t.snapshots, name), tmp, sum)
	if err != nil {
		return saved, err
	}
	if spec.ID != t.id {
		return saved, errors.New("快照不属于该容器")
	}
	if err := checkManagedTree(dir, target, spec); err != nil {
		return saved, err
	}
	if err := prepareGuestBoot(dir); err != nil {
		return saved, err
	}
	check := func() error {
		if err := checkManagedNetwork(ctx, t.store, spec, t.bridges); err != nil {
			return err
		}
		return checkStoppedTree(target, t.stopped)
	}
	if err := check(); err != nil {
		return saved, err
	}
	if err := syncRestoredTree(ctx, dir); err != nil {
		return saved, errors.New("恢复暂存区写盘未完成，已保留原实例，请检查磁盘或任务超时")
	}
	saved, err = t.saveCurrent()
	if err != nil {
		return saved, fmt.Errorf("无法创建恢复前快照，未覆盖当前实例：%w", err)
	}
	// Archiving can take minutes. Re-read all volatile state before commit.
	if err := check(); err != nil {
		return saved, err
	}
	if err := ctx.Err(); err != nil {
		return saved, err
	}
	return saved, replaceStoppedContainer(ctx, target, dir)
}

func replaceStoppedContainer(ctx context.Context, target, dir string) error {
	stash := target + ".restore-old"
	parent := filepath.Dir(target)
	if err := atomicRename(dir, stash, noReplace); err != nil {
		return errors.New("无法暂存待恢复实例，请核对 .restore-old 和磁盘，未覆盖原数据")
	}
	// Atomic exchange never leaves the instance missing, even on power loss.
	if syncDirectory(parent) != nil || ctx.Err() != nil || atomicRename(stash, target, exchange) != nil {
		if atomicRename(stash, dir, noReplace) != nil {
			return errors.New("未覆盖原数据，待恢复副本保留在 .restore-old，请核对")
		}
		return errors.New("无法原子切换实例目录，已保留原容器")
	}
	if syncDirectory(parent) != nil {
		return publishedError("已切换容器，但目录同步失败，请保留 .restore-old 和恢复前快照并核对")
	}
	if os.RemoveAll(stash) != nil || syncDirectory(parent) != nil {
		return publishedError("容器已恢复，旧目录清理未确认，请核对 .restore-old 和恢复前快照")
	}
	return nil
}
