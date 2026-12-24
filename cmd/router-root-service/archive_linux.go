package main

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"fnos-router/internal/lxcroot"
)

// Archives live outside the container store: root owns them read-only for the
// manager account, so the unprivileged side can download them but can never
// replace a directory with a symlink to redirect a privileged write.
const (
	archiveRoot = "/var/lib/fnos-router-lxc-archives"
	exportDir   = archiveRoot + "/exports"
	snapshotDir = archiveRoot + "/snapshots"
)

var (
	archiveName  = regexp.MustCompile(`^router-[a-f0-9]{10}-[0-9]{10,}\.tar\.gz$`)
	importPathRE = regexp.MustCompile(`^/vol[0-9]+/@appdata/fnos-router/imports/[a-f0-9]{32}\.tar\.gz$`)
)

// Only the enrolled application group may traverse the archive tree.
// Tighten the parent first so old 0644 backups also become private on upgrade.
func protectArchives(root string, gid int) error {
	if gid <= 0 {
		return errors.New("无效的归档访问组")
	}
	for _, dir := range []string{root, filepath.Join(root, "exports"), filepath.Join(root, "snapshots")} {
		if err := os.Mkdir(dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
			return err
		}
		var st syscall.Stat_t
		if syscall.Lstat(dir, &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFDIR || st.Uid != 0 || st.Mode&0022 != 0 {
			return errors.New("归档目录权限异常")
		}
		if os.Chown(dir, 0, gid) != nil || os.Chmod(dir, 0710) != nil {
			return errors.New("无法限制归档目录权限")
		}
		if dir == root {
			continue
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			if !archiveName.MatchString(entry.Name()) {
				continue
			}
			if err := protectArchiveFile(filepath.Join(dir, entry.Name()), gid); err != nil {
				return err
			}
		}
	}
	return nil
}

func protectArchiveFile(path string, gid int) error {
	var st syscall.Stat_t
	if syscall.Lstat(path, &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Uid != 0 || st.Nlink != 1 || st.Mode&0022 != 0 {
		return errors.New("归档文件权限异常")
	}
	if int(st.Gid) != gid && os.Chown(path, 0, gid) != nil {
		return errors.New("无法设置归档访问组")
	}
	return os.Chmod(path, 0640)
}

func digestFile(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// writeArchive tars one stopped container directory and hands the file to the
// manager account. The archive keeps the container layout, so it can be
// restored or imported on another host without extra metadata.
func writeArchive(ctx context.Context, id, dir string, gid int) (lxcroot.Archive, error) {
	return writeArchiveAt(ctx, lxcStore, id, dir, gid, func() bool { return lxcState(ctx, id) == "stopped" })
}

func checkStoppedTree(dir string, stopped func() bool) error {
	if info, err := os.Lstat(dir); err != nil || !info.IsDir() {
		return errors.New("无法核实实例目录")
	}
	if err := configurationComplete(dir); err != nil {
		return err
	}
	if !stopped() {
		return errors.New("无法确认容器已关机，已取消维护")
	}
	return nil
}

func writeArchiveAt(ctx context.Context, store, id, dir string, gid int, stopped func() bool) (lxcroot.Archive, error) {
	if !lxcID.MatchString(id) {
		return lxcroot.Archive{}, errors.New("实例标识无效")
	}
	source := filepath.Join(store, id)
	if err := checkStoppedTree(source, stopped); err != nil {
		return lxcroot.Archive{}, err
	}
	if err := verifyExtractedRootFS(filepath.Join(source, "rootfs")); err != nil {
		return lxcroot.Archive{}, err
	}
	raw, err := readGuestFile(source, "meta.json", 8192)
	var spec lxcroot.InstanceSpec
	if err != nil || json.Unmarshal(raw, &spec) != nil || spec.ID != id {
		return lxcroot.Archive{}, errors.New("备份前无法核实实例配置")
	}
	tar := toolPath("tar")
	if tar == "" {
		return lxcroot.Archive{}, errors.New("系统缺少 tar")
	}
	name := id + "-" + strconv.FormatInt(time.Now().Unix(), 10) + ".tar.gz"
	out := filepath.Join(dir, name)
	if err := requireSpace(dir, 0); err != nil {
		return lxcroot.Archive{}, err
	}
	f, err := os.CreateTemp(dir, ".archive-*")
	if err != nil {
		return lxcroot.Archive{}, errors.New("无法创建临时归档")
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	sum, size, err := compressArchive(ctx, tar, store, id, f)
	// Read the actual compressed stream through the restore validator before
	// publishing either kind of backup. Free space is checked on restore.
	if err == nil {
		if _, err = f.Seek(0, 0); err == nil {
			err = validateArchive(ctx, f, 1<<62)
		}
	}
	closeErr := f.Close()
	if err != nil {
		return lxcroot.Archive{}, err
	}
	if closeErr != nil {
		return lxcroot.Archive{}, errors.New("无法完成归档写入")
	}
	if err := protectArchiveFile(tmp, gid); err != nil {
		return lxcroot.Archive{}, err
	}
	if err := checkStoppedTree(source, stopped); err != nil {
		return lxcroot.Archive{}, err
	}
	if err := ctx.Err(); err != nil {
		return lxcroot.Archive{}, err
	}
	// A second export in the same second must never overwrite a prior backup.
	if err := os.Link(tmp, out); err != nil {
		return lxcroot.Archive{}, errors.New("无法发布归档，请检查重名或磁盘空间")
	}
	return lxcroot.Archive{Name: name, Size: size, SHA256: sum, Created: time.Now().UnixMilli(), Container: id}, nil
}

// LXC supplies /dev at boot. A Docker backing device belongs to the
// source host and must never be recreated by migration or restore.
const consoleDevice = "rootfs/dev/console"
const dockerDevice = "rootfs/overlay/upper/opt/docker/volumes/backingFsBlockDev"

func archiveExclusions() []string {
	return []string{"--anchored", "--exclude=router-*/" + consoleDevice, "--exclude=router-*/" + dockerDevice}
}

// Hash the compressed bytes as they are written. A cancelled or oversized
// export is never published under the final name.
func compressArchive(ctx context.Context, tar, store, id string, f *os.File) (string, int64, error) {
	hash := sha256.New()
	writer := &archiveWriter{dir: filepath.Dir(f.Name()), out: io.MultiWriter(f, hash)}
	args := append(archiveExclusions(), "--numeric-owner", "-czf", "-", "-C", store, id)
	cmd := exec.CommandContext(ctx, tar, args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	cmd.WaitDelay = 2 * time.Second
	var stderr limitedBuffer
	cmd.Stdout, cmd.Stderr = writer, &stderr
	err := cmd.Run()
	if writer.err != nil {
		return "", 0, writer.err
	}
	if err != nil {
		return "", 0, fmt.Errorf("归档失败：%s", firstLine(string(stderr.b)))
	}
	if writer.written == 0 || f.Sync() != nil {
		return "", 0, errors.New("无法完成归档写入")
	}
	return hex.EncodeToString(hash.Sum(nil)), writer.written, nil
}

// The root service handles one command at a time. Reuse hashes only for
// listing, never for import verification. Each scan evicts removed files.
type archiveDigest struct {
	stat syscall.Stat_t
	sum  string
}
type archiveIndex map[string]map[string]archiveDigest

var archiveLists = make(archiveIndex)

func (index archiveIndex) list(dir string) ([]lxcroot.Archive, error) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return []lxcroot.Archive{}, nil
	}
	if err != nil {
		return nil, errors.New("无法读取归档目录")
	}
	items := []lxcroot.Archive{}
	next := make(map[string]archiveDigest)
	for _, entry := range entries {
		if entry.IsDir() || !archiveName.MatchString(entry.Name()) {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() {
			return nil, errors.New("无法核实归档文件")
		}
		st := *info.Sys().(*syscall.Stat_t)
		prior := index[dir][path]
		sum := prior.sum
		if sum == "" || prior.stat.Dev != st.Dev || prior.stat.Ino != st.Ino || prior.stat.Size != st.Size || prior.stat.Mtim != st.Mtim || prior.stat.Ctim != st.Ctim {
			sum, _, err = digestFile(path)
			if err != nil {
				return nil, errors.New("无法读取归档摘要")
			}
		}
		next[path] = archiveDigest{stat: st, sum: sum}
		id, _, _ := strings.Cut(strings.TrimPrefix(entry.Name(), "router-"), "-")
		items = append(items, lxcroot.Archive{Name: entry.Name(), Size: info.Size(), SHA256: sum, Created: info.ModTime().UnixMilli(), Container: "router-" + id})
	}
	index[dir] = next
	return items, nil
}

func deleteArchive(dir, name, expected string) error {
	if !archiveName.MatchString(name) {
		return errors.New("归档名称无效")
	}
	path := filepath.Join(dir, name)
	if dir == exportDir && expected == "" {
		return errors.New("删除备份需要 SHA-256")
	}
	if expected != "" {
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() {
			return errors.New("归档不存在或类型异常")
		}
		sum, _, err := digestFile(path)
		if err != nil || sum != expected {
			return errors.New("归档摘要已变化或无法读取，请刷新核实")
		}
	}
	if err := os.Remove(path); err != nil {
		return errors.New("删除归档失败")
	}
	return nil
}

// validateArchive streams the archive headers and rejects absolute paths,
// parent traversal and archives that are not this application's container
// layout. It never extracts and never buffers the member list.
func validateArchive(ctx context.Context, f *os.File, budget int64) error {
	gz, err := gzip.NewReader(f)
	if err != nil {
		return errors.New("归档不是有效的 tar.gz")
	}
	defer gz.Close()
	gz.Multistream(false)
	tr := tar.NewReader(gz)
	hasMeta, hasRoot := false, false
	var id string
	for entries := 0; ; entries++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		if entries > 4_000_000 {
			return errors.New("归档条目过多")
		}
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil || h == nil {
			return errors.New("归档不是有效的 tar.gz")
		}
		if h.Size < 0 || h.Size > budget-4096 {
			return errors.New("实例磁盘空间不足，解压后需保留 1 GiB")
		}
		budget -= 4096 + h.Size
		name := strings.TrimSuffix(h.Name, "/")
		top, rel, _ := strings.Cut(name, "/")
		if !lxcID.MatchString(top) || (id != "" && id != top) || filepath.Clean(name) != name {
			return errors.New("归档包含非本容器的路径")
		}
		id = top
		switch {
		case rel == "" || rel == "rootfs":
			if h.Typeflag != tar.TypeDir {
				return errors.New("归档目录类型异常")
			}
		case rel == ".configure" || strings.HasPrefix(rel, ".configure/"):
			return errors.New("归档包含未完成的配置事务 .configure，拒绝恢复")
		case rel == "meta.json":
			if hasMeta || h.Typeflag != tar.TypeReg || h.Size > 8192 {
				return errors.New("归档实例记录无效")
			}
			hasMeta = true
		case strings.HasPrefix(rel, "rootfs/"):
			hasRoot = true
			switch h.Typeflag {
			case tar.TypeChar, tar.TypeBlock:
				// Both excluded by the extractor, including on legacy backups.
				if rel != consoleDevice && rel != dockerDevice {
					return errors.New("归档包含不支持的设备文件")
				}
			case tar.TypeDir, tar.TypeReg, tar.TypeSymlink:
			case tar.TypeLink:
				if !strings.HasPrefix(h.Linkname, id+"/rootfs/") || filepath.Clean(h.Linkname) != h.Linkname {
					return errors.New("归档硬链接不属于来宾")
				}
			default:
				return errors.New("归档包含不支持的来宾文件类型")
			}
		default:
			if strings.Contains(rel, "/") || h.Typeflag != tar.TypeReg {
				return errors.New("归档包含异常的宿主配置文件")
			}
		}
	}
	// tar.Reader stops at the tar end marker. Consume gzip padding and verify
	// its trailer before handing this same descriptor to the extractor.
	if n, err := io.Copy(io.Discard, io.LimitReader(gz, 1<<20)); err != nil || n == 1<<20 {
		return errors.New("归档尾部损坏")
	}
	if !hasMeta || !hasRoot {
		return errors.New("归档不是本应用的容器备份")
	}
	return nil
}

// extractArchive unpacks a container archive into dest after checking that it
// only contains this application's container layout.
func extractArchive(ctx context.Context, path, dest, expected string) (string, lxcroot.InstanceSpec, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > lxcroot.MaxArchiveBytes {
		return "", lxcroot.InstanceSpec{}, errors.New("归档文件缺失或过大")
	}
	tar := toolPath("tar")
	if tar == "" {
		return "", lxcroot.InstanceSpec{}, errors.New("系统缺少 tar")
	}
	if err := os.MkdirAll(dest, 0700); err != nil {
		return "", lxcroot.InstanceSpec{}, errors.New("无法创建解压目录")
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", lxcroot.InstanceSpec{}, errors.New("归档无法读取")
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !os.SameFile(info, st) || st.Sys().(*syscall.Stat_t).Nlink != 1 {
		return "", lxcroot.InstanceSpec{}, errors.New("归档文件发生变化")
	}
	if expected != "" {
		h := sha256.New()
		if n, err := io.Copy(h, io.LimitReader(f, lxcroot.MaxArchiveBytes+1)); err != nil || n != info.Size() || hex.EncodeToString(h.Sum(nil)) != expected {
			return "", lxcroot.InstanceSpec{}, errors.New("导入文件摘要与提供的 SHA-256 不符")
		}
		if _, err := f.Seek(0, 0); err != nil {
			return "", lxcroot.InstanceSpec{}, errors.New("无法重读归档")
		}
	}
	budget, err := spaceBudget(dest)
	if err != nil {
		return "", lxcroot.InstanceSpec{}, err
	}
	if err := validateArchive(ctx, f, budget); err != nil {
		return "", lxcroot.InstanceSpec{}, err
	}
	if _, err := f.Seek(0, 0); err != nil {
		return "", lxcroot.InstanceSpec{}, errors.New("无法重读归档")
	}
	args := append(archiveExclusions(), "--numeric-owner", "-xzf", "-", "-C", dest)
	if o, err := runWithSpace(ctx, dest, f, tar, args...); err != nil {
		if o == "" {
			return "", lxcroot.InstanceSpec{}, err
		}
		return "", lxcroot.InstanceSpec{}, fmt.Errorf("解压归档失败：%s", firstLine(o))
	}
	entries, err := os.ReadDir(dest)
	if err != nil || len(entries) != 1 || !entries[0].IsDir() || !lxcID.MatchString(entries[0].Name()) {
		return "", lxcroot.InstanceSpec{}, errors.New("归档结构不符合容器备份格式")
	}
	dir := filepath.Join(dest, entries[0].Name())
	raw, err := os.ReadFile(filepath.Join(dir, "meta.json"))
	if err != nil || len(raw) > 8192 {
		return "", lxcroot.InstanceSpec{}, errors.New("归档缺少实例记录")
	}
	var spec lxcroot.InstanceSpec
	if json.Unmarshal(raw, &spec) != nil || spec.ID != entries[0].Name() {
		return "", lxcroot.InstanceSpec{}, errors.New("归档的实例记录无效")
	}
	return dir, spec, nil
}

// importContainer restores an archive as a brand new container: new id, new
// MAC, regenerated LXC configuration and OVS hooks. The source is untouched.
func importContainer(ctx context.Context, path string, opts lxcroot.ImportOptions) (lxcroot.InstanceSpec, error) {
	if !importPathRE.MatchString(path) {
		return lxcroot.InstanceSpec{}, errors.New("导入文件路径无效")
	}
	if len(opts.SHA256) != 64 {
		return lxcroot.InstanceSpec{}, errors.New("缺少上传文件摘要")
	}
	dataDir, err := filepath.EvalSymlinks(appVar)
	if err != nil || filepath.Dir(path) != filepath.Join(dataDir, "imports") {
		return lxcroot.InstanceSpec{}, errors.New("导入目录不属于本应用")
	}
	if err := os.MkdirAll(lxcStore, 0700); err != nil {
		return lxcroot.InstanceSpec{}, errors.New("无法准备 LXC 存储目录")
	}
	tmp, err := os.MkdirTemp(lxcStore, ".import-")
	if err != nil {
		return lxcroot.InstanceSpec{}, errors.New("无法创建导入目录")
	}
	defer os.RemoveAll(tmp)
	dir, spec, err := extractArchive(ctx, path, tmp, opts.SHA256)
	if err != nil {
		return lxcroot.InstanceSpec{}, err
	}
	old := spec
	spec.ID = "router-" + randomSuffix()
	if opts.Name != "" {
		spec.Name = opts.Name
	}
	if opts.Bridge != "" {
		spec.Bridge = opts.Bridge
	}
	if opts.AddressMode != "" {
		spec.AddressMode = opts.AddressMode
		if opts.AddressMode == "dhcp" {
			spec.Address, spec.Gateway, spec.DNS = "", "", nil
		}
	}
	if opts.Address != "" {
		spec.Address = opts.Address
	}
	if opts.Gateway != "" {
		spec.Gateway = opts.Gateway
	}
	if len(opts.DNS) != 0 {
		spec.DNS = opts.DNS
	}
	spec.MAC = opts.MAC
	if spec.MAC == "" {
		spec.MAC = randomMAC()
	}
	net, err := validLXCNetwork(spec)
	if err != nil {
		return lxcroot.InstanceSpec{}, err
	}
	bridges, err := rootBridges(ctx)
	if err != nil || !slices.Contains(bridges, spec.Bridge) {
		return lxcroot.InstanceSpec{}, errors.New("所选 OVS 网桥当前不可见")
	}
	if net.AddressMode == "static" {
		if ip := guestIP(net.Address); ip != "" && addressInUse(spec.Bridge, ip) {
			return lxcroot.InstanceSpec{}, fmt.Errorf("地址 %s 已被占用，请改用其他地址导入", ip)
		}
	}
	root := filepath.Join(dir, "rootfs")
	if err := verifyExtractedRootFS(root); err != nil {
		return lxcroot.InstanceSpec{}, err
	}
	if err := updateImportedLAN(root, old, spec); err != nil {
		return lxcroot.InstanceSpec{}, err
	}
	if _, err := os.Lstat(filepath.Join(root, "etc", "init.d", "rcS")); errors.Is(err, os.ErrNotExist) {
		if err := writeGuestScript(root, "etc/init.d/rcS", []byte(guestRCS)); err != nil {
			return lxcroot.InstanceSpec{}, err
		}
	}
	for name, body := range map[string]string{"etc/fnos-router-init": guestInit, "etc/fnos-router-boot": guestBoot} {
		if err := writeGuestScript(root, name, []byte(body)); err != nil {
			return lxcroot.InstanceSpec{}, err
		}
	}
	final := filepath.Join(lxcStore, spec.ID)
	if err := writeContainerFiles(dir, final, spec, net); err != nil {
		return lxcroot.InstanceSpec{}, err
	}
	if err := os.Rename(dir, final); err != nil {
		return lxcroot.InstanceSpec{}, errors.New("无法发布导入的容器")
	}
	return spec, nil
}

// restoreSnapshot replaces a stopped container with one of its snapshots.
func restoreSnapshot(ctx context.Context, id, name string) error {
	return restoreSnapshotAt(ctx, lxcStore, snapshotDir, id, name, func() bool { return lxcState(ctx, id) == "stopped" })
}

func restoreSnapshotAt(ctx context.Context, store, snapshots, id, name string, stopped func() bool) error {
	if !lxcID.MatchString(id) || !archiveName.MatchString(name) || !strings.HasPrefix(name, id+"-") {
		return errors.New("快照名称无效")
	}
	target := filepath.Join(store, id)
	if err := checkStoppedTree(target, stopped); err != nil {
		return err
	}
	path := filepath.Join(snapshots, name)
	if info, err := os.Lstat(path); err != nil || !info.Mode().IsRegular() {
		return errors.New("快照不存在")
	}
	tmp, err := os.MkdirTemp(store, ".restore-")
	if err != nil {
		return errors.New("无法创建恢复目录")
	}
	defer os.RemoveAll(tmp)
	dir, spec, err := extractArchive(ctx, path, tmp, "")
	if err != nil {
		return err
	}
	if spec.ID != id {
		return errors.New("快照不属于该容器")
	}
	if err := verifyExtractedRootFS(filepath.Join(dir, "rootfs")); err != nil {
		return err
	}
	if err := checkStoppedTree(target, stopped); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return replaceStoppedContainer(target, dir)
}

func replaceStoppedContainer(target, dir string) error {
	stash := target + ".restore-old"
	if _, err := os.Lstat(stash); !errors.Is(err, os.ErrNotExist) {
		return errors.New("检测到上次恢复的暂存目录，请先由管理员核对，未覆盖原数据")
	}
	if err := os.Rename(target, stash); err != nil {
		return errors.New("无法暂存旧容器目录")
	}
	if err := os.Rename(dir, target); err != nil {
		// Roll back so a failed restore never leaves the container missing.
		if err := os.Rename(stash, target); err != nil {
			return errors.New("恢复与回滚均未完成，原容器保留在 .restore-old 目录，请停止操作并核对")
		}
		return errors.New("无法恢复容器目录，已保留原容器")
	}
	if err := os.RemoveAll(stash); err != nil {
		return errors.New("容器已恢复，但旧目录清理失败，请手动核对 " + stash)
	}
	return nil
}
