package main

import (
	"archive/tar"
	"bufio"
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
	temporaryName = regexp.MustCompile(`^\.archive-[0-9]{1,10}$`)
	archiveName   = regexp.MustCompile(`^router-[a-f0-9]{10}-[0-9]{10,}\.tar\.gz$`)
	importPathRE  = regexp.MustCompile(`^/vol[0-9]+/@appdata/fnos-router/imports/[a-f0-9]{32}\.tar\.gz$`)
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
		if err := recoverLinkedPublication(dir, entries, gid); err != nil {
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

// 1.1.4 published by link then unlink. Only retire the redundant temporary
// name of an exact root-owned, same-directory two-link publication. The
// normal ownership/link-count checks below still reject every other pair.
func recoverLinkedPublication(dir string, entries []os.DirEntry, gid int) error {
	type identity struct{ dev, ino uint64 }
	temps := map[identity]string{}
	for _, entry := range entries {
		if !temporaryName.MatchString(entry.Name()) {
			continue
		}
		var st syscall.Stat_t
		path := filepath.Join(dir, entry.Name())
		if syscall.Lstat(path, &st) == nil && st.Uid == 0 && int(st.Gid) == gid && st.Mode == syscall.S_IFREG|0640 && st.Nlink == 2 {
			temps[identity{st.Dev, st.Ino}] = path
		}
	}
	if len(temps) == 0 {
		return nil
	}
	for _, entry := range entries {
		if !archiveName.MatchString(entry.Name()) {
			continue
		}
		var st syscall.Stat_t
		if syscall.Lstat(filepath.Join(dir, entry.Name()), &st) != nil || st.Nlink != 2 {
			continue
		}
		if tmp, ok := temps[identity{st.Dev, st.Ino}]; ok {
			if os.Remove(tmp) != nil || syncDirectory(dir) != nil {
				return errors.New("上次发布的临时归档名称清理失败，请核对")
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

type archiveReader struct {
	ctx context.Context
	src io.Reader
}

func (r archiveReader) Read(b []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.src.Read(b)
}

func digestFile(ctx context.Context, path string) (string, int64, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, archiveReader{ctx, f})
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
	raw, err := readGuestFile(source, "meta.json", 8192)
	var spec lxcroot.InstanceSpec
	if err != nil || json.Unmarshal(raw, &spec) != nil || spec.ID != id {
		return lxcroot.Archive{}, errors.New("备份前无法核实实例配置")
	}
	tar := toolPath("tar")
	if tar == "" {
		return lxcroot.Archive{}, errors.New("系统缺少 tar")
	}
	if err := checkManagedTree(source, source, spec); err != nil {
		return lxcroot.Archive{}, err
	}
	name := id + "-" + strconv.FormatInt(time.Now().UnixMilli(), 10) + ".tar.gz"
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
			err = verifyArchive(ctx, f, 1<<62, sum)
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
	if err := checkManagedTree(source, source, spec); err != nil {
		return lxcroot.Archive{}, err
	}
	if err := ctx.Err(); err != nil {
		return lxcroot.Archive{}, err
	}
	// Publish with one rename: a crash must not leave two names on one inode.
	if err := atomicRename(tmp, out, noReplace); err != nil {
		return lxcroot.Archive{}, errors.New("无法发布归档，请检查重名或磁盘空间")
	}
	a := lxcroot.Archive{Name: name, Size: size, SHA256: sum, Created: time.Now().UnixMilli(), Container: id}
	if err := syncDirectory(dir); err != nil {
		return a, publishedError("归档已发布，但目录未能同步，请刷新核对")
	}
	return a, nil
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

// Only stat entries on the serial root channel. Hashing a directory full of
// multi-GiB archives on every cold start would block every container command.
func listArchivePage(ctx context.Context, dir, id string, page int) (lxcroot.ArchivePage, error) {
	out := lxcroot.ArchivePage{Page: 1, Pages: 1, Items: []lxcroot.Archive{}}
	if page < 1 || (id != "" && !lxcID.MatchString(id)) {
		return out, errors.New("归档分页或容器标识无效")
	}
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return out, nil
	}
	if err != nil {
		return out, errors.New("无法读取归档目录")
	}
	var all []lxcroot.Archive
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return out, err
		}
		name := entry.Name()
		if entry.IsDir() || !archiveName.MatchString(name) || (id != "" && !strings.HasPrefix(name, id+"-")) {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			return out, errors.New("归档已变化，请刷新核实")
		}
		version := lxcroot.ArchiveVersion(info)
		if version == "" {
			return out, errors.New("无法核实归档文件")
		}
		out.Bytes += info.Size()
		all = append(all, lxcroot.Archive{Name: name, Container: name[:len("router-0123456789")], Version: version, Created: info.ModTime().UnixMilli(), Size: info.Size()})
	}
	slices.SortFunc(all, func(a, b lxcroot.Archive) int {
		if a.Created > b.Created {
			return -1
		}
		if a.Created < b.Created {
			return 1
		}
		return strings.Compare(b.Name, a.Name)
	})
	out.Total = len(all)
	out.Pages = max(1, (len(all)+lxcroot.ArchivePageSize-1)/lxcroot.ArchivePageSize)
	out.Page = min(page, out.Pages)
	start := (out.Page - 1) * lxcroot.ArchivePageSize
	out.Items = append(out.Items, all[start:min(start+lxcroot.ArchivePageSize, len(all))]...)
	return out, nil
}

func deleteArchive(ctx context.Context, dir, name, expected string) error {
	if !archiveName.MatchString(name) {
		return errors.New("归档名称无效")
	}
	path := filepath.Join(dir, name)
	if dir == exportDir && expected == "" {
		return errors.New("删除备份需要 SHA-256")
	}
	info, err := os.Lstat(path)
	if err != nil || lxcroot.ArchiveVersion(info) == "" {
		return errors.New("归档不存在或类型异常")
	}
	if expected != "" {
		sum, _, err := digestFile(ctx, path)
		if err != nil || sum != expected {
			return errors.New("归档摘要已变化或无法读取，请刷新核实")
		}
	}
	if after, err := os.Lstat(path); err != nil || lxcroot.ArchiveVersion(after) != lxcroot.ArchiveVersion(info) {
		return errors.New("归档已更换，未删除，请刷新核实")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := os.Remove(path); err != nil {
		return errors.New("删除归档失败")
	}
	if err := syncDirectory(dir); err != nil {
		return errors.New("归档已删除，但目录同步失败，请刷新核对")
	}
	return nil
}

// Hash the same compressed stream that passed structural validation. This
// avoids an extra full read on restore and verifies the actual stored bytes
// against the compressor's digest before a new archive can be published.
func verifyArchive(ctx context.Context, f *os.File, budget int64, expected string) error {
	h := sha256.New()
	if err := validateArchive(ctx, io.TeeReader(f, h), budget); err != nil {
		return err
	}
	if expected != "" && hex.EncodeToString(h.Sum(nil)) != expected {
		return errors.New("归档与选定的 SHA-256 不符，文件可能已更换，请刷新核对")
	}
	return nil
}

// validateArchive streams the archive headers and rejects absolute paths,
// parent traversal and archives that are not this application's container
// layout. It never extracts and never buffers the member list.
func validateArchive(ctx context.Context, f io.Reader, budget int64) error {
	raw := bufio.NewReader(archiveReader{ctx, f})
	gz, err := gzip.NewReader(raw)
	if err != nil {
		return errors.New("归档不是有效的 tar.gz")
	}
	defer gz.Close()
	gz.Multistream(false)
	tr := tar.NewReader(archiveReader{ctx, gz})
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
	if _, err := raw.ReadByte(); err != io.EOF {
		return errors.New("归档包含多余的压缩数据")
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
	version := lxcroot.ArchiveVersion(st)
	if version == "" || lxcroot.ArchiveVersion(info) != version {
		return "", lxcroot.InstanceSpec{}, errors.New("归档文件发生变化")
	}
	budget, err := spaceBudget(dest)
	if err != nil {
		return "", lxcroot.InstanceSpec{}, err
	}
	if err := verifyArchive(ctx, f, budget, expected); err != nil {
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
	if after, err := os.Lstat(path); err != nil || lxcroot.ArchiveVersion(after) != version {
		return "", lxcroot.InstanceSpec{}, errors.New("解包期间归档已变化，未提交")
	}
	entries, err := os.ReadDir(dest)
	if err != nil || len(entries) != 1 || !entries[0].IsDir() || !lxcID.MatchString(entries[0].Name()) {
		return "", lxcroot.InstanceSpec{}, errors.New("归档结构不符合容器备份格式")
	}
	dir := filepath.Join(dest, entries[0].Name())
	raw, err := readGuestFile(dir, "meta.json", 8192)
	if err != nil {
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
	if err := upgradeRCS(dir); err != nil {
		return lxcroot.InstanceSpec{}, err
	}
	if err := checkManagedTree(dir, final, spec); err != nil {
		return lxcroot.InstanceSpec{}, err
	}
	if err := prepareGuestBoot(dir); err != nil {
		return lxcroot.InstanceSpec{}, err
	}
	if err := ctx.Err(); err != nil {
		return lxcroot.InstanceSpec{}, err
	}
	if err := os.Rename(dir, final); err != nil {
		return lxcroot.InstanceSpec{}, errors.New("无法发布导入的容器")
	}
	return spec, nil
}
