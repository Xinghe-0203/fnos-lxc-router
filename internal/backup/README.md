# KVM 实验模块：整机冷备份与离线取回

此处只描述 **x86_64 虚拟机原型**，不是默认的 LXC 预览功能。请先参考[迁移与回退手册](../../docs/migration.md)选择正确路径。

`.fnrb` v1 是**标准 tar.gz**。扩展名用来标识旁路由备份，无需此应用就能取回系统盘。内容依次为：

- `manifest.json`：版本、x86_64 架构、源实例、时间、机器与网络设置、各文件长度和 SHA-256。原网桥、IP、MAC 只作为提示。
- `SHA256SUMS`：清单和各磁盘的标准校验文件。
- `disk0.raw`（系统盘）、可选的 `disk1.raw` 至 `disk7.raw`（受管数据盘）以及可选的 `efi.vars`。备份层可保存这些文件，不代表当前虚拟机运行层支持所有组合。

备份包含虚拟磁盘上已持久化的 iStoreOS、OpenClash、插件和订阅等数据；**不含**运行内存、快照历史、未纳管外接盘或宿主共享。若调用方发现外部数据源，传入 `External`，整机导出会中止。请先单独备份并分离这些设备。磁盘总容量上限 64 GiB，EFI 变量上限 16 MiB。清单最多 64 KiB。

## 迁移和应急恢复

1. 在源设备确认正常关机，不是暂停或保存内存。保持停机到导出成功。通过可信通道传输并存放到加密卷。**压缩和 SHA-256 既不是加密，也不能证明来源**。勿上传到公共网盘或分发给陌生人。
2. 仅在启用了兼容虚拟机运行层的隔离测试系统上导入；默认 LXC 预览不提供这项操作。导入只在新 ID 下创建文件，不自动开机，不覆盖已有实例。选择目标 OVS 网桥，复核网段、IP、MAC 和 DHCP。保留原 IP/MAC 时源机必须继续离线。更换虚拟网卡 MAC 不会替你修改来宾内的静态 IP。
3. 若应用不可用，只对**自己导出且来源可信**的文件，在隔离环境以普通用户身份操作。为解压预留全部虚拟磁盘容量。以下命令只列出文件、解压到全新私有目录并校验，不启动虚拟机：

```sh
set -eu
umask 077
archive=./router.fnrb
tar -tzf "$archive"
dest=$(mktemp -d ./restore.XXXXXXXX)
tar -xzf "$archive" -C "$dest"
(cd "$dest" && sha256sum -c SHA256SUMS)
```

核验通过后，按清单顺序把 `.raw` 副本作为**显式 raw 格式**挂到兼容的离线虚拟机，先不接网卡。不要将未经信任的磁盘挂载到 NAS 主系统。普通 tar 可以读取导出包，但自行重打包的 tar 不一定满足本应用对顺序、大小和成员类型的限制。

## 与上游的分工

- 磁盘转换直接使用 [QEMU 的 qemu-img](https://www.qemu.org/docs/master/tools/qemu-img.html)：仅对来自受控目录、已由管理员核实全部 backing file 的受管 QCOW2 差分链执行 `/usr/bin/qemu-img convert -f qcow2 -O raw <源> <临时磁盘>`，系统文件必须归 root 所有、非符号链接且组和其他用户均不可写，不指定输出 backing file。导入不尝试解析或跟随陌生宿主路径。原始盘直接按字节流读取，无须为备份单独安装转换器。
- 归档使用 Go 标准库 [archive/tar](https://pkg.go.dev/archive/tar) 与 gzip；本模块补充飞牛端要用的机器清单、兼容性检查、强制网络复核标志、校验和新目录原子发布。通过调用方持有实例生命周期锁，禁止导出期间重新开机。导出失败须丢弃未完成包。
- [libvirt 的备份 API](https://libvirt.org/formatbackup.html) 和 [virtnbdbackup](https://github.com/abbbi/virtnbdbackup) 可用于后续在线、增量方案。后者在关机时会把 full 转为 copy，旧版 libvirt 下 raw 盘默认可能排除，因此不直接用其默认策略替代本项目的全盘冷迁移，也不在 FPK 内捆绑该工具。

运行 `go test -v ./internal/backup`：存在 tar 和 sha256sum 时独立验证互通；存在受信任的 /usr/bin/qemu-img 时额外用其 create 子命令创建临时差分盘做真实转换回环。缺失的外部工具对应测试会标为 SKIP。测试不启动虚拟机，不接触现有实例。
