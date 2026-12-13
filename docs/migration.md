# iStoreOS / OpenClash 备份、迁移与回退

**当前 FPK 是 LXC 验证预览，不会在飞牛上执行容器导出、导入或接网。** 下文区分已实现的规划检查、可在实验环境验证的虚拟机归档，以及需要在隔离 fnOS 上继续验收的操作。不要仅凭此预览删除原实例或唯一一份数据。

## 1. 识别备份类型

| 来源 | 可以复用的能力 | 本项目当前边界 |
| --- | --- | --- |
| Incus 管理的 LXC 系统容器 | [Incus 原生 export/import](https://linuxcontainers.org/incus/docs/main/howto/instances_backup/) | 生成命令参数和复核元数据，不运行命令。容器需要目标端提供内核功能。 |
| 原生 LXC，未由 Incus 托管 | [lxc-to-incus 预检](https://linuxcontainers.org/incus/docs/main/howto/migrate_from_lxc/) | 只规划指定单个已关机实例的 dry-run。不直接转换，不提供跨主机恢复。 |
| KVM 实验分支的 x86_64 虚拟机 | [.fnrb 整机冷备份](../internal/backup/README.md) | 可在文件夹内导出、校验及恢复磁盘，不适用于容器。默认 FPK 不启用 KVM 实验操作。 |

用于**初装**的 rootfs 下载包不包含你后来安装的软件、订阅或规则。即使文件扩展名都是 tar.gz，也不代表三种来源可以互相导入。

## 2. 停机前列清单

1. 记录设备架构、原实例名称和身份、系统版本、存储池、网络配置集、网桥、VLAN、MAC、网段、网关和 DNS。另记主路由的管理地址，以及测试客户端原来的网关和 DNS。
2. 从来宾核对已安装软件、OpenClash 配置目录、核心程序、规则/数据库、自定义脚本以及它们实际所在的挂载点。不要只检查某个固定目录。**只有写入受管持久存储的数据才可能被恢复**；内存、临时目录、外部服务和挂载到宿主上的共享目录不会随实例自动迁移。
3. Incus 需核对展开后的设备和实际卷清单。规划器接受一个根卷及同一池内、由本应用登记的独占 `dependent=true` 自定义卷。不接受任意宿主绑定目录、独立卷或无法核对的设备。需要另存的卷请走[上游卷备份](https://linuxcontainers.org/incus/docs/main/howto/storage_backup_volume/)。**不要为了通过检查修改 dependent**，因为[该卷也会随实例一起删除](https://linuxcontainers.org/incus/docs/main/reference/devices_disk/)。
4. 把依赖该旁路由的测试终端恢复到主路由，先确认仍能访问 NAS。正常关机，不是挂起、暂停或保留运行态。导出期间禁止重启、调整卷和修改配置。为临时文件、归档和完整恢复预留空间，不按压缩后大小估算。

## 3. 导出与传输

- **Incus 规划器**核对本机 API 扩展与 CLI 选项，不根据程序名称猜测能力。规划的原生导出不使用 `--optimized-storage`、`--root-only` 或 `--instance-only`，避免绑定原存储驱动或跳过依赖卷和快照。历史快照也可能携带旧权限和旧密钥，执行前必须另行复核。详见[规划器约束](../internal/lxcmigrate/README.md)。
- **KVM 原型**保留当前系统盘和所有登记的数据盘、可选 EFI 变量和设置，磁盘总量不超过 64 GiB；不保留快照树或内存。仅在明确指定受管 QCOW2 时调用受信系统的 `/usr/bin/qemu-img` 展开差分链。当前管理器登记的 raw 盘直接流式读取，不调用转换器。
- **两个路径都没有内置加密。** 归档可能含订阅链接、密码、私钥和旧快照。只经已认证的加密通道传输，存放在权限受限的加密卷。单独记录最终文件长度及 SHA-256，并通过可信渠道核对文件和元数据。散列不能证明来源，不能信任陌生包中自带的校验文件或来源声明。
- 导出中断时丢弃不完整文件。不要解压再重打包 Incus 归档：普通复制或非特权 tar 解压可能改变 UID/GID、扩展属性（xattr）、文件能力、ACL、链接和设备节点。虚拟机 raw 盘保存的是文件系统字节，不能用它替代容器的 UID 映射和设备授权。

## 4. 恢复与验收

1. 只考虑同架构的恢复。Incus 规划器区分 `x86_64` 和 `aarch64`，并要求两端一致；这不代表已在 ARM 飞牛验证。核对配置集、存储池、文件系统对 xattr/ACL 的支持、UID/GID 范围、TUN 和 nftables/TPROXY、已有 OVS 网桥。缺项时停在预检，不自动装模块或切换成特权容器。
2. 使用全新实例名，核实没有同名卷，不覆盖源实例。Incus 规划强制 `--copy` 和 `boot.autostart=false`；带网卡时要求能设置 [`connected=false`](https://linuxcontainers.org/incus/docs/main/reference/devices_nic/)，不支持就拒绝规划。不得直接把归档元数据作为宿主指令执行。KVM 原型在私有临时目录校验清单、磁盘和压缩流后，才原子发布到新目录。
3. 先保持网卡断开，逐项比对磁盘或卷、OpenClash 插件与核心版本、配置文件散列、自定义脚本和运行权限。容器额外检查典型文件的 UID/GID、xattr、ACL 与设备权限。严禁直接在 NAS 根目录解压容器归档。
4. 首次联网前核实来宾静态地址、MAC、DHCP、IPv6 RA 和 DNS。**生成新身份不会重写来宾静态 IP**。沿用旧地址时，原机必须继续离线。仅在隔离网段使用一个测试终端，确认访问 NAS、主路由和来宾管理页正常，再验证 DNS、转发与订阅更新。验收前不要更改整个局域网的默认网关。

## 5. 失败时怎么退回

验证失败就保持新实例离线。若已试接，先断开新实例的虚拟网卡并停机，将测试客户端网关和 DNS 改回原值；确认新实例没有占用原地址后，才重启旧实例。保留原归档、原实例和异常记录，核实新建卷归属再处理残留。不要删除 OVS 网桥、改 NAS 主网口，或在不确定导入是否成功时反复覆盖。

## 6. 验证证据与缺口

在仓库根目录运行：

```sh
go test -race -v ./internal/backup ./internal/lxcmigrate
go vet ./internal/backup ./internal/lxcmigrate
```

要走完整的管理器 HTTP 路径，可按[演示回归步骤](development.zh-CN.md#一条命令回归演示流程)运行 `python3 tools/check-preview.py dist/router-manager`。它在同一台电脑上验证 KVM 合成盘的停机导出、截断文件拒收、导入新 ID、内容一致及重启后保留网络复核要求。它不调用真实 Incus、libvirt 或飞牛，也没有迁移 OpenClash 数据。

本轮已验证固定样本的参数和拒绝条件、临时目录的多盘与 EFI 回环、损坏/重复/异常路径归档拒绝、取消与并发导入、GNU tar 与 sha256sum 互通。测试只用合成文件；本次环境没有系统 qemu-img，真实差分盘转换测试跳过，模拟转换已通过。

**尚未验证**：实际 Incus/LXC 操作、含真实 OpenClash 的备份、跨飞牛设备恢复、目标端 xattr/UID 正确性、OVS 试接与转发。执行器接入和隔离实机验收之前，不应将上述步骤理解为当前预览包已有的一键迁移功能。
