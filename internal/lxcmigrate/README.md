# 在两台飞牛之间迁移 iStoreOS

这里有两层能力。**当前 FPK 没有真实的 LXC 一键导入、导出或接网入口。** 本包不启动程序、不在宿主机解包、不连接网桥。控制器必须自行接入受信的本机 Incus、配对密钥、锁和确认界面。操作前先读[迁移与回退手册](../../docs/migration.md)。

| 入口 | 做什么 | 不做什么 |
| --- | --- | --- |
| `Detect`、`PlanExport`、`PlanImport` | 对照本地 API 扩展和 CLI 参数，生成本机 Incus 参数表 | 不是命令执行器，也不证明文件来源 |
| `Store.Export`、`Store.Verify` | 流式封装、签名、校验原生 Incus 备份，验证盘卷和快照目录覆盖 | 不转换 rootfs，不自行实现 Incus 的 YAML、ACL 或 UID/GID 恢复 |
| `Verified.Preflight`、`Verified.Restore` | 验证目标条件；明确同意后仅调用一次注入的离线导入适配器，复核返回的实例状态 | 不自动启动、联网、配置 NAS 或删除失败实例 |
| `NativeCheck` | 为已关机、默认 lxcpath 下的单个受管独立 LXC 生成 `lxc-to-incus --dry-run` 参数 | 不实际转换。独立的 [lxc-copy](https://linuxcontainers.org/lxc/manpages/man1/lxc-copy.1.html) 本地克隆不是跨设备 Incus 备份 |

只想在本地核验已收到的包：使用 [router-verify 只读验包工具](../../cmd/router-verify/README.md)，不需要 Incus、root 权限或目标宿主网络。

## 包里有哪些内容

外层是**未加密的标准 tar**，格式标识 `fnos-router/incus-v1`，按顺序只允许三个普通文件：

1. `manifest.json`：规范 JSON，记录架构、旧实例名和 UUID、基础镜像指纹、原网桥、网卡、TUN、池、卷、挂载点、快照、原生流字节数、展开后 tar 字节数及原生流 SHA-256。清单不含所有权密钥或任何可执行参数。
2. `manifest.ed25519`：原始 64 字节签名。**接收端必须通过独立可信渠道固定来源公钥。** 不能相信上传者随包附带的公钥。验签绑定清单，SHA-256 将清单与原生数据绑定；散列本身只检查一致性。
3. `incus.tar.gz`：本机 [Incus 原生 export](https://github.com/lxc/incus/blob/main/cmd/incus/export.go) 的标准输出，逐字节保留，不重新压缩。iStoreOS 用户态、OpenClash 插件、核心、订阅、规则、数据库和自定义脚本**只有实际写入受管持久存储才会保留**。不迁移内存、宿主内核、网桥、模块、未纳管盘和外部服务。

不能把初装 rootfs、裸 Incus 文件、独立 LXC 目录或实验用 KVM 的 `.fnrb` 直接传给 `Store.Verify`。不要在 NAS 上解包或用普通 tar 重建原生流。归档可能含密码、订阅和旧快照，须经加密通道传输并存放在受保护的加密卷；签名不提供保密性。

## 接入控制器

**所有观察值来自本机可信服务，不接受浏览器传入的权限标志、配置字典、命令行、文件路径或密钥。** 依赖系统管理员准备的受限项目和已修补的非集群 Incus。确认本机 API 扩展与 `incus export --help`、`incus import --help`，使用固定受信程序路径、干净环境和本机系统 socket；不拼 shell，不向网页公开 Incus API 或原始 stderr。

分开判断导出和恢复能力。恢复计划始终指定目标池和新名称，因此即使只有根盘或两端池名相同，也要确认服务端同时报告 `container_backup`、`container_backup_override_pool`、`backup_override_name`、`backup_override_config` 和 `backup_import_copy`。缺少其中任一项就不生成恢复参数，不能退回原身份导入。参见[上游客户端的逐项检查（固定提交）](https://github.com/lxc/incus/blob/5d54acf78d5fb3cc016311d8dbc5d40c4b2a521e/client/incus_instances.go#L520-L554)；源码不能代替目标机实测。

### 1. 来源核实与导出

- 在应用锁内读取 `fnos-router` 专用项目的受管实例：名称为 `fnos-router-<32 位小写十六进制 ID>`。控制器从私有记录提供 `Identity`，只传 ID、池、UUID、完整镜像指纹和派生的 `Marker`；**绝不传 Record.Secret**。核对实例完全关机、非 stateful、非 ephemeral、无配置集、展开配置、设备和隔离 UID/GID 映射。确认之前不要设置 `PolicyVerified`。
- 在同一锁内核对本机受限项目明确允许备份后，控制器才可设置 `Capture.BackupAllowed`。项目策略缺失、禁止或无法读取时不执行导出；API 或 CLI 存在不能代替权限，工具不会替你修改项目权限。
- `Profiles` 和 `ReviewedSnapshots` 均须显式提供；没有配置集或快照时用空切片，不能用 nil 表示“已检查”。历史快照须由控制器逐一审查状态、权限、设备和卷清单。导出期间禁止重启、改配置、重挂卷。先在来宾核对持久化位置，不要只看某个固定目录。
- 只支持受管根盘以及同池、独占且已登记的 `dependent=true` 文件系统卷。绑定目录、共享盘、任意宿主设备和未纳管卷会阻止完整导出。普通卷另行使用[上游卷备份](https://linuxcontainers.org/incus/docs/main/howto/storage_backup_volume/)，**不要为通过检查修改 dependent**，它会影响[卷随实例删除的行为](https://linuxcontainers.org/incus/docs/main/reference/devices_disk/)。
- 使用已有的、本用户所有的私有绝对目录（建议 0700），禁用符号链接或共享目录。临时文件 0600 排他创建，写入前即解除目录链接，关闭文件描述符后释放。调用 `store.Export(ctx, capture, signingKey, exportAdapter, dst)`；适配器只能执行给定本机参数并写入 stdout，必须等待命令成功结束。仅在返回成功且输出已同步后无覆盖地发布文件；失败丢弃部分输出。签名密钥由本地密钥管理负责，不可复用实例所有权密钥。
- 不加 `--optimized-storage`、`--instance-only` 或 `--root-only`。按[上游存储布局](https://github.com/lxc/incus/blob/main/internal/server/storage/backend.go)检查根目录、快照及各设备对应的卷目录。要求当前卷与已审快照一一对应，布局不符时拒绝，不静默丢数据。
- 对本项目的完整系统冷备份，当前容器和**每一份系统快照**的 `rootfs` 内都须至少有一个普通文件。[Incus 6.0.4 的非优化导出](https://github.com/lxc/incus/blob/v6.0.4/internal/server/storage/drivers/generic_vfs.go#L614-L691)逐份遍历快照和当前文件系统。仅有目录、链接、同名数据卷的历史文件或快照元数据不算系统根盘内容。独立的数据卷及其快照仍允许为空。这是最低结构检查，不证明每条规则、订阅或系统设置都在。

### 2. 接收、预检与确认

1. 调用 `v, err := store.Verify(ctx, src, pinnedPublicKey)`，成功后立即 `defer v.Close()`。先验签，再写入私有临时文件并核对长度、摘要、单个 gzip 流、校验尾、tar 成员和覆盖清单。拒绝缺项、多余内容、重复名称、异常路径和链接穿越。保留正常来宾符号链接的原始字节，绝不跟随它们。
2. 向本地控制器申请一个**新的候选身份**：新 ID、新派生标记、UUID 留空，镜像指纹必须与已确认的来源相同。通过 `v.Preflight(receiver)` 生成只读复核信息。目标需同架构（`x86_64` 或 `aarch64`），核实项目限制、池、隔离 UID/GID、内核、xattr/ACL、TUN 和存储空间；列出当前实例和实际卷（含残留根盘），确认无重名。有依赖卷时不跨池改名；只有根盘时可选其他已核实的池。
3. 有网卡时由管理员明确选择已有目标 OVS，预检同时核对桥名与 UUID。目标不支持 `nic_attached_connected`、策略禁用网卡或无法确认隔离时直接拒绝。**当前离线生命周期策略阻止网卡，不能为了迁移绕过它。** 无网卡的实例不会自动补网卡。不要把旧桥名当成新设备的默认值。
4. 对用户展示来源、归档摘要、新名称、池、目标桥和离线约束。用户独立确认后，控制器从已认证会话生成 `Approval{Reference: review.Reference, ApproveOffline: true}`。引用只对本次预检有效，重新预检即作废；它不是可替代身份认证的令牌。对话取消、超时、退出或放弃预检时关闭句柄。

### 3. 恢复与失败处理

- 持有迁移锁调用 `v.Restore(ctx, approval, freshProbe, importAdapter)`。先重读同一匿名文件的 SHA-256，再进行只读的目标复查。确认绑定目标身份、参数、存储和网桥 UUID，桥同名重建也必须重新预检。合法确认只消费一次，并发调用和句柄副本共享状态。
- 唯一会写入目标的边界是受信的 `importAdapter`。适配器先持久化预留记录，再将同一文件的字节送入[本机 Incus import](https://github.com/lxc/incus/blob/main/cmd/incus/import.go)，使用 `--copy`、新所有权标记、`boot.autostart=false`，有网卡时按[上游桥接 NIC 定义](https://linuxcontainers.org/incus/docs/main/reference/devices_nic/)同时强制 `attached=false`（未插入）和 `connected=false`（链路关闭）、重映射目标桥并清空旧的显式 MAC、IPv4 和 IPv6。不得把带有标记的原始参数表写入日志。
- 导入时再次流式计算适配器实际读取的原生字节摘要，不额外遍历暂存文件。即使适配器返回成功、字节数相同，摘要不符也返回 `ErrReconcile`，不绑定新身份。此时数据可能已写入，不能据此认定已经回滚或目标内容正确。
- 适配器必须独立回读实例、卷和快照，返回经过生命周期策略检查的 `Instance`。只有核实新 UUID、标记、停机状态、断网、挂载点和全部卷后，才能绑定新记录。若返回 `ErrReconcile`，可能已产生部分数据，保持离线，保留记录，先对账，**不自动重试或删除**。
- 另行核对来宾文件摘要、UID/GID、权限、ACL、xattr、OpenClash 版本以及静态地址、DHCP 和 IPv6 RA。新宿主身份不会改写来宾内的静态 IP。接网和开机不属于本授权，复用旧地址时源机须保持离线。

## 限额与证据

- 每个原生压缩流及其展开 tar 各自上限 64 GiB，可用 `MaxNativeBytes` 和 `MaxExpandedBytes` 进一步收紧；0 表示默认上限。外层清单最大 64 KiB。最多 16 个依赖卷、64 个快照、262144 个原生成员；名称累计 16 MiB、单项路径 4096 字节。拒绝特殊设备、稀疏扩展和未知布局。预检以压缩量加展开量作最低空间要求，不替代底层卷配额、临时空间和文件系统开销检查。
- 控制器还须限制上传长度、并发量和 I/O 超时。上下文取消可在分块操作间停止处理，已阻塞的网络读写必须由传输层主动中断。
- 运行 `go test -race -cover ./internal/lxcmigrate` 和 `go vet ./internal/lxcmigrate`。测试实际运行签名、摘要、tar/gzip、临时文件清理、系统 tar 互通及授权竞争；OpenClash 文件、设备、卷、快照、架构与 Incus 适配器均为合成样本。**未据此验证真实 Incus 导入、真实 OpenClash、跨机 UID/GID 恢复或 OVS 联网。**
