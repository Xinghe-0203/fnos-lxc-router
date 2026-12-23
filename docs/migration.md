# iStoreOS / OpenClash 备份、迁移与回退

**先认清实例由谁管理。** 手动管理员包使用面板的 tar.gz 归档。独立终端工具登记的原生 LXC 实例走[签名冷备](#原生-lxc-签名冷备)。Incus 和 KVM 实验使用不同格式。当前没有跨飞牛设备恢复后可用的实测结论。保留原实例、原始归档和独立的恢复手段。

## 0. 手动管理员包：容器导出、快照与导入

手动管理员包在面板「实例与网络」与「迁移」页提供容器级备份，**不需要签名冷备工具**：

- **导出备份**：容器停止后打包 `rootfs + config + meta.json + OVS 钩子` 为 `tar.gz`，附大小与 SHA-256，可在「迁移」页下载；同架构目标机可用它导入。
- **创建快照 / 恢复快照 / 删除快照**：快照保存在本机 `/var/lib/fnos-router-lxc-archives/snapshots`，恢复会覆盖该容器当前目录，需先停止。
- **导入备份**：把上传的归档恢复为**新容器**（新 ID、新 MAC，可在表单中指定名称、目标网桥和静态地址，留空沿用备份设置），地址冲突会被拒绝。导入后默认停止，需重新核对网桥与地址再启动。

选择「上游 DHCP」时，导入的新容器会清除旧静态地址、网关和 DNS。切换到静态模式时请提供完整的地址、网关和 1–3 个 DNS。沿用设置时可单独覆盖网关或 DNS。

在「迁移」展开 SHA-256，下载后用 `sha256sum 文件名.tar.gz` 比对。导入时建议填写来源端的完整摘要。跨网段迁移须另外核实网关、DNS 和来宾内部配置，修改地址不会自动推算这些值。

边界：归档**未加密**，可能含订阅、口令与来宾配置，请放在私有存储；它只覆盖该容器的 rootfs，不含外部卷、宿主网络配置或下载缓存；跨架构或跨内核能力的目标机仍需单独验证。这些归档与下面的签名冷备（`.cold`）不是同一种格式，不能互相导入。

### 1.1.4 归档与关机验证

- 导出和快照会在打包前与发布前复核停机状态和事务目录。临时归档必须通过恢复校验器的路径、类型、结构及 gzip 尾部检查。目标盘可用空间在实际解压时评估。
- 包含顶层 `.configure` 的旧包不能直接恢复。请保留原件和摘要，先在隔离目录核对事务前后的文件，优先使用上一次完整备份。禁止通过删除事务目录猜测提交结果。
- 导入不改地址时保留来宾原网络文件，显式改地址时仅合并相应的 LAN 字段。快照恢复会用选定快照替换整个实例，请先另存当前数据。

2026-12-23 已在 fnOS 的独立 LXC 目录运行 `TestIsolatedLXCRecovery`。用固定摘要的 OpenWrt rootfs、空网络和最小测试 init，检查关机信号与 STOPPED，创建快照并核对摘要，覆盖测试文件后恢复，重新启动读回原值，再次正常关机。此测试不覆盖真实 iStoreOS 业务进程、跨机迁移或 OVS 转发。

隔离测试机上可设置 `FNOS_TEST_ROOTFS` 指向匹配固定摘要的 OpenWrt 压缩包，使用管理员账户执行 `FNOS_TEST_ISOLATED_LXC=1 go test -count=1 -run '^TestIsolatedLXCRecovery$' -v ./cmd/router-root-service`。默认跳过这项测试。

### 1.0.1 容量与恢复检查

- 下载缓存和上传暂存文件在应用数据卷。容器、转换后的 rootfs 及本机归档默认位于 `/var/lib` 下。面板按各目录实际所在文件系统读取可用字节，同一磁盘的几个数字不能相加。
- 单份容器压缩归档不超过 4 GiB。上传前检查应用卷余量，解压前按文件大小加每项 4 KiB 估算。恢复期间原目录必须保留，不能用压缩包大小估算所需空间。转换系统盘时还有临时分区、rootfs 缓存和实例副本。
- 大文件写入以保留 1 GiB 为目标。外部解压和复制期间会周期性检查，仍可能受并发写入及文件系统分配影响。该检查不能约束运行中来宾或其他应用的写入。
- 导出与恢复会跳过来宾的 `dev/console` 及 `overlay/upper/opt/docker/volumes/backingFsBlockDev`。其余设备节点会阻止导入。出现 `.restore-old` 时请保留旧目录和原始快照，停止重复恢复，先由管理员确认数据归属。
- 删除前请下载并在其他设备核验摘要。面板会再次确认，服务端核对归档摘要后才删除。删除无法撤销。回收本机归档不会删除已下载的副本。

## 1. 识别备份类型

| 来源 | 可以复用的能力 | 本项目当前边界 |
| --- | --- | --- |
| 本项目登记的原生 LXC 实例 | [本机 `.cold` 冷备](../cmd/router-lxc-cold/README.md) | 可核验来源、停机导出、验签并在同架构目标准备受管根盘。不会自动创建、启动或接网。 |
| Incus 管理的 LXC 系统容器 | [Incus 原生 export/import](https://linuxcontainers.org/incus/docs/main/howto/instances_backup/) | 已实现参数规划、签名封装、验签及单次离线恢复流程的库接口，未接入面板或真实守护进程。容器仍需目标内核支持。 |
| 其他原生 LXC，计划转为 Incus | [lxc-to-incus 预检](https://linuxcontainers.org/incus/docs/main/howto/migrate_from_lxc/) | 只规划指定单个已关机实例的 dry-run。不能把未登记实例直接交给本项目的冷备工具。 |
| KVM 实验分支的 x86_64 虚拟机 | [.fnrb 整机冷备份](../internal/backup/README.md) | 可在文件夹内导出、校验及恢复磁盘，不适用于容器。默认 FPK 不启用 KVM 实验操作。 |

用于**初装**的 rootfs 下载包不包含你后来安装的软件、订阅或规则。不要靠改文件名、解压再打包或复制宿主目录转换备份格式。

### 原生 LXC 签名冷备

只在[获准的隔离环境](agent-handoff.zh-CN.md#先判断能否开始)中，由本机管理员使用独立核准的工具副本。先看[支持的对象和容量](../internal/lxcportable/README.md#数据范围和保护)。临时目录中的导出和恢复测试通过，不代表飞牛上的实际 UID/GID 映射、重启或转发已验证。

| 要确认的问题 | 如何判定 |
| --- | --- |
| 所有数据都在这个根盘里吗？ | 按[停机前清单](#2-停机前列清单)逐项核实实际持久化位置。外部卷不随盘迁移；遇到子挂载、不完整的硬链接组、ACL 或不支持的扩展属性时停止，不删文件求通过。 |
| 能导出吗？ | 正常停机后先[测量容量](../cmd/router-lxc-cold/README.md#源端)，再独立审查、批准导出。归档、回执和来源公钥须分别核实，私钥不随包传输。 |
| 能在目标机使用吗？ | [接收端](../cmd/router-lxc-cold/README.md#接收端)的 `verified-only` 只表示文件验签通过；`prepared-only` 只表示新盘已准备。还须以新身份创建、断网冷启动两次并核对软件、配置和持久文件。 |
| 换机后能恢复原业务吗？ | 如需[另存静态 LAN 候选盘](service-policy-migration.zh-CN.md#从签名备份另存隔离候选盘)，保留原样盘；新盘单独核对。再按[换机验收](production-acceptance.zh-CN.md#原生-lxc-换机验收)重做网络与分流测试。源、目标不能同时上线。 |

这里不需要 Incus 的 `backup_import_copy`。下面的 Debian 记录只说明 Incus 路径的情况。

### 为什么能启停 OpenWrt，却不能直接恢复副本？

[Debian 上的启停实测](offline-incus.zh-CN.md#复测确认正常关机)使用本地镜像创建新容器。迁移还要分别核对源项目能否生成备份、目标能否以新身份离线恢复。

**源端的原始限制。** 两次只读查看该测试项目，均为 `restricted=true`，未显式设置 `restricted.backups`。按 Incus 6.0.4 的[默认值](https://github.com/lxc/incus/blob/v6.0.4/cmd/incusd/api_project.go#L1493-L1499)与[备份权限检查](https://github.com/lxc/incus/blob/v6.0.4/internal/server/project/permissions.go#L1626-L1628)，这种配置默认阻止创建备份。原项目核对到这里即止，未发送导出请求，不是观察到了运行时拒绝。[签名导出层](../internal/lxcmigrate/README.md#1-来源核实与导出)也要求单独确认项目允许备份，不会替你放宽权限。

**同版本的实际能力。** 2026-12-14（UTC+8），先核对已验签的 Debian Incus `6.0.4-2+deb13u12` 源码。第三轮在独立测试副本上只读查询本机 `/1.0` 的 [API 扩展](https://linuxcontainers.org/incus/docs/main/api-extensions/)，并对照实装 CLI 的 `export --help` 和 `import --help`。下列核对结果与[上游扩展表](https://github.com/lxc/incus/blob/v6.0.4/internal/version/api.go)和[导入选项](https://github.com/lxc/incus/blob/v6.0.4/cmd/incus/import.go#L23-L37)一致：

| 用途 | 观察结果 |
| --- | --- |
| 源端导出 | 有 `container_backup`、`backup_compression_algorithm` 和 `--compression`。CLI 支持限定本机与项目。具备选项不代表项目允许备份。 |
| 恢复为新身份 | 能指定新名称和存储池，但缺 `backup_import_copy` 和 `--copy`；不能依靠换名来重置原 UUID、MAC 等标识。 |
| 导入时覆盖配置 | 缺 `backup_override_config`，导入专用选项只有 `--storage`，没有 `--config`、`--device`。无法按本项目要求在导入时禁用自动启动、写入新归属标记和处理设备。 |
| 额外设备 | 未报告 `dependent` 或 `nic_attached_connected`，导出没有 `--root-only`。不能据此验证依赖卷或网卡隔离。 |

[规划器](../internal/lxcmigrate/plan.go)同时要求目标服务端扩展和本机 CLI 选项；缺项就不生成导入命令。**这是对同一环境作为恢复目标的能力判断。没有发送实例备份导入请求，也没有试验另一台主机。** 不要删除 `--copy` 或设备约束强行导入。

#### 第三轮：只验证了原生导出

在独立的无网卡副本上，经单独授权，仅对本次测试项目临时允许备份。**官方 CLI 完成一次原生导出，退出码 0，生成 4,853,313 字节。** 不是 FPK 或项目签名封装器发起的导出。

| 检查 | 实测结果 |
| --- | --- |
| 源端保全 | 临时备份和快照列表在导出前后均为空。撤回临时授权后，完整项目配置与原件逐字节相同。容器 UUID 不变，保持关机，无待处理动作；PID 和进程数为 0，`network=null`。 |
| 归档内容 | 用有大小限制的只读流核对长度和 SHA-256，未在宿主挂载数据盘或解包。共 1,087 项：120 个目录、748 个普通文件、219 个链接。`index.yaml` 和 `backup.yaml` 的身份与隔离字段相符，仅有受管根盘。回环配置逐字节相同，根文件系统目录和该配置的属主符合预期。 |
| 项目原生格式检查 | [原生流检查器](../internal/lxcmigrate/native.go)以零额外卷、零快照核对这份归档，结构检查通过，展开 tar 为 12,807,168 字节。未调用 `Store.Export`，这一步不鉴别来源，也不代表已签名或可恢复。 |
| 关闭测试机 | Debian 正常关机，QEMU 退出码 0。新测试盘检查通过，父盘摘要未变。 |

**原生导出会写入源端。** 6.0.4 生成备份时会[刷新实例备份配置](https://github.com/lxc/incus/blob/v6.0.4/internal/server/storage/backend.go#L2697-L2701)。[官方 CLI](https://github.com/lxc/incus/blob/v6.0.4/cmd/incus/export.go#L70-L127)创建临时备份，下载后请求清理；单凭收到文件不能证明没有残留。

#### 开发版客户端：已验证帮助选项，仍不能恢复

Incus 上游在 [#4566](https://github.com/lxc/incus/pull/4566) 合入了复制导入选项。为区别源码记录和实际程序，2026-12-14（UTC+8）在独立无网卡的 Debian 13.8 amd64 测试机上，仅运行了 [Zabbly 日构建](https://github.com/zabbly/incus)的固定客户端帮助。未安装软件包，也未启动守护进程。

- **固定来源。** 发布者签名的 trixie 索引记录日期为 2026-12-13 07:30:13 UTC。核对的 amd64 `incus-client` 版本为 `1:0~debian13~202612120319`，包长度 8,385,792 字节，SHA-256 `02808e845800304f54cfe20f4ff8edfc5e8dd5d24214448d329066a50c923874`。这是第三方日构建索引，不是 Incus 稳定发行签名；滚动索引后来的同名记录不能替代本次固定版本。
- **隔离和实际输出。** 测试过程仅有回环接口。客户端使用普通 UID、零额外能力和只读工作目录；运行前独立验证了三个公共临时目录实际只读，Unix、IPv4、IPv6 套接字创建被阻断。导入和导出的两条帮助命令各运行一次，均退出 0；导入帮助列出 `--copy`、`--config`、`--device`、`--storage`、`--project`，导出帮助列出压缩及范围选项。网络与测试输入未变化，虚拟机正常关机，基线磁盘摘要未变。
- **依旧缺的验证。** 帮助输出不证明目标守护进程提供对应扩展，不证明归档导入、离线新身份和设备配置实际生效。未向开发版发出导入或导出请求，未恢复任何归档；不建议拿这份日构建到飞牛或生产设备上试装。

**下次隔离实测的两道门槛。** 先确认客户端与服务端来自可信渠道，且已按发行渠道核对安全修补状态；再只读确认目标服务端的 `/1.0` 扩展清单含 `backup_import_copy`，并核对匹配客户端的实际选项。官方 [Incus 7.7.0 标签的服务端扩展清单](https://raw.githubusercontent.com/lxc/incus/v7.7.0/internal/version/api.go)不含这项能力；[后续上游提交](https://github.com/lxc/incus/commit/8fc108753883ac7a219c84adbaae3b4c338bd3de)已添加，但主分支文档和客户端帮助都不能证明已安装的发布版支持。任一条件不满足，就停在验签和预检；两道门槛都通过后，仍须验证受限项目中的实际导入，以及断网新副本能启动，才算恢复通过。

**发行版复核（2026-12-14）。** [上游发行目录](https://linuxcontainers.org/incus/downloads/)列出的 [7.7.0](https://github.com/lxc/incus/blob/v7.7.0/internal/version/api.go)、[7.0.2](https://github.com/lxc/incus/blob/v7.0.2/internal/version/api.go) 与 [6.0.7](https://github.com/lxc/incus/blob/v6.0.7/internal/version/api.go) 扩展表均无 `backup_import_copy`。对 [Debian 13 backports](https://packages.debian.org/trixie-backports/incus) 的 `7.0.2-4~bpo13+1`，另核对 08:11 UTC [签名索引](https://deb.debian.org/debian/dists/trixie-backports/InRelease)和源码散列；原始源码与打包补丁均未见该扩展或请求头。以上为静态检查，未安装或运行服务端。

[stable-7.0 分支快照](https://github.com/lxc/incus/blob/81ff7ca361c6a82d8646a4271c67a09e71b8491f/internal/version/api.go#L615)已有此扩展及[服务端处理](https://github.com/lxc/incus/blob/81ff7ca361c6a82d8646a4271c67a09e71b8491f/cmd/incusd/instances_post.go#L1376)，但分支不等于发行版。[双服务器复制](https://linuxcontainers.org/incus/docs/main/howto/move_instances/)还需经认证的网络连接，不能代替离线归档恢复。不要为迁移开放管理接口。

## 2. 停机前列清单

1. 记录设备架构、原实例名称和身份、系统版本、存储池、网络配置集、网桥、VLAN、MAC、网段、网关和 DNS。另记主路由的管理地址，以及测试客户端原来的网关和 DNS。
2. 从来宾核对已安装软件、OpenClash 配置目录、核心程序、规则/数据库、自定义脚本以及它们实际所在的挂载点。不要只检查某个固定目录。**只有写入受管持久存储的数据才可能被恢复**；内存、临时目录、外部服务和挂载到宿主上的共享目录不会随实例自动迁移。
3. Incus 需核对展开后的设备和实际卷清单。规划器接受一个根卷及同一池内、由本应用登记的独占 `dependent=true` 自定义卷。不接受任意宿主绑定目录、独立卷或无法核对的设备。需要另存的卷请走[上游卷备份](https://linuxcontainers.org/incus/docs/main/howto/storage_backup_volume/)。**不要为了通过检查修改 dependent**，因为[该卷也会随实例一起删除](https://linuxcontainers.org/incus/docs/main/reference/devices_disk/)。
4. 把依赖该旁路由的测试终端恢复到主路由，先确认仍能访问 NAS。正常关机，不是挂起、暂停或保留运行态。导出期间禁止重启、调整卷和修改配置。为临时文件、归档和完整恢复预留空间，不按压缩后大小估算。

## 3. 导出与传输

- **原生 LXC 冷备**只交付完成回读的签名归档。中断、发现 `.pending`、`.part` 或结果不明时，保留工作目录，按[本机批准与失败处理](../cmd/router-lxc-cold/README.md#本机批准与失败处理)独立核查。不得删除标记、换票重试或把部分文件传给目标端。
- **Incus 规划器**核对本机 API 扩展与 CLI 选项，不根据程序名称猜测能力。规划的原生导出不使用 `--optimized-storage`、`--root-only` 或 `--instance-only`，避免绑定原存储驱动或跳过依赖卷和快照。历史快照也可能携带旧权限和旧密钥，执行前必须另行复核。详见[规划器约束](../internal/lxcmigrate/README.md)。
- **KVM 原型**保留当前系统盘和所有登记的数据盘、可选 EFI 变量和设置，磁盘总量不超过 64 GiB；不保留快照树或内存。仅在明确指定受管 QCOW2 时调用受信系统的 `/usr/bin/qemu-img` 展开差分链。当前管理器登记的 raw 盘直接流式读取，不调用转换器。
- **以上路径都没有内置加密。** 归档可能含订阅链接、密码、私钥和旧快照。只经已认证的加密通道传输，存放在权限受限的加密卷。在源端另存导出时间（含时区）、版本、最终文件长度和 SHA-256，按摘要关联本次备份与盘卷清单。通过可信渠道核对这些记录，不把密码或订阅地址写进交接单。散列不能证明来源，不能信任陌生包中自带的校验文件或来源声明。
- 导出中断后的部分文件不能用于恢复。不要解压再重打包 Incus 归档：普通复制或非特权 tar 解压可能改变 UID/GID、扩展属性（xattr）、文件能力、ACL、链接和设备节点。虚拟机 raw 盘保存的是文件系统字节，不能用它替代容器的 UID 映射和设备授权。

### 浏览器里的保存结果

**仅限 KVM 实验的 `.fnrb`，不是 LXC 导出按钮。** “已生成迁移包”表示管理器端的文件已生成，还没有保存到你的电脑。点击「保存到电脑」后，页面先检查响应类型、附件名和 gzip 文件头；这不等于完成归档校验。

- 支持流式保存时，选好位置后再等待写入结束。即使显示已接收 100%，也要等到提示保存完成。取消下载或面板锁定后请检查目标位置，不能使用未经确认的文件。
- 没有流式保存时，仅接收服务端给出长度且不超过 **64 MiB** 的包。提示“已交给浏览器”后，请到下载列表确认。更大的包或未知大小的包需换用支持流式保存的桌面浏览器。这是浏览器回退限制，不是磁盘容量上限。
- 反向导入时，所选文件的大小不代表管理器已保存的字节数。若未收到服务端确认，先刷新核对是否已经出现新副本，避免重复导入。

### 暂存归档与重启

KVM 实验管理器每个独立数据目录最多保留 **80 份**成品 `.fnrb`。这是文件数量上限，不保证剩余空间；开始前仍需检查磁盘容量。达到上限只拒绝新导出，不覆盖或自动删除旧包，也不阻塞其他操作。中断留下的 `.partial` 不是成品，不能用来恢复；请先停止管理器再人工核对残留文件。一个数据目录不要同时交给两个管理器。

重启会清除任务进度，但不会删除成品。在 KVM 实验面板解锁后，可从「迁移 → 导出与历史归档」再次下载。列表来自只读 `GET /api/v1/exports`，按文件修改时间显示最新 80 份，不代表任务完成时间或你的电脑已经保存；列表读取失败也不代表没有归档。旧版超额留下的包仍可凭完整 ID 下载。API 不验证文件内部数据或来源，下载后须独立核对大小、摘要和归档内容。清出名额时先把已核对的完整文件安全移到其他私有存储，再重启管理器复查；不要在运行期间从后台修改归档目录。

### Incus 实验格式能保证什么

这一节描述[迁移库](../internal/lxcmigrate/README.md)的约定，不是已在应用中心开放的功能。需要独立可信的执行器提供实际的导出、导入和复核结果。

1. **来源与完整性。** 外层是标准 tar，按顺序存放 `manifest.json`、`manifest.ed25519`、`incus.tar.gz`。清单记录原生数据流的字节数和 SHA-256；Ed25519 签名覆盖清单。目标端用独立渠道预先核实的公钥验签，不采信上传者随包附送的公钥。验签不等于加密，也不等于来宾软件可信。
2. **内容与空间。** 原生流保留原字节，不在宿主解包安装。检查是否包含登记的根文件系统、受管依赖卷和已复核的快照。压缩流和展开流各有大小上限；预检还要预留暂存及恢复空间。通过检查不代表每项数据都能使用，实际内容、文件权限和插件仍应在目标机复测。
3. **一次性复核。** 目标必须同架构、使用新身份且不能覆盖已有卷。有网卡时还须绑定目标 OVS 桥名称和 UUID 并保持断网。重新预检后旧确认作废；导入前再次核对。尝试导入后若结果不确定，应保持离线，核对实例和卷，不能自动重试或清理。
4. **实际限制。** [本机离线生命周期库](../internal/incuslocal/README.md)目前只接受无网卡的受管根盘实例。迁移格式能描述网卡、额外卷或 TUN，**不代表该执行器已经允许带这些设备恢复**。禁止通过放宽项目限制来跳过这一步。

**历史快照要逐份复核，不能沿用当前实例的断网结论。** 上述分支中，[配置和设备覆盖](https://github.com/lxc/incus/blob/81ff7ca361c6a82d8646a4271c67a09e71b8491f/cmd/incusd/api_internal.go#L956-L1017)写入当前实例；快照虽会处理部分身份字段，仍[按各自的配置、设备和配置集建档](https://github.com/lxc/incus/blob/81ff7ca361c6a82d8646a4271c67a09e71b8491f/cmd/incusd/api_internal.go#L1150-L1185)。回退前逐份核对快照，回退后在关机状态下再次核对实际展开配置、所有权、卷、`boot.autostart=false`、网卡及旧桥绑定。不能假定快照也有 `attached=false`、`connected=false`。当前执行器要求无网卡；隔离未重验，不得启动快照恢复出的实例或接网。

### 已有归档，能先在电脑上检查吗？

下列方法仅限上面的 **Incus 签名外层 tar**。在 Linux 上单独构建 [router-verify](../cmd/router-verify/README.md)，不需要 root 或 Incus，不随 FPK 安装。原生 LXC 的 `.cold` 请按[接收端验签](../cmd/router-lxc-cold/README.md#接收端)处理；`incus.tar.gz`、`rootfs.tar.gz` 和 KVM 的 `.fnrb` 也都不是 `router-verify` 的输入。

- 准备权限为 `0400` 或 `0600` 的归档、从独立可信渠道取得的 Ed25519 公钥（PKIX `PUBLIC KEY` PEM），以及本人所有的空闲私有工作目录（`0700`）。按[命令说明](../cmd/router-verify/README.md#使用)提供绝对路径。程序会使用临时存储，不改原件，也不把来宾文件解压到宿主。
- 如果另有完整外层 tar 的可信摘要，用 `--expected-sha256` 指定它。不要填内层压缩流的摘要。若没有可信公钥，停止验包；**单独一份 SHA-256 不能替代签名**。
- 退出码为 0 且输出 `scope: archive-only`，只说明归档通过签名、完整性和结构检查。用 `archiveSHA256` 和 `archiveBytes` 对照源端记录，再核对架构、依赖卷数（`dependentVolumes`，不含根盘）与快照数。**[验包报告](../cmd/router-verify/main_linux.go)和[签名清单](../internal/lxcmigrate/portable.go)都没有备份时间字段。** 没有对应的源端记录，就无法确认这是哪次备份；不能靠下载时间或文件修改时间判断新旧。

## 4. 恢复与验收

**本节说明 Incus 和 KVM 实验的隔离验收，不是当前 FPK 的操作入口。** 原生 LXC 请走[单根盘恢复与验收](#原生-lxc-签名冷备)。就 Incus 迁移而言，只实测过原生导出，没有导入并恢复整包。保留源实例和原始归档，每步分别记录“通过 / 未通过 / 未验证”；缺少证据时不进入下一步。

1. **先核对目标条件。** 只考虑同架构恢复。Incus 规划器区分 `x86_64` 和 `aarch64`，不代表已在 ARM 飞牛验证。核对目标服务端扩展与 CLI 选项、受限项目、存储池、卷名、空间、UID/GID 映射、xattr/ACL 和所选模式需要的 TUN 或 nftables/TPROXY。签名包迁移要求实例不套用配置集。条件不符就停止，不自动装模块或改用特权容器。
2. **按归档有无网卡处理 OVS。** `networkReviewRequired: true` 表示仍需网络复核，**不表示有网卡**。看 `hasNIC` 并按下表核对[导入计划](../internal/lxcmigrate/plan.go)和[目标复查](../internal/lxcmigrate/restore.go)。

   | 签名包报告 | 离线恢复预检 |
   | --- | --- |
   | `hasNIC: false` | 目标桥必须留空，不能按源机记录填桥或自动补网卡。可以规划断网检查，不能据此试接。 |
   | `hasNIC: true` | 当前离线执行器不允许此类设备，到此停止。未来若另有支持的执行器，管理员须重新选择目标机已有的隔离 OVS 桥，核实上联与 VLAN；同时绑定桥名与 UUID。即使同名，桥重建后也须重新预检和确认。 |

3. **只恢复为关机的新副本。** 不覆盖原实例或已有卷。Incus 必须使用新身份、`--copy` 和 `boot.autostart=false`。带网卡时还要独立核实 [`attached=false` 与 `connected=false`](https://linuxcontainers.org/incus/docs/main/reference/devices_nic/)（未插入、未连接）。导入后回读新 UUID、关机状态、卷、挂载点和快照，再决定是否进入断网测试。结果不明时保留现场，不自动重试或删除。KVM 原型另走私有临时目录校验和原子发布流程。严禁在 NAS 根目录解压归档，或把归档元数据当作宿主指令。
4. **分开验证 OpenClash 数据和运行状态。** 另行获准后才可[断网启动测试来宾](network-and-acceptance.zh-CN.md#3-后续实验先断网启动再检查来宾)，先确认能从控制台进入。核对非敏感测试标记和文件摘要、配置、规则、数据库、自定义脚本及实际挂载点，复核 UID/GID、权限、ACL、xattr。缺少源端对照的数据标为未验证。再单独核实插件与核心版本、依赖是否齐全、核心能否读取本地配置。[缓存中的插件包](../cmd/openclash-check/README.md)不能证明已安装，文件一致也不代表服务能运行。
5. **联网另行验收。** 无网卡或未获单独授权就停在离线阶段。未来仅在获准的隔离网段，先核实来宾静态地址、MAC、DHCP、IPv6 RA 与 DNS。**新身份不会改写来宾静态 IP**；复用原地址时源机须保持离线。按[单终端试接与恢复演练](network-and-acceptance.zh-CN.md#6-停机迁移验收目标机能用才算通过)，分别记录管理入口、DNS、转发、订阅更新与重启复测结果。不要修改 NAS 或全网默认网关。

## 5. 失败时怎么退回

未试接就让新副本保持离线。若在隔离演练中已试接，按[故障撤回顺序](network-and-acceptance.zh-CN.md#5-单终端试接和故障撤回)处理：

- **来宾误发 DHCP 租约或 IPv6 RA**：先断开新副本的虚拟网卡，再恢复测试终端原来的网关和 DNS。
- **其他情况**：先恢复测试终端原有静态设置或自动获取，按需更新租约，再断开新副本的虚拟网卡。

正常关停新副本，确认测试终端的默认路由和 DNS 已恢复、管理入口可访问，且异常租约和多余的 IPv6 路由已消失。确认新副本不再占用原地址后，才可恢复源实例。保留原归档、原实例和脱敏异常记录，核对新建卷归属再处理残留。不要删除 OVS 网桥或改 NAS 主网口。

## 6. 验证证据与缺口

在仓库根目录运行：

```sh
go test -race -count=1 ./cmd/router-lxc-cold ./internal/lxcportable ./internal/backup ./internal/lxcmigrate ./internal/incuslocal
go vet ./cmd/router-lxc-cold ./internal/lxcportable ./internal/backup ./internal/lxcmigrate ./internal/incuslocal
```

要走完整的管理器 HTTP 路径，可按[演示回归步骤](development.zh-CN.md#一条命令回归演示流程)运行 `python3 tools/check-preview.py dist/router-manager`。它在同一台电脑上验证 KVM 合成盘的停机导出、截断文件拒收、导入新 ID、内容一致及重启后保留网络复核要求。它不调用真实 Incus、libvirt 或飞牛，也没有迁移 OpenClash 数据。

- **Incus 模拟验证**：测试覆盖原生流字节保持、独立公钥验签、坏包及错配卷拒绝、并发时同一确认只消费一次、导入回应缺失后要求人工核对。生命周期测试使用模拟本地 API，不连接真实守护进程。
- **KVM 文件验证**：用合成盘测试多盘与 EFI 回环、损坏归档拒收、取消、并发导入，以及 GNU tar 和 sha256sum 互通。系统没有受信的 `/usr/bin/qemu-img` 时，真实差分盘转换测试显示 `SKIP`，模拟转换通过不能替代它。

**尚未验证**：把前述 Incus 原生导出封装成项目签名包、实际导入与恢复、含已装 OpenClash 的完整备份、跨飞牛设备恢复、目标端 xattr/UID 正确性、OVS 试接与转发。不能据此认定已能在飞牛上一键迁移。
