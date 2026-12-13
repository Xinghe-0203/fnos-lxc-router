# LXC 旁路由迁移：复用上游备份

[迁移与回退手册](../../docs/migration.md)列出了对照表、数据清单和验收步骤。本模块**只生成计划，不执行命令**，也不安装软件或启动实例。虚拟机磁盘包和容器备份不是同一格式。容器共享宿主内核，迁移 iStoreOS 用户态、已装软件、OpenClash 配置与数据，不迁移飞牛的内核、网络模块、网桥或设备权限。

## 先辨认运行方式

| 现有环境 | 可用路径 |
| --- | --- |
| 由 Incus 管理的 LXC 系统容器 | 用 [Incus 原生导出与导入](https://linuxcontainers.org/incus/docs/main/howto/instances_backup/)，让上游处理文件系统、所有权和存储后端，不自行解包或遍历 rootfs。 |
| 独立的原生 LXC | [lxc-copy](https://linuxcontainers.org/lxc/manpages/man1/lxc-copy.1.html) 做本地克隆，不是跨设备的 Incus 归档。可由管理员针对已关机、默认 lxcpath 的单个受管实例进行 [lxc-to-incus 迁移预检](https://linuxcontainers.org/incus/docs/main/howto/migrate_from_lxc/)。NativeCheck 只生成带 `--dry-run` 的参数，不实际转换。没有 Incus 时不可称为“已具备完整迁移”。 |

## 接入约定

1. 只信任本地经过认证的 Incus 系统 socket 和受保护的应用所有权记录。读取 [服务端 API 扩展](https://linuxcontainers.org/incus/docs/main/api-extensions/) 与本机 `incus export --help`、`incus import --help`，交给 Detect 交叉检查。安装了命令不代表支持迁移。不向浏览器开放原始 Incus API。
2. 不得在导入时加载宿主模块或发布路由。规划器拒绝 `linux.kernel_modules`、特权/嵌套、非空 raw.* 配置，以及携带宿主路由或指定宿主接口名的网卡。锁定实例并复查实际状态为完全关机、非 stateful、非 ephemeral。必须比对专用项目、容器身份和授权设备，核查展开后的配置与历史快照，不接受用户直接提交的 Managed、Stopped 或配置映射。导出前记录当前 IP、MAC、网桥等提示，不能从宿主自动推断来宾静态 IP。
3. PlanExport 针对已核实的非特权容器返回本机 [导出参数](https://github.com/lxc/incus/blob/main/cmd/incus/export.go)。不指定 `--optimized-storage`、`--instance-only` 或 `--root-only`，保留快照和符合条件的卷。支持单根盘及同池、清单一致、显式 `dependent=true` 的自定义卷。宿主绑定目录、共享盘、未纳管或普通独立卷会阻止整机计划。普通卷应由管理员另行[导出](https://linuxcontainers.org/incus/docs/main/reference/manpages/incus/storage/volume/export/)，不能为了备份擅自改为 dependent：[该设置也会使卷随实例删除](https://linuxcontainers.org/incus/docs/main/reference/devices_disk/)。
4. 若后续接入执行器，固定受信可执行文件、受控环境和本地系统 socket；使用 argv，不拼接 shell。将标准输出写入具有大小上限、权限 0600、排他新建的私有临时文件；命令成功、落盘和完整性校验后再发布。标准错误与数据流分离。归档及侧车元数据可能含订阅、密钥等敏感信息，需经可信渠道传输，存放在加密卷。校验散列只检测损坏，不能证明来源。
5. PlanImport 只接受与可信归档绑定的元数据。目标端必须核实来源、完整性、主机兼容性、项目及配置集、空闲的新名称和卷名，确认同架构、已有网桥和对应存储池。Verified、NamesFree、HostCompatible 是**本地核实结果**，不是客户端选项。缺少 `backup_import_copy`、`backup_override_config` 或相应命令行能力时拒绝生成计划，不静默降级。通过 [Incus 原生 import](https://github.com/lxc/incus/blob/main/cmd/incus/import.go) 从标准输入读取已核实的同一份文件，要求新名称、`--copy` 和 `boot.autostart=false`，重映射网桥，清除显式旧 MAC 和宿主侧固定地址。有桥接网卡时要求 `nic_attached_connected` 扩展并显式设置 `connected=false`，未核实支持时直接拒绝。导入后重新核验实例实际关机、设备、地址和所有卷，再交给管理员确认。
6. **不要直接启动接入生产 LAN。** `--copy` 不会重写 iStoreOS 内的静态地址或 DHCP/IPv6 RA。先隔离网卡，复核并测试网络、UID/GID 映射、TUN、netfilter、转发和 OpenClash；复用旧地址时源机保持离线。若中途失败，先对账，不自动删除可能已恢复的实例或卷。

`go test ./internal/lxcmigrate` 使用本地固定样本验证能力判断、参数和拒绝条件，并不验证 fnOS 或真实 Incus 安装。
