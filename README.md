# 飞牛旁路由管理器

**把飞牛 NAS 上的 iStoreOS 或 OpenWrt 容器用作旁路由。** 你可以保留现有主路由，在飞牛桌面创建一台有独立 IP 的旁路由，先让一台测试设备使用它。面板负责镜像、LXC 容器、网络接入和备份。路由规则、DNS 转发和 OpenClash 订阅在容器的 LuCI 管理页配置。

**[下载公开版 1.1.5 安装包](https://github.com/Xinghe-0203/fnos-lxc-router/releases/download/v1.1.5/fnos-router-1.1.5-x86-manual-unsigned.fpk)** · [SHA-256 校验文件](https://github.com/Xinghe-0203/fnos-lxc-router/releases/download/v1.1.5/fnos-router-1.1.5-x86-manual-unsigned.fpk.sha256) · [GitHub 发行说明](https://github.com/Xinghe-0203/fnos-lxc-router/releases/tag/v1.1.5) · [升级已有安装](docs/upgrade.zh-CN.md)

本分支为 **1.1.6 修复版**，加入[网络诊断与排查指南](docs/openclash-troubleshooting.zh-CN.md)。使用本地构建的 1.1.6 时，请按[对应版本的确认词](docs/upgrade.zh-CN.md)操作。下方公开下载和安装示例使用 1.1.5。

> **安装前请确认**　适用于 x86-64 飞牛 fnOS，清单最低版本为 1.1.3100。此版本是**未签名的手动管理员包**，安装和容器管理需要 root 权限。请先在隔离环境验证，保留原有网关和 NAS 管理通路。若平台要求签名，请保留签名保护。

![实例与网络页面，运行中的 iStoreOS 可查看 OpenClash 状态，已关机的 OpenWrt 可修改配置或恢复快照](docs/images/v115-instances.png)

*本文截图来自 1.1.5 面板，使用模拟数据。上图中 iStoreOS 正在运行，OpenWrt 已关机。[查看手机深色模式](docs/images/v115-mobile-overview.png)*

## 它能帮你做什么

| 你想做的事 | 在面板中操作 |
| --- | --- |
| 在 NAS 上运行旁路由 | 在「依赖」下载 iStoreOS 整盘镜像或 OpenWrt 根文件系统，面板会处理容器所需的文件 |
| 看旁路由有没有接上网络 | 在「概览」对比配置 IP 与实际 IP，在「实例与网络」检查网桥、端口和链路 |
| 调整 IP、DNS、内存或 CPU | 等容器显示「已关机」，再点「编辑配置」 |
| 安装 OpenClash | 先缓存匹配的插件包，启动容器后从实例卡片安装 |
| 改坏配置后回退或换机 | 关机后创建快照或导出备份，到「迁移」下载和核对归档 |

## 第一次使用

### 1. 安装到飞牛

1. 准备飞牛管理员账户、一个已有的 **Open vSwitch（OVS）网桥**，以及该网段中一个未占用、不会被 DHCP 分配的地址。不要将 NAS 管理网口移出原网桥。
2. 从 [GitHub Releases](https://github.com/Xinghe-0203/fnos-lxc-router/releases/tag/v1.1.5) 下载 `fnos-router-1.1.5-x86-manual-unsigned.fpk` 和同名的 `.sha256` 文件。飞牛安装时请选择 `.fpk`，无需解压，也不用下载源码压缩包。
3. 核对文件后，进入 **应用中心 → 手动安装 → 从电脑上传**，选择安装包。新装时阅读权限说明，输入 `LOCAL-ROOT-1.1.5`。
4. 在飞牛管理员桌面打开「飞牛旁路由管理器（手动安装）」。面板使用飞牛登录身份，无需另设管理密钥。进入「概览」确认管理服务、宿主检查和目标网桥状态。

<details>
<summary>如何核对下载的文件？</summary>

将两个文件放在同一目录。Linux 下执行以下命令，输出 `OK` 后再继续。

```sh
sha256sum -c fnos-router-1.1.5-x86-manual-unsigned.fpk.sha256
```

Windows 下在 PowerShell 执行以下命令，将输出的 Hash 与校验文件内容逐位对比。

```powershell
Get-FileHash .\fnos-router-1.1.5-x86-manual-unsigned.fpk -Algorithm SHA256
```

摘要可用于核对下载内容，无法代替发行签名。

</details>

**已有旧版**请先从容器内部正常关机，保存独立备份，再按[升级说明](docs/upgrade.zh-CN.md)操作。手动管理员包升级确认词依次为 `BACKUP`、`UPDATE-1.1.5`、`LOCAL-ROOT-1.1.5`。普通预览包与手动管理员包共用应用 ID，不能并装或直接跨类型升级。

### 2. 准备系统和插件

打开「依赖」，选择一种系统，点击「下载」并等待校验完成。已有缓存可点「校验缓存」。FPK 不包含系统镜像、OpenClash 插件、Meta 内核或订阅。

| 系统 | 下载哪个文件 | 需要 OpenClash 时 |
| --- | --- | --- |
| iStoreOS 25.12.6 | 选择 25 系列的 `iStoreOS · Legacy BIOS`，创建时自动转换成容器根文件系统 | 选 `OpenClash · apk` |
| OpenWrt 25.12.6 | 选择 `OpenWrt · 容器根文件系统`，直接使用 `.tar.gz` | 选 `OpenClash · apk` |
| iStoreOS 24.10.8 | 选择 24 系列的 `iStoreOS · Legacy BIOS` | 选 `OpenClash · opkg`（IPK） |

<details>
<summary>查看依赖下载和缓存界面</summary>

![依赖列表中的系统版本、文件大小、缓存状态与插件格式](docs/images/v115-dependencies.png)

</details>

### 3. 创建第一台旁路由

进入「实例与网络」，在「创建 LXC 容器」填写配置。假设主路由是 `192.168.10.1`，NAS 是 `192.168.10.10`，网络为 `192.168.10.0/24`，可以这样规划。

| 表单项 | 示例 | 你的网络该填什么 |
| --- | --- | --- |
| 已有 OVS 网桥 | `lan-ovs` | 从列表选与测试设备同一局域网的网桥 |
| 地址方式与地址 | 静态 IPv4，`192.168.10.2/24` | 给容器分配一个独立地址，带上网段前缀。选上游 DHCP 时由主路由分配 |
| 上游网关 | `192.168.10.1` | 填该网段的主路由地址 |
| DNS | `192.168.10.1` | 填容器能访问的 DNS 服务器，可填 1–3 个，多项用逗号分隔 |
| 内存与 CPU | `1024 MiB`、`2` 核 | 根据 NAS 余量调整。CPU 按时间配额限制 |
| MAC | 留空 | 面板会为容器生成独立地址 |

![创建 LXC 容器，选择网桥、iStoreOS 镜像并填写静态 IPv4、上游网关与资源配额](docs/images/v115-create.png)

点击「创建 LXC 容器」，等待「后台任务」完成。新容器初始为**已关机**。确认地址与网桥后再点「启动」，此时虚拟网卡会接入选定网桥。

### 4. 确认能用，再接入设备

1. 等待面板报告网络就绪。若已运行但没有实际 IP，先点「网络诊断」，查看 OVS 链路、地址和启动结果。使用 DHCP 时，以实际分配的 IP 为准。
2. 在同一测试网段的浏览器打开容器实际 IP 对应的 LuCI 页面。设置管理密码，检查上游连通性、转发、防火墙和 DNS，确保没有额外的 DHCP 或 IPv6 RA 服务干扰主路由。
3. 先让**一台测试设备**使用旁路由，检查网页访问、域名解析和 NAS 管理页。测试前记录该设备原来的网关与 DNS，出现问题就恢复原值或改回自动获取。详见[网络与验收](docs/network-and-acceptance.zh-CN.md)。

**要使用 OpenClash**，在运行中的实例卡片点「安装 OpenClash」，选择已缓存的软件包。看到「已安装」表示来宾软件包数据库已确认安装。继续在 LuCI 配置 Meta 内核、订阅和分流规则，并核实服务运行状态。

## 日常管理

### 修改地址和资源

点击「停止」，等状态变为「已关机」后进入「编辑配置」。支持修改名称、网桥、IP、网关、DNS、内存和 CPU。保存后不会自动开机。旧实例若提示配额仅为计划值，可选「写入资源配额」，下次启动后再核实。

![关机后的编辑配置对话框，可调整资源配额、地址方式、网关和 DNS](docs/images/v115-settings.png)

仅修改 DNS 时，面板保留自定义 VLAN、其他接口和路由。无法确定唯一 LAN 配置时会中止保存。自定义网络请先备份。停止应用、升级或卸载前，应安排旁路由停机窗口，应用会尝试正常关闭全部受管容器。

### 备份、恢复与迁移

| 操作 | 适合什么时候用 | 结果 |
| --- | --- | --- |
| 导出备份 | 升级前、换机前 | 在「迁移」下载 `.tar.gz`，查看 SHA-256 并另存副本 |
| 创建快照 | 改配置前 | 在本机保留这个容器的恢复点 |
| 恢复快照 | 回退同一个容器 | 核对时间、文件名和摘要，系统先备份当前实例，再覆盖。完成后保持关机 |
| 导入备份为新容器 | 换机或保留原实例 | 使用新 ID、MAC，可调整网桥与地址。同一网络中不要重复使用静态 IP |

![恢复快照前确认将被覆盖的容器、快照文件与 SHA-256](docs/images/v115-restore.png)

导出、快照和恢复需要先关机。点击后到「后台任务」查看进度。刷新可以继续查看当前管理器保留的记录。若提示「结果待核实」，先查任务、实例与归档，避免重复覆盖。

[查看迁移和容量界面](docs/images/v115-migration.png) · [恢复与回退步骤](docs/migration.md)

> 归档未加密，可能含密码、订阅和密钥。请勿公开上传。单份压缩归档上限为 4 GiB。恢复时需同时容纳原实例、解压后的副本和恢复前快照，并留出至少 1 GiB 余量。

## 常见问题

**安装时提示依赖不全。** 首次补齐 LXC、OVS 或 squashfs 工具需要可用的系统 apt 源。若宿主已有 `lxc-net` 配置或 `lxcbr0` 且 LXC 工具缺失，安装器会保留已有网络。请先核对宿主依赖，见[手动安装说明](packaging/fpk/manual.zh-CN.md)。

**按钮点过了，怎么看结果？** 查看右上角「操作记录」和页面下方的「后台任务」。管理员可在宿主查看 `/var/apps/fnos-router/var/.manager/manager.log`。遇到异常退出时先保留日志与停机记录，参阅[排查顺序](docs/lessons-learned.zh-CN.md)。

**节点能测速，把网关改到容器后却无法上网？** 在 1.1.6 的「实例与网络 → 网络诊断」核对 IPv4 转发、默认路由、DNS 监听和 OpenClash 进程。使用 TUN 模式时，再看设备、接口和路由是否齐全。客户端应使用容器的局域网地址，避开 Docker 网桥和 utun 地址。[查看示例截图与排查步骤](docs/openclash-troubleshooting.zh-CN.md)

**怎么更新 iStoreOS？** 转换后的容器根文件系统没有原整盘镜像的 overlay 分区，不能直接使用 `sysupgrade`。请先备份，再用新镜像创建容器并迁移所需配置。

## 开发与构建

管理器用 Go 实现，内嵌 Vue 3 面板。它以独立的非 root 账户接入飞牛统一网关，由本机 root 服务执行限定的 LXC 与 OVS 操作。运行时无需 Node.js 或外部 CDN。

在 Linux x86-64 上使用非 root 构建账户，准备 Go 1.24+、Node.js、Python 3.9+ 和 [fnpack 1.3.4](packaging/fpk/README.md)。修改前端后先在 `frontend/` 执行 `npm ci`、`npm run build` 和 `npm run check`。回到仓库根目录执行以下命令。

```sh
umask 022
bash packaging/fpk/check.sh
mkdir -p packaging/fpk/.work
CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-s -w" \
  -o packaging/fpk/.work/router-manager ./cmd/router-manager
FNPACK=/path/to/fnpack-1.3.4 \
  bash packaging/fpk/build-manual.sh packaging/fpk/.work/router-manager --build-unsigned
```

构建产物在 `packaging/fpk/dist/`。1.1.6 已在独立 LXC 中验证 TUN 打开、关机、快照恢复和回退，测试使用空网络与最小测试 init。目标机的完整安装升级和跨机迁移仍需单独验收。

[文档索引](docs/README.md) · [版本记录](CHANGELOG.md) · [架构与数据目录](docs/architecture.zh-CN.md) · [开发与 API](docs/development.zh-CN.md) · [权限与安全](SECURITY.md) · [生产验收清单](docs/production-acceptance.zh-CN.md)
