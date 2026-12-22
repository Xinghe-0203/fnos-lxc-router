# 飞牛旁路由管理器（fnos-lxc-router）

在飞牛 fnOS（x86-64）上用**原生 LXC 容器**运行 iStoreOS 旁路由：自动补齐 LXC/OVS 依赖，读取真实 OVS 网桥与端口，在管理员面板里创建、启动、停止、诊断容器，把官方 iStoreOS 整盘镜像转换为容器 rootfs，由来宾包管理器安装 OpenClash，并支持容器导出、快照、恢复与导入迁移。

![1.0.0 实例与网络，两台示例容器分别处于运行和停止状态](docs/images/v1-instances.png)

上图是 1.0.0 面板，使用模拟数据演示多实例布局。[查看版本变化与升级步骤](CHANGELOG.md) · [手机迁移页示例](docs/images/v1-migration-mobile.png)

> **1.1.2 手动管理员包 · 未签名构建供本地验证**
>
> 这是一个需要 root 权限、仅供自己在 fnOS 上手动安装的本地包，**不是正式发行包**。它不提供发行签名、iStoreOS/OpenClash 发布者签名的独立核验或生产验收结论；首次使用请在隔离网段验证，不要把家庭设备的网关或 DNS 直接指向计划地址。标准包仍是只读预览，两者应用 ID 相同，不能并装，也不能互相覆盖升级。

[界面截图](#界面截图) · [主要功能](#主要功能) · [快速开始](#快速开始) · [工作原理](#工作原理) · [备份与迁移](#备份与迁移) · [已知限制与安全边界](#已知限制与安全边界) · [文档](#文档) · [开发与构建](#开发与构建) · [踩坑与经验](docs/lessons-learned.zh-CN.md)

升级中断后若应用已被移除，请先看[原卷重装说明](docs/upgrade.zh-CN.md)。保留现有容器、归档和停机记录。

## 1.1.0 容器设置与操作反馈

- 在「实例与网络」停止容器，等待显示「已关机」，再选「编辑配置」。可以修改名称、网桥、IPv4、网关、DNS、内存上限及 CPU 配额。保存后仍保持关机。请核对地址，再手动启动。
- 修改地址方式、IP、网关或 DNS 会重写来宾的 `/etc/config/network` 和 `/etc/fnos-router-network`，请先备份自定义配置。单独调整配额会保留来宾网络文件。CPU 配额为 1–8 核的时间额度，内存为 128–8192 MiB。
- 正在处理的操作会显示已等待时间。点工具栏「操作记录」可查看当前会话最近 20 条结果。若提示结果未确认，请先刷新，避免重复提交。
- 插件状态从来宾软件包数据库读取。「OpenClash 已安装」只确认插件存在。实例卡片另列配置开关和 Meta 内核文件状态，实际进程和订阅请在 LuCI 中核实。

## 界面截图

### 1.0.1 存储与迁移

容器和归档通常位于系统盘。请在「迁移」查看目标磁盘可用空间，尤其要留意应用数据盘与系统盘的差异。以下为模拟数据，[查看手机布局](docs/images/v101-storage-mobile.png)。

![存储余量、归档大小和下载清理入口](docs/images/v101-storage.png)

### 历史实机记录

下文保留 0.1.8 手动管理员包实机记录，布局与 1.0.0 有差异。截图来自一台真实 fnOS x86-64 NAS 上的手动管理员包（内核 `6.18.18.c1274-trim`），容器为 iStoreOS 25.12.6，接入已有 OVS 网桥 `enp1s0-ovs`。

![旧版实机运行概览](docs/images/panel-overview.webp)

### 实例与网络

查看容器实时状态、实际 IP/MAC、宿主 veth、OVS 端口与链路，并在同一页创建新容器。

![实例与网络：iStoreOS 容器运行中，展开显示 OVS 网桥与端口列表](docs/images/panel-instances.webp)

### 依赖与离线缓存

按需下载 OpenWrt rootfs、iStoreOS 整盘镜像和 OpenClash 插件包，或导入自备 rootfs 与系统盘；文件经 SHA-256 校验后保存在应用数据目录，不随 FPK 打包。

![依赖：OpenWrt rootfs、iStoreOS 25.12.6、OpenClash IPK/APK 已缓存](docs/images/panel-dependencies.webp)

### 备份、快照与迁移

停止状态下可导出容器备份或创建快照；「迁移」页可下载和删除备份、快照，并把备份导入为新容器（新 ID、新 MAC，可选填写备份 SHA-256 校验上传字节）。

![迁移：容器备份与快照列表、导入备份为新容器表单](docs/images/panel-migration.webp)

### 网络诊断

一次返回容器状态、宿主 veth、OVS 端口与链路、容器实际地址、宿主→容器与容器→网关连通性，以及具体问题列表。

![网络诊断：容器运行中，宿主与容器、容器与网关均可达，未发现问题](docs/images/panel-diagnose.webp)

### 深色与移动端

支持跟随系统或固定浅色/深色，也支持减少透明度；窄屏下自动切换为单列布局。

![深色主题运行概览](docs/images/panel-dark.webp)

![手机窄屏运行概览](docs/images/panel-mobile.webp)

## 主要功能

| 功能 | 现在能做什么 |
| --- | --- |
| 依赖自动补齐 | 首次安装缺少运行依赖时，通过系统 apt 源安装 `lxc`、`lxc-templates`、`uidmap`、`openvswitch-switch`、`squashfs-tools`，并关闭依赖包自带的 `lxc-net`/`lxcbr0`，避免改动 NAS 现有网络 |
| 真实 OVS 读取 | 由 root 助手执行固定只读查询，面板显示网桥状态、MAC、地址，以及各端口的 `ofport` 与链路状态；内部端口 `operState=unknown` 时结合 `adminUp` 与载波判断 |
| LXC 容器生命周期 | 在面板创建、列出、启动、停止、编辑、删除、诊断 LXC 容器；创建时生成独立 MAC 与静态/DHCP 网络配置，启动时由钩子把 veth 接入所选 OVS 网桥，停止时移除端口 |
| iStoreOS 整盘镜像转 rootfs | 直接使用官方 iStoreOS 25.12.6 x86-64 整盘镜像：校验大小与 SHA-256，定位 squashfs 根分区并解压为容器 rootfs 缓存；后续创建直接复用 |
| 来宾引导与网络修复 | 自动补齐官方 rootfs 缺失的 `rcS`/ubus 引导，修正 ubus socket 路径与 procd umask，并在 iStoreOS 首启覆盖配置后强制套用规划的网络配置 |
| 安装 OpenClash | 把已校验的 IPK/APK 送入容器，由来宾自己的 `opkg`/`apk` 安装并回读确认；核心、订阅与分流规则在来宾 LuCI 内配置 |
| 存储与资源 | 查看实例和归档所在磁盘容量，按目录提示空间不足。新建及导入容器时配置 cgroup v2 内存上限和 CPU 时间配额 |
| 备份与迁移 | 导出/快照/恢复/删除容器归档；导入备份为新容器（新 ID、新 MAC，可覆盖名称/网桥/地址），支持可选 SHA-256 校验与地址冲突拦截 |
| 管理员面板 | 通过飞牛统一网关 `/app/fnos-router` 进入，仅管理员可见，不设置独立管理密钥；自动刷新默认开启（约 30 秒），刷新失败保留上次核实数据 |
| 安全边界 | root 服务只执行固定动作（网桥读取、容器生命周期、镜像转换、来宾包安装、归档操作），不接受任意命令、任意路径或网络配置 |

## 快速开始

### 前置条件

- 飞牛 fnOS **x86-64**（清单最低版本 1.1.3100），以管理员账户登录；
- 目标机有可用的 Debian apt 源（仅首次缺少 LXC/OVS/squashfs 依赖时需要联网安装）；
- 已有一个可用的 OVS 网桥（例如飞牛网络设置里的 `enp1s0-ovs`），不要把 NAS 管理网口从网桥中移除；
- 准备一个与 NAS 同网段、未被占用的静态地址给旁路由容器；
- 安装前检查其他容器是否依赖 `lxc-net` 或 `lxcbr0`，安装流程可能关闭该默认网络；
- 建议先在隔离网段或测试机验证，保留现有主路由。

### 安装手动管理员包

1. 构建或取得 `packaging/fpk/dist/fnos-router-1.1.2-x86-manual-unsigned.fpk`（未签名本地包，见[开发与构建](#开发与构建)）。
2. 以飞牛管理员身份进入「应用中心 → 手动安装 → 从电脑上传」，选择该 `.fpk`。
3. 安装向导要求确认词 **`LOCAL-ROOT-1.1.2`**。确认词是操作提示，不是认证密钥；输入后应用才会安装 root 助手。
4. 从飞牛管理员桌面打开「飞牛旁路由」。应用只通过统一网关校验管理员身份，不需要输入管理密钥。
5. 停止、升级或卸载前，控制器会先停止本应用创建的全部 LXC 容器并核对已停止；升级或卸载前请先自行导出备份。

### 第一次配置

1. 在「依赖」页下载 **iStoreOS 25.12.6 x86-64** 整盘镜像与 **OpenClash APK**（24 系列用 IPK），等待校验完成。
2. 在「实例与网络」页选择已有的 OVS 网桥、iStoreOS 镜像、静态地址（CIDR）、上游网关、DNS、内存与 CPU，点击「创建 LXC 容器」。
3. 启动容器。启动操作会等待容器运行、OVS 端口链路 up、容器使用规划地址、宿主可 ping 通且来宾引导完成；未就绪时返回具体原因，容器仍保留运行便于诊断。
4. 在实例卡片点「网络诊断」确认链路；确认 LuCI 可访问后，再在来宾 LuCI 内配置 WAN、OpenClash 核心、订阅与分流规则。
5. 需要迁移或留档时，先停止容器，再点「导出备份」或「创建快照」；备份会出现在「迁移」页。

## 工作原理

```text
飞牛统一网关 /app/fnos-router
        │  仅管理员（X-Trim-Isadmin）
        ▼
router-manager（非 root，fnos-router 账户）
        │  /run/fnos-router/control.sock（固定动作）
        ▼
router-root-service（root）
        ├─ OVS 网桥/端口只读查询
        ├─ LXC 容器：/var/lib/fnos-router-lxc/instances
        ├─ rootfs 缓存：/var/lib/fnos-router-lxc/rootfs
        └─ 容器归档：/var/lib/fnos-router-lxc-archives/{exports,snapshots}
```

- **容器不放在应用数据目录。** 飞牛卸载应用可能清除 `/var/lib/<应用名>`，因此容器存储放在 `/var/lib/fnos-router-lxc/instances`，卸载应用不会清除容器；归档目录由 root 持有，管理器可列出和下载文件，删除通过 root 服务执行固定动作。
- **root 服务不接收任意命令。** 网页和包账户只能请求固定的动作枚举，root 服务自行决定可执行程序与路径。
- **iStoreOS 不是容器原生 rootfs。** 官方只发布 Legacy BIOS 整盘镜像；本包在创建容器时把 squashfs 根分区解压为 rootfs 并缓存。转换后的 rootfs 没有 overlay 分区，**不能用 sysupgrade 升级**；升级请重新下载新镜像再创建容器。
- **来宾首启会覆盖网络配置。** iStoreOS 首次启动会用 `br-lan` + DHCP 重写 `/etc/config/network`；引导脚本在启动完成后重新套用规划配置，确保容器使用指定静态地址。

## 备份与迁移

- **存储余量** 先在「迁移」查看各目录的可用容量。大文件写入以保留 1 GiB 为目标，单份压缩归档上限 4 GiB。恢复还需容纳解压后的完整副本。
- **导出备份**：停止状态下打包 rootfs、容器配置、实例记录与 OVS 钩子为 `tar.gz`，返回大小与 SHA-256；可在「迁移」页下载。
- **快照**：本机保存同一格式的归档，可列表、恢复、删除；恢复采用安全替换（先把旧目录移走，失败时尝试回滚），恢复前仍须另存备份。
- **导入备份**：上传 `.tar.gz` 恢复为**新容器**（新 ID、新 MAC，可覆盖名称/网桥/地址）；建议同时填写备份 SHA-256，管理器与 root 服务会分别校验上传字节与文件摘要，不符直接拒绝。
- **地址冲突拦截**：创建或导入静态地址容器前，会检查本机地址、所选网桥的 ARP 表项和其他受管容器，冲突时拒绝并说明原因。
- **安全提醒**：归档未加密，可能包含 OpenClash 订阅、密钥和来宾数据；请放在私有加密存储中，不要上传到公开位置。KVM 的 `.fnrb` 与 LXC 归档不能混用；下载缓存也不是实例备份。

详细步骤与换机核对单见[迁移说明](docs/migration.md)。

## 已知限制与安全边界

- **未签名本地包**：没有发行签名，也没有 iStoreOS/OpenClash 发布者签名的独立核验；不能当作正式发行包分发。
- **需要 root 助手**：安装和生命周期脚本以 root 运行，但网页仍以非 root 包账户经飞牛统一网关访问；root 服务只接受固定动作。
- **首次依赖需要 apt 源**：缺少 LXC/OVS/squashfs 时通过系统 apt 安装；离线环境需提前准备好这些依赖。
- **iStoreOS 转换后不能 sysupgrade**：rootfs 直接可写、没有镜像里的 overlay 分区；升级请重新下载镜像并新建容器。
- **OpenClash 核心与订阅需在来宾内配置**：面板负责把已校验插件安装进容器，核心、订阅和分流规则仍在 LuCI 内完成；安装成功不代表转发或分流已验证。
- **真实网络使用前请隔离验证**：接入 OVS 网桥会改变端口成员；请在隔离网段验证转发、回退与失联阻断，确认 NAS 管理地址始终可达后，再考虑接入家庭网络。
- **面板仅管理员可见**：不设置独立管理密钥，依赖飞牛统一网关的管理员身份校验；如果飞牛管理页能从外部访问，网关本身仍可能对外可达。
- **资源限制** 新建和导入容器时将限额写入配置，现有容器不会自动改写。面板只核对配置，内核实际执行情况需在目标机验证。
- **归档不加密**：导出包和快照可能包含敏感数据，请妥善保管。

## 文档

| 我想了解 | 去哪里看 |
| --- | --- |
| 手动管理员包的完整功能、安装确认与实测记录 | [手动管理员包](packaging/fpk/manual.zh-CN.md) |
| 项目踩过的坑与排查顺序 | [踩坑与经验](docs/lessons-learned.zh-CN.md) |
| 使用与维护手册、仪表盘怎么读、常见问题 | [文档总览](docs/README.md) |
| 架构、数据路径与权限边界 | [架构与数据范围](docs/architecture.zh-CN.md) |
| 开发、测试与 HTTP API | [开发、测试与 API](docs/development.zh-CN.md) |
| 容器导出/快照/恢复/导入与换机 | [迁移说明](docs/migration.md) |
| 升级、停机回执与旧版恢复 | [更新与恢复](docs/upgrade.zh-CN.md) |
| 选网桥、规划地址与网络验收 | [网络与验收](docs/network-and-acceptance.zh-CN.md) |
| iStoreOS 离线来源核对 | [iStoreOS 离线准备](docs/istoreos-offline.zh-CN.md) |
| 隔离 fnOS 实测记录与复测方法 | [实测记录](docs/validation.zh-CN.md) |
| 手动管理员包的权限与网关验收 | [手动管理员包验收](docs/manual-admin-acceptance.zh-CN.md) |
| 隔离测试机 Agent 交接与回报模板 | [Agent 隔离验收](docs/agent-handoff.zh-CN.md) |
| 安全边界与问题报告 | [安全与数据边界](SECURITY.md) |
| 普通包打包、签名前交接与复核 | [FPK 打包说明](packaging/fpk/README.md) |

## 开发与构建

需要 Linux x86-64、Go 1.24+、Node.js、Python 3.9+，以及官方 fnpack 1.3.4。构建请在非 root 账户下进行（`umask 022`）；全量 Go 测试在部分机器上需要 `GOFLAGS=-p=1` 串行执行。

```sh
# 离线检查：文档、前端、Go 竞态、打包目录与生命周期脚本
bash packaging/fpk/check.sh --offline

# 完整本机检查（跳过需要 fnpack 的部分）
bash packaging/fpk/check.sh

# 构建管理器并生成未签名手动管理员包
CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-s -w" \
  -o packaging/fpk/.work/router-manager ./cmd/router-manager
FNPACK=/path/to/fnpack-1.3.4 \
  bash packaging/fpk/build-manual.sh packaging/fpk/.work/router-manager --build-unsigned
```

构建产物为 `packaging/fpk/dist/fnos-router-1.1.2-x86-manual-unsigned.fpk`（已被 `.gitignore` 忽略，不进入仓库）及同目录 `.sha256` 摘要文件。正式签名前交接使用 `--prepare-signer` 在临时目录生成 `fnos-router-manual-signer-input.*.tar`，以脚本打印的路径为准，并用 `packaging/fpk/compare_manual.py` 核对；本地调试包只能用 `--local-unsigned` 模式对照。

0.1.8 手动管理员包实测环境：fnOS x86-64、内核 `6.18.18.c1274-trim`、iStoreOS 25.12.6、OpenClash v0.48.002。实测仅说明该包在该机可用，不代表生产验收或签名放行。


### Vue 面板开发

`frontend/` 包含 Vue 3 模板、组件状态和编译脚本。`internal/panel/static/app.js` 负责连接网关、轮询及部分专用页面交互，`review.js`、`network.js`、`transfers.js` 保留已有核对、网络和文件传输流程。生产包内嵌编译后的 `panel.js`，运行不需要 Node.js 或外部 CDN。

修改模板或 Vue 逻辑后在 `frontend/` 执行 `npm ci`、`npm run build` 和 `npm run check`，连同生成的 `internal/panel/static/panel.js` 一起提交。构建 FPK 前重新编译 Go 管理器。可在已安装 Chromium 与 playwright-core 的开发机上从仓库根目录执行 `node tests/lxc_panel.cjs`，使用拦截的模拟请求验证表单、响应和安装状态。
