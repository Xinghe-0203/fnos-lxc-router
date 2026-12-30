# 手动管理员包：飞牛网关访问与本机受限检查

**适用对象：**在隔离环境自行验证、手动安装的 fnOS x86_64 管理员。它请求 root 权限，不适用于普通应用商店上架。没有独立的管理 TCP 端口，但只要飞牛管理页能从外部访问，网关仍可能对外可达。**“不额外开端口”不等于“只有本机能访问”。**

[飞牛应用模型](https://github.com/FNOSP/fnos-developer-skill/blob/main/references/package-model.md)列出了包账户、脚本运行账户、生命周期与统一网关约定；[安全审查清单](https://github.com/FNOSP/fnos-developer-skill/blob/main/references/security-review.md)要求控制特权范围。它们不是对任一具体系统版本可用性或安全性的承诺。构建成功也不代表应用中心会接受、保留额外文件并按预期分配权限。

## 核对手动包的页面入口

本项目的 `app/server/router-manager` 是 Go 程序，通过 `app.sock` 向统一网关提供内嵌 Vue 页面。入口在 `ui/config`，无需独立的 `server/server.js` 或 `ui/index.html` 文件。面板没有调用开放平台 JS SDK。[飞牛 manifest 说明](https://github.com/FNOSP/fnos-developer-skill/blob/main/references/package-model.md#2-manifest)将 `micro_app=true` 与该 SDK 关联。若校验工具按 Node.js 微应用模板检查这三项，请同时核对包内实际程序、嵌入资源和网关测试结果。

## 查看操作日志

在飞牛宿主机查看 `/var/apps/fnos-router/var/.manager/manager.log`。1.1.1 起，LXC 操作完成后记录 `operation`、`result` 和 `elapsed_ms`。日常状态轮询不写操作日志。这些记录省略原始参数、来宾输出和凭据。遇到 `interrupted` 或 `unconfirmed` 时先刷新实例状态，避免重复提交。安装结果为 `install-unconfirmed` 时请核对来宾包清单。

启动等待只从宿主侧检查网络和启动记录。对运行中的容器点击「网络诊断」或安装插件时仍会调用 `lxc-attach`。部分环境会在 LXC 日志里留下 `Unsupported config key "lxc.seccomp"`，可参考 [LXC #4444](https://github.com/lxc/lxc/issues/4444)。请结合实际操作结果排查，保留容器隔离设置。

### 容器启动后又关机

先比对 `manager.log` 的操作时间和 `/var/lib/fnos-router-lxc/instances/<实例 ID>/lxc.log` 的最后修改时间。启动前检查如果没有通过，LXC 日志可能仍是上一次的记录。1.1.7 起，`operation=start` 的部分失败可按下表定位。

| result | 检查方法 |
| --- | --- |
| `network-preflight` | 对关机实例点「网络诊断」，确认 OVS 网桥和计划 IP。若出现应答 MAC，查主路由的租约、固定地址、代理 ARP。仅有缓存记录时等待缓存更新后再复查 |
| `network-readiness` | 容器已启动，实际地址的 ARP 复核未通过。若出现其他 MAC，先恢复客户端原网关并检查租约。需要重新获取 DHCP 地址时从本机管理通路操作，避免依赖冲突地址 |
| `console-config` | 核对实例 `config`、未完成的 `.configure`、磁盘余量及宿主 `/dev/pts` 挂载状态 |
| `lxc-start-failed` | 查看同一时刻 `lxc.log` 中的首个失败环节，确认 LXC 和 OVS 钩子是否执行 |
| `guest-exited` | 来宾在就绪前退出。对照 `lxc.log` 和实例下的 `rootfs/etc/fnos-boot.log`，检查引导是否执行到 `rcS finished` |

旧版仅记录 `service-error` 时，单凭这条记录无法判断失败阶段。如果同一时间出现 `lxc_setup_dev_console`、`Read-only file system` 和 `Failed to change console mode`，可执行 `findmnt -T /dev/pts -o TARGET,VFS-OPTIONS,FS-OPTIONS` 查看宿主挂载和文件系统两层选项。来宾可能尚未执行初始化程序。

1.1.7 的默认配置使用 `lxc.console.path = none` 和 `lxc.tty.max = 0`，限制访问真实控制台设备，保留来宾私有终端。默认不再生成新的 `console.log`。旧文件保留作历史记录。仅在确认停机后更新旧版默认配置，保留自定义设置。无需全局重新挂载 `/dev/pts`，也无需强制停机。配置项含义见 [LXC 配置手册](https://linuxcontainers.org/lxc/manpages/man5/lxc.container.conf.5.html)。

### DHCP 模式下有地址却未就绪

先核对主路由是否向实例 MAC 发放租约，再对照来宾的 `ip -4 addr show dev eth0` 和 `ip -4 route show default`。宿主需要可用的 `nsenter` 及支持 JSON 输出的 `ip`。1.1.7 仅在确认 `eth0` 有唯一的 LAN IPv4 且 LXC 同时列出该地址时才用它检测连通性。多个地址、工具缺失或租约切换期间，面板会暂时显示未获取。不要将内部网桥或 TUN 地址填为客户端网关。

## 应用中心报崩溃时

先保留现场，分别核实应用中心、进程、容器和来宾服务。飞牛记录的 `APP_CRASH` 可能来自一次失败的状态检查，单凭此事件无法确定进程退出。1.1.2 上已复现同时查询两次时一次返回 0、另一次返回 3。1.1.3 在两层启动器使用共享读锁，查询不再修复数据目录权限。启停和升级仍要求独占锁。

在宿主机管理员终端按故障时间查询。只在本机查看日志，分享前请去除个人信息。

```sh
journalctl --since today -t TRIMEVENT -g fnos-router --no-pager
journalctl --since today -t fnos-router-status --no-pager
appcenter-cli status fnos-router
ps -C router-manager,router-root-ser,lxc-start -o pid,lstart,comm
lxc-ls -P /var/lib/fnos-router-lxc/instances --active
```

当 `result=recovered` 时，后续复核已通过。`result=unavailable` 表示未通过，查看 `check` 区分生命周期锁、管理器探测、身份和特权服务回执。正常查询不写日志。请勿删除运行记录或通过强制启停来清除提示。若仅 OpenClash 未运行，请单独查看来宾内的插件日志和配置开关。

### 状态日志

手动管理员包的周期查询使用降权后的独立进程检查运行记录，并从内核读取 Unix 套接字对端身份。只有管理器、网关的访问控制和特权服务都通过核对才返回运行中。启动、关机、升级仍走完整的生命周期流程。

| 日志中的 check | 建议核对 |
| --- | --- |
| `manager-probe`、`manager-timeout` | 检查进程能否按应用账户运行，核对 CPU、磁盘等待和超时时间 |
| `manager-lease`、`manager-lock` | 核实应用数据目录、私有运行记录、停机回执以及是否存在并发维护。保留原始文件 |
| `manager-identity`、`manager-socket` | 核对程序、启动时间、套接字类型、属主和对端进程 |
| `gateway-connect`、`gateway-write`、`gateway-timeout` | 1.1.7 起分别记录 Unix 套接字连接失败、写入失败和读取响应超时 |
| `gateway-transport`、`gateway-response` | 前者表示其他传输或读取错误，1.1.6 也用它表示连接失败和超时。后者表示访问控制响应不符，无管理员凭据的请求应返回 403 |
| `service-receipt`、`lifecycle-lock` | 核对特权服务、受管容器和应用中心的维护操作 |

单次探测失败不触发控制器主动停机。出现相同时间的 `APP_CRASH` 时，先对照应用中心事件、管理器与 LXC 进程启动时间、实际网络。旧版的 `manager-probe` 合并了多个失败原因，无法据此精确还原哪一步失败。若管理器仍在且仅客户端断网，请转到[旁路由和 OpenClash 排查](../../docs/openclash-troubleshooting.zh-CN.md)。

1.1.7 保留 4.15 秒的探测预算。网关传输异常后先等待 150 毫秒，仍为传输异常且时间允许时再等待 400 毫秒复核。每次都重新核对身份、403 响应和特权服务回执。若应用中心显示停用但原进程和容器仍在，先核对上述记录，再从应用中心点一次「启动」并确认进程启动时间。请勿使用「重启」来验证运行状态，重启会要求来宾先关机。

## 安装后谁在做什么

| 组件 | 身份与入口 | 能做什么 |
| --- | --- | --- |
| 外层 `cmd/main`、`cmd/router-root-ctl` | fnOS 生命周期钩子，root，**不监听** | 验证安装身份、确认词、程序摘要及私有记录；调用降权启动器并管理观察器 |
| `app/server/router-manager` | 独立包账户 `fnos-router`，`TRIM_APPDEST/app.sock`，0600 | 飞牛统一网关 `/app/fnos-router`；仅校验管理员身份，无需管理密钥 |
| 外层 `cmd/router-root-service` | root，本机 Unix 消息套接字 `/run/fnos-router/control.sock`，0660，父目录 0710 | 只执行固定动作：程序与存储布局检查、OVS 网桥与端口只读信息、LXC 容器创建/启停/删除/诊断、系统盘转 rootfs、来宾软件包安装、容器归档与恢复。不接受任意命令、任意路径或网络配置 |
| `app/server/operator-kit.tar` | 数据文件，不可直接执行 | 同版本的八件独立工具。生命周期脚本不会在宿主自动解开、授权或执行 |

管理器启动前以 `setpriv` 切换到指定非零 UID、GID，清空附加组和能力，并禁止再次取得新特权。先由包用户核对管理器文件，再由观察器核验运行中的内核进程映像、凭据与出生时间。网关、应用数据和包用户持有的 PID 不赋予 root 操作权限。root 不会向网页或包用户给出的 PID 发信号。

**飞牛账户与卷权限适配。** 飞牛包账户通常以共享的 `AppUsers` 作为主组，应用专属组作为附加组；`TRIM_UID`/`TRIM_GID` 分别对应用户和应用组。程序按“用户 UID 匹配、专属组 GID 匹配且用户属于该组”核验，不要求账户主组等于应用组。飞牛应用卷的 ACL mask 可能让 root:root 的安装文件显示为 `0775`，因此管理器文件校验允许无 setuid/setgid/sticky、无其他用户写、所有者可执行的 root:root 单链接常规文件，并用固定 SHA-256 绑定实际运行映像；`/var/apps` 与 `/var/lib` 下的特权路径仍要求精确 `0755`/`0700`。安装或更新前飞牛可能把已有数据文件重置为 root 所有及 `0700`；控制器在受验数据路径内仅修复 root 所有的条目（目录 `0700`、常规文件 `0600`），拒绝符号链接、硬链接、特殊文件和外来属主，恢复后再交给包账户启动。旧版留下的非规范记录仍按原规则拒绝，不能靠重装绕过。

**范围限制：**本包可以让容器真正启动、接入所选 OVS 网桥并获得独立地址，但这不等于转发、分流或 OpenClash 核心已验证。root 服务只执行固定动作，不接收任意命令、任意路径或网络配置；它也不替代 iStoreOS 镜像、OpenClash 插件与核心的可信来源核验。依赖、密钥、根盘、订阅和个人数据均不随包嵌入。涉及真实家庭网络的分流与回退仍需另行验证。

## 本机 LXC 与 OVS 功能（手动管理员包）

本机 root 服务与控制器在安装／启动时执行以下固定功能，不接收网页传入的命令、路径或 URL：

- **补齐运行依赖。** 安装和启动时核对 `lxc-start`、`lxc-stop`、`lxc-info`、`lxc-attach`、`ovs-vsctl` 和 `unsquashfs`。工具齐全时无需联网。缺少依赖时仅从系统 apt 源安装固定软件包。已有 `lxc-net` 服务、配置或 `lxcbr0` 且 LXC 工具缺失时，暂停自动补装，先由管理员补齐工具。只对本次全新安装新增的 `lxc-net` 使用 `systemctl disable --now`，保留宿主配置文件。若服务停用失败或网桥仍在，提示核对，避免直接删除网桥。
- **读取 OVS 网桥。** 包账户读取 OVSDB 失败时，管理器通过 `/run/fnos-router/control.sock` 请求 root 服务执行固定参数的 `ovs-vsctl ... list-br`；网桥列表和链路状态会显示在面板「地址规划」与「概览」中。
- **管理 LXC 容器。** 面板可通过 root 服务在 `/var/lib/fnos-router-lxc/instances` 下创建、列出、启动、停止、删除和诊断 LXC 容器；只接受已在「依赖」中缓存并通过固定摘要校验的 rootfs（OpenWrt 25.12.6 x86-64、自备 rootfs）或系统盘镜像（iStoreOS 25.12.6 / 24.10.8、自备镜像）。创建时写入独立 MAC、静态/DHCP 客户端网络配置，启动时由容器 hook 将 veth 接入所选 OVS 网桥，停止时自动移除该端口，不使用 Linux 网桥或宿主机 DHCP 服务。容器存储不在 `/var/lib/<应用名>` 下，飞牛卸载应用不会清除容器。
- **内核模块与检查。** 启动时尝试加载所需的 `veth`、`nf_tables`、`nft_*` 模块，并创建 `/var/lib/fnos-router-lxc` 私有存储布局；概览的 LXC/OVS/TUN 与防火墙能力检查会结合当前内核配置和模块加载状态显示。模块加载不等于来宾已运行或流量已验证。
- **来宾启动补齐。** 官方 OpenWrt 25.12.6 容器 rootfs 缺少 `/etc/init.d/rcS` 与可用的 ubus 引导，且 procd 在容器内以 `0077` umask 运行，会导致 ubusd/netifd/dnsmasq 全部起不来、网卡始终 DOWN。创建容器时会在来宾 rootfs 内写入三个小文件：`/etc/init.d/rcS`（按 `rc.d` 顺序启动脚本）、`/etc/fnos-router-init`（`umask 022` 后交回 `/sbin/init`）、`/etc/fnos-router-boot`（不阻塞启动的后台引导：确保 ubusd、等待 procd 发布 `service` 对象后执行 `rcS`）。同时在 LXC 配置中固定 `lxc.init.cmd`、`lxc.hook.start`、控制台日志与静态 IPv4/网关，使容器启动后即具备 netifd、DNS、LuCI 与 SSH。
- **iStoreOS 整盘镜像转容器 rootfs。** 官方只发布 Legacy BIOS 整盘镜像（`istoreos-25.12.6-2026112721-x86-64-squashfs-combined.img.gz`，摘要 `da562d90…32f`），没有容器 rootfs。创建容器时若选择已缓存的系统盘镜像，root 服务会重新校验大小与 SHA-256，定位 MBR 中的 squashfs 根分区，解压为 rootfs 并按「镜像编号 + 摘要」缓存（`/var/lib/fnos-router-lxc/rootfs`），后续创建直接复用。依赖的 `squashfs-tools` 会在缺失时随 LXC 一起通过 apt 安装。转换后的 rootfs 没有镜像里的 overlay 分区，容器根目录直接可写，不能用 sysupgrade 升级；升级请重新下载新镜像再创建容器。
- **来宾网络保护。** 仅新建容器带有一次性首启标志。启动前核对网络和 DHCP 文件与初始化副本是否一致。不同则撤销回写。旧版原始引导脚本按摘要识别，在关机状态下通过面板启动时自动迁移，不为存量容器补设首启标志。遇到自定义引导脚本会保留原文件并阻止启动。
- **安装 OpenClash 到容器。** 面板「安装 OpenClash」把已校验的 IPK/APK 送入容器，由来宾自己的 opkg/apk 安装并解析依赖（25 系列用 APK，24 系列用 IPK，格式不匹配会直接拒绝），安装后回读已装包名确认。本版固定 OpenClash v0.48.002。
- **备份、快照与迁移。** 停止状态下可「导出备份」（tar.gz，含 rootfs、配置与实例记录，附大小与 SHA-256，可在「迁移」页下载）或「创建快照」（本机保存，可列表、恢复、删除）。「导入备份」会把上传的归档恢复为**新容器**（新 ID、新 MAC，可用 `X-Fnos-Import` 覆盖名称/网桥/地址），地址冲突时拒绝并说明。归档目录 `/var/lib/fnos-router-lxc-archives` 由 root 只读持有，容器存储 `/var/lib/fnos-router-lxc/instances` 不会被飞牛卸载应用时清除。
- **启动就绪判定。** 启动操作会等待来宾真正完成引导：root 服务在启动前删除上一轮的 `/etc/fnos-boot.log`，只有当容器运行、OVS 端口链路为 up、容器获得 IPv4、宿主可 ping 通容器且引导记录出现 `rcS finished` 时才返回成功；超时则返回具体未就绪原因（容器仍保留运行，便于继续诊断）。
- **地址冲突与网络诊断。** 创建静态地址容器前会检查本机地址、所选网桥上的完整 ARP 表项和其他受管容器，冲突时直接拒绝并说明原因。面板「网络诊断」通过 root 服务只读返回：容器状态与 PID、宿主 veth 状态、OVS 端口号与链路、容器实际地址、宿主→容器与容器→网关的连通性，以及具体问题列表；启动未就绪时同样返回这些原因。
- **面板刷新。** 自动刷新默认开启（约 30 秒），刷新失败时保留上次核实的数据并显示提示，不再整页替换为「待刷新」或禁用全部按钮。
- **24.10.8 Ruby 依赖组已从面板移除。** 该组固定的 IPK 摘要与上游当前文件不一致，且本包只支持 OpenWrt 25.12.6 rootfs（APK），继续显示只会产生必然失败的下载任务。
- **停止与卸载。** 应用中心停止、升级或卸载本应用前，控制器会先停止由本应用创建的全部 LXC 容器，并核对容器已停止；容器停止时其 OVS 端口由 post-stop hook 移除，避免管理面板关闭后旁路由继续转发。
- **范围。** 该包仍为本地未签名包，不提供 OpenClash 与 iStoreOS 的发布者签名核验、独立审批签名或生产验收结论；容器生命周期、OVS 接入、来宾插件安装与容器备份/恢复已可直接在面板操作，涉及真实家庭网络分流前请自行在隔离网段核对。

## 1.1.5 维护与恢复

特权命令持有生命周期目录的共享锁，控制器维护持有独占锁。正在执行命令时维护可被拒绝，保留管理能力，待命令结束后重试。控制器在停止进程后和提交停机记录前重新枚举全部受管实例。请勿从外部终端并发操作容器。手动管理员包升级和异常中断的处理见[升级说明](../../docs/upgrade.zh-CN.md)。

首次启动失败时检查来宾 `/etc/fnos-boot.log`。保留 `/etc/.fnos-router-network-stage`、当前 network、dhcp 和初始化副本，先核对是否发生部分写入。面板仅自动迁移可识别的旧版受管脚本。旧实例缺少资源指令时，可关机后单独写入配额。

归档任务、摘要确认、恢复前快照与回退流程见[迁移说明](../../docs/migration.md)。恢复依赖同一文件系统上的原子目录交换，失败时保留原件或报告已切换的状态。请在隔离测试机验证目标内核和存储。

## 1.1.4 停机和配置保护

面板和应用中心均请求正常关机，使用 `lxc-stop --nokill -t 30`。命令失败、超时或未读到 STOPPED 时停止后续维护。请查看来宾关机日志，确认写盘完成后再重试。多实例场景中已关机的来宾不会自动重启。

网络编辑只处理唯一的 `config interface 'lan'` 中变更的 `proto`、`ipaddr`、`netmask`、`gateway` 和 `dns`。切换地址方式时相应增删静态字段。保留设备绑定、VLAN、其他接口、路由、DHCP 和注释。仅支持可明确识别的单行 UCI 指令，歧义或不支持的格式会取消操作。请勿在保存期间从外部编辑文件。

## 1.1.0 停机编辑

仅限本机手动管理员包。控制器按实例 ID 查找原记录，不接受客户端提供的镜像路径或 MAC。表单包含读取时的记录摘要。服务端拒绝旧表单、状态未知和正在运行的实例，提交前再次核对停机。网络参数变动时会复核网桥和静态地址冲突，不能排除离线设备或 DHCP 地址池中的冲突。

配置写入前在实例目录下暂存，失败时反向恢复原文件。若断电或回退异常留下 `.configure`，面板会阻止启动、导出、快照、覆盖恢复和删除实例。请先保留现场并核对原文件、实例记录和独立备份，勿直接删除目录。容器外部的 LXC 命令不受面板串行控制，编辑期间请勿从终端启停同一实例。

## 1.0.1 实例资源

新建或导入为新容器时写入 `lxc.cgroup2.memory.max` 与 `lxc.cgroup2.cpu.max`，分别按字节与 100000 微秒周期设置。检查配置文件不证明目标内核控制器已经生效。旧实例升级及原位恢复快照时保留原配置。操作前在「迁移」检查磁盘空间，详见[容量与恢复检查](../../docs/migration.md#101-容量与恢复检查)。

## 1.0.0 归档权限

服务启动时核对归档根目录、exports 和 snapshots，目录收紧为 root 与专属组的 0710，匹配命名规则的常规归档文件收紧为 0640。发现异常所有者、符号链接、多重硬链接或组及其他用户可写时会拒绝启动。先检查控制器日志与文件来源，保留现场，不要递归放宽权限。1.1.5 可清理旧版发布中断后残留的同目录临时名，要求名称格式、属主、属组、0640 权限均匹配，且与正式归档恰为同一文件的两个链接。其他异常链接仍会阻止启动。列表仅读取分页元数据，按需计算摘要。

## 本机实测记录（开发机，非生产验收）

以下是在一台 fnOS x86_64 NAS 上使用 0.1.8 手动管理员包实测的结果，仅说明该包在该机可用，不代表生产验收或签名放行：

| 项目 | 观察 |
| --- | --- |
| 依赖补齐 | 卸载 LXC 后重新安装本包，自动通过 apt 装回 `lxc`、`lxc-templates`、`uidmap` 与 `squashfs-tools`，并关闭 `lxc-net`/`lxcbr0` |
| OVS 只读信息 | `GET /api/v1/ovs/bridges` 返回网桥状态、MAC、地址与各端口 ofport/链路；内部端口 `operState=unknown` 但 `adminUp` 且有载波时判为可用 |
| iStoreOS 转换 | `istoreos-x86-64`（25.12.6-2026112721）转换为 723 MB rootfs，创建后 33 秒完成引导 |
| 来宾网络 | 强制套用规划配置后 `eth0=192.168.2.252/16`、`proto static`；宿主↔容器与容器→网关均连通；DHCP/RA 监听为 0 |
| OpenClash | 由来宾 `apk` 安装 12 个包并回读到 `luci-app-openclash` |
| 备份与迁移 | 导出 306 MB → 下载 → 导入为新容器（新 ID、新 MAC、新地址）→ 启动成功且 OpenClash 随 rootfs 迁移 |
| 冲突拦截 | 使用网内已占用的 `192.168.1.2` 创建时被拒绝并说明原因 |

## 离线构建与交接

从经审查的源码树开始，按[普通包构建说明](README.md#本地构建)准备 Go、GNU tar、其他本地工具及同一版本的管理器。使用非 root 构建账户。以下命令只选择明确标名的手动模式，不改变默认构建：

```sh
MANAGER=packaging/fpk/.work/router-manager
go test -race -count=1 ./packaging/fpk ./cmd/router-root-service ./internal/lxcroot
python3 -IB packaging/fpk/test_manual_profile.py
bash packaging/fpk/build-manual.sh "$MANAGER" --check-offline
bash packaging/fpk/build-manual.sh "$MANAGER" --prepare-signer
```

- `--check-offline`：对标准包运行非特权离线检查，再重编外层命令，检查手动包结构、脚本语法和拒绝非 root 调用。不会运行 root 进程、创建真实监听器或改动网络。Go 用例会在临时目录执行普通账户的配置、停止及拒绝流程，模拟双进程状态转换；不能代替实机验收。
- `--prepare-signer`：生成权限 0600、规范化的 `fnos-router-manual-signer-input.*.tar`。记录 Git 根树、工具链、交接文件及构建输出中管理器、控制器、观察器的 SHA-256。由审核人在独立可信环境从同一源码重编，对照交接文件及三项程序摘要。只有符合审查记录的交接材料才能交给有权签名的人。私钥不进入仓库或构建目录。
- 仅在本机构建调试包时使用 `bash packaging/fpk/build-manual.sh "$MANAGER" --build-unsigned`。它固定校验官方 fnpack 1.3.4 Linux amd64，产物为 `packaging/fpk/dist/fnos-router-<版本>-x86-manual-unsigned.fpk` 和独立摘要记录。**不能把 `--nosign` 产物当作正式包分发或发布。**

专用对照工具限制 FPK 文件不超过 32 MiB。手动包在外层额外携带控制器与特权服务，解压上限为 32 MiB 加上交接包中已核对摘要的两个程序的实际字节数，最高 80 MiB。标准包的外层上限仍为 32 MiB。

正式交接按[签名流程](README.md#签名前交接不生成安装包)办理，使用本页的**手动包交接 tar** 和下列专用对照命令。审核时在可信源码树上以普通用户运行，填入此前独立记录的绝对路径和小写十六进制摘要。不要从待检查包自身反推批准值。

```sh
python3 -IB packaging/fpk/compare_manual.py "$HANDOFF_TAR" "$RETURNED_FPK" \
  --handoff-sha256 "$TAR_SHA" --package-sha256 "$FPK_SHA" \
  --manager-sha256 "$MANAGER_SHA" --controller-sha256 "$CONTROLLER_SHA" \
  --service-sha256 "$SERVICE_SHA" --certificate-sha256 "$CERT_FILE_SHA"
```

最后一项为批准使用的**公开证书文件原始字节**摘要，不是证书指纹。仅比对本地调试包时，把最后一项及其值换成单独的 `--local-unsigned`。两种模式不混用。对照读取受限的归档成员，核对外层程序、钩子与权限、内层管理器、资源和工具包，不执行候选文件。结果 `manual_payload_match_only` 或 `local_unsigned_match_only` 只说明字节对应，不验证签名、证书状态、安装成功或放行条件。

## 交给隔离飞牛测试机的核对顺序

1. **事先核准。** 先由管理员确认包来源、签名、测试机、独立管理通路和备份。不要在运行生产业务的 NAS 上首次测试。手动包和普通包的应用 ID 均为 `fnos-router`，不并装，不支持覆盖普通包来获取 root。新装需从安装向导明确确认 `LOCAL-ROOT-<版本>`。确认词是操作提示，不是认证密钥。
2. **先核实宿主。** 确认应用中心能保留外层 `/var/apps/fnos-router/cmd` 的两个 ELF，并在执行任何特权脚本前保护整个目录和各级祖先。要求 root 所有且非组/其他可写，特权程序为 0755 的 root:root 单链接常规文件。生命周期脚本须以真实 root 身份执行；`TRIM_UID/GID` 则必须是独立、非零的包账户标识，不能与 `TRIM_RUN_UID/GID` 混淆。静态控制器需要本机账户和组记录可见；仅通过外部账户服务提供时可能不能识别。另需检查 `/usr/bin/setpriv`、Bash、curl、flock、procfs 和本机命名空间。
3. **确认数据及网关权限。** 包账户须能在自己的数据目录保存私有记录，并在目标目录建立 `app.sock`。若不可写、框架不允许 root 配置、账户缺失或系统不保留外层程序，停止测试，记录版本与错误。不要递归改属主、开放权限、把观察器挪入可写目录或改用 TCP。
4. **核对启动。** 先检查包账户管理器，再检查观察器。核实管理器四组身份、无附加组、能力清空、禁止新增权限；观察器仅有上述 Unix 入口。验证无管理员身份的请求被拒绝、管理员经网关直接访问且无需管理密钥，记录三个检查项及不可用时的提示。核对未新增管理 TCP 监听、默认路由及 OVS 状态未改变。不要把口令、管理密钥、令牌或订阅写入报告。
5. **核对停止、重启与维护。** 包用户启动器先核对管理器本轮正常停止回执。观察器随已绑定进程离开而退出；控制器同时要求对应进程退出、本轮私有记录为完整的 `ready` / `stopped` 两行、文件锁释放、套接字消失。维护前另行确认来宾状态与独立备份。升级需按向导完成备份、本版本更新和本机权限确认；卸载需本版本独立确认。没有回执或身份变化时不得继续更新和卸载。

控制器仅在显式新装时建立 `/var/lib/fnos-router/service`（root:root，0700），保存 0600 的登记记录与本轮状态。此处不存管理密钥。卸载后保留已退出标记；`/run/fnos-router` 可能保留空目录。若发生异常中断、状态为 `launching`、重装时组号发生改变或仍有旧套接字，保留现场，先由独立管理员核实两进程及目录归属。若记录是 `drained`，只允许显式停止并重新核对双层回执后再完成清理；证据缺失时继续拒绝。不要手动伪造回执、清锁、强制终止或递归删除目录来绕过检查。
