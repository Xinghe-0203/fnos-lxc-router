# 架构与数据范围

## 哪些路径已连通

```text
浏览器 → 飞牛管理员入口 → Unix 套接字 ┐
本机浏览器 → 回环 IP（独立启动）      ├─ router-manager（内嵌网页 + Go HTTP API）
                                      ├─ 环境检测 → 本机系统信息、OVS、可选 Incus
                                      ├─ 依赖管理 → 固定上游或本地文件 → 私有缓存
                                      ├─ LXC 网络预览 → 校验及警告 → 返回计划，结束
                                      └─ 单次核对请求 → 已开启的本机窗口 → 等待独立确认

手动管理员包另有一条受限的本机通道（root 助手，Unix 消息套接字）：
router-manager ── 固定动作 ──▶ router-root-service ──▶ LXC / OVS / 归档
```

选择 LXC 是为了共享宿主内核，不另启一套来宾内核。代价是容器依赖 NAS 的内核功能和权限，不能通过下载来宾软件补足缺失的内核能力。实际内存占用也受代理规则、连接数和缓存影响，不能仅凭架构推断节省比例。

## 访问边界

- **FPK**：包用户启动管理器，网页和 API 都走飞牛统一网关。网关必须防止客户端伪造管理员标志，并将可信身份传入受限套接字。管理器要求唯一的 `X-Trim-Isadmin: true`；打包应用不设置独立管理密钥，仅依赖飞牛网关的管理员身份校验。不能用只转发该请求头的普通公网反向代理代替网关。
- **本机工具**：[工具归档](helper-pair.zh-CN.md#随包工具与独立授权)只交付文件。管理器不执行其中的程序；[单次核对](native-review.zh-CN.md)须由独立可信的本机终端先开启对应窗口。网页不能挑选要运行的文件、指定磁盘或自行批准操作。
- **独立调试**：仅可绑定回环 IP。静态网页可在本机打开，本地独立运行的 API 仍需其自带的开发密钥。不要把调试端口映射到局域网。打包应用不使用该密钥。
- **操作权限**：打包应用不设管理密钥，权限来自飞牛网关的管理员身份；面板可发起真实依赖下载与离线导入。手动管理员包的 root 助手只接受固定动作（网桥与端口只读信息、容器创建/启停/删除/诊断、系统盘转 rootfs、来宾软件包安装、容器归档与恢复），不接受任意命令、任意路径或网络配置。

## LXC 的决策过程

1. [lxcprobe](../internal/lxcprobe/README.md) 先收集当前账户可见的证据。FPK 的状态页和网络计划只检查 Incus 客户端文件，不执行客户端或连接其管理套接字。独立探测才会优先核实 Incus 的本地接口，否则评估原生 LXC。检查系统工具、命名空间、cgroup v2、已有 OVS 网桥、TUN 设备和内核特性，不加载模块或创建网桥。Incus 只读查询也可能触发系统套接字激活。
2. [guest](../internal/guest/network.go) 校验参数。上游 DHCP 客户端不应填写静态字段；静态模式要求私有 IPv4 CIDR、同网段的另一可用网关和 1–3 个有效 IPv4 DNS。MAC 可留空或使用本地管理的单播地址。**语法校验无法发现其他设备占用同一地址。**
3. [预览器](../internal/lxcprobe/preview_linux.go) 核对网桥，并在非演示 LXC 模式下只读比对[本地链路和候选地址](../internal/lxcprobe/network_linux.go)。不发送网络探测包、不保留地址。结果仅用于人工决策。程序不为实例预留 UID/GID 范围，也不保证候选范围尚未被占用。`ready` 只表示必查项有正向证据，不代表来宾能启动、网络能接入或 OpenClash 能转发。
4. 手动管理员包在创建时由 root 助手执行固定动作：校验所选 rootfs 或系统盘镜像、写入来宾引导与网络配置、生成 LXC 配置与 OVS 钩子；静态地址先与本机地址、网桥 ARP 和其他容器比对。启动会等待来宾完成引导、OVS 端口链路为 up、容器使用规划地址且宿主可连通后才返回成功。
5. 后续接入仍需在隔离环境验证：关停来宾 DHCP 服务与 IPv6 RA、单个 veth 接已有 OVS、单终端试用与撤回。准备复用 [LXC 的网络配置能力](https://github.com/lxc/lxc/blob/main/doc/lxc.container.conf.sgml.in)，不是让面板直接编辑飞牛管理网口。详见[验收清单](network-and-acceptance.zh-CN.md)。

## 文件与信任边界

独立启动以 `--data-dir` 为根；FPK 以 `TRIM_PKGVAR` 为根。为每种模式使用独立的私有目录，不要复用日常文件夹或将其作为静态站点发布。

| 路径 | 内容与生命周期 |
| --- | --- |
| `management.key` | 仅本地独立运行的默认开发密钥，生成时权限 0600。飞牛 FPK 不创建、不读取该文件。 |
| `downloads/` | 按条目 ID、摘要和格式存放缓存；自备文件另有 `.current` 索引。不是正在运行的来宾文件系统。 |
| `instances/` | KVM 实验或模拟实例，包括 `instance.json` 和受管磁盘。目录存在不表示已有 LXC 容器。 |
| `jobs/` | 文件处理的临时空间。任务索引保存在进程内，重启后不能靠旧任务 ID 恢复队列。 |
| `exports/` | KVM 实验导出的 `.fnrb`。可能含订阅及凭据，不能当成加密归档。 |
| `/var/lib/fnos-router-lxc/instances/<id>/` | 手动管理员包创建的 LXC 容器：`rootfs/`、`config`、`meta.json`、`ovs-up`/`ovs-down`、控制台与启动日志。位于 `/var/lib/<应用名>` 之外，飞牛卸载应用不会清除。 |
| `/var/lib/fnos-router-lxc/rootfs/<镜像>-<摘要前16位>/` | 由已校验系统盘镜像转换出的容器 rootfs 缓存，重复创建时复用。 |
| `/var/lib/fnos-router-lxc-archives/{exports,snapshots}/` | 容器导出备份与本机快照。由 root 只读持有，管理器账号只能读取与下载。 |
| `imports/` | 管理器接收的导入归档临时目录；本机服务校验路径与结构后解压为新容器。 |
| `.manager/` | FPK 生命周期状态和日志。网关套接字是安装目录下的 `app.sock`，不在备份目录。 |

[下载模块](../internal/downloads/README.md)只允许清单内固定发布物或指定的离线导入位置。官方条目的大小与摘要不由请求覆盖。自备文件必须从可信渠道独立取得摘要；对来源不明的文件自算 SHA-256 只能识别相同字节，不能证明来源安全。插件文件不包含可直接运行的完整代理环境。

## 尚未接入面板的 Incus 模块

[incuslocal](../internal/incuslocal/README.md) 是受限的本机生命周期库。它针对预先准备的独立项目、受信的本地 Incus 镜像和根盘，提供创建关机实例、核查、离线启动和正常关机。它**不提供网卡、额外卷、TUN、来宾命令或删除入口**。除模拟 REST 回归外，[独立 Debian 复测](offline-incus.zh-CN.md#复测确认正常关机)已完成 OpenWrt 的离线启停与状态复查；这不是飞牛上的启动记录。

普通 FPK 不调用该库来控制实例，也不应获授 Incus 管理套接字。[独立验收命令](offline-incus.zh-CN.md)使用私有操作记录和排他锁，将身份与待处理动作跨进程保留。写入超时后可能已经生效，应先核对原操作和资源，不自动重发。

## 三种迁移方案不可混用

- **原生 LXC 受管实例**走 [lxcportable](../internal/lxcportable/README.md) 和[本机冷备工具](../cmd/router-lxc-cold/README.md)。普通包账户不接触管理员的工作目录或源端私钥。签名备份只覆盖同架构、停机实例的一个受管目录根盘。目标端准备新盘后还须另行核实、创建、断网启动和复测；不依赖 Incus 的导入扩展。

- [lxcmigrate](../internal/lxcmigrate/README.md) 可规划 [Incus 原生备份](https://linuxcontainers.org/incus/docs/main/howto/instances_backup/)，并用外部提供的受信适配器封装、验签和预检离线恢复。当前用合成归档和模拟适配器验证。[router-verify](../cmd/router-verify/README.md) 只核验本地签名归档，不检查目标主机；面板和命令行都没有恢复入口。迁移模块能表示的网卡、额外卷等设备，不代表本机离线执行器允许它们。独立 LXC 也没有因此获得 Incus 备份能力。
- [runtimevm](../internal/runtimevm/host.go) 和 [backup](../internal/backup/manifest.go) 是分离的 KVM 实验路径，面向受管虚拟机磁盘。它们不为 LXC 提供后备执行器。缺少 LXC 时不会自动改用 KVM。详见[迁移说明](migration.md)。
