# LXC / Incus 宿主检查与接桥预览

这个模块回答两个问题：**当前进程看得见哪些必要能力？指定的 OVS 桥能否进入人工复核？** 它不安装软件、不加载模块、不启动容器、不打开 TUN，也不改路由、DNS、防火墙或网桥。检查通过不等于 iStoreOS 已经启动，更不证明 OpenClash 能正确转发。

## 读懂检查结果

`Preflight(ctx)` 返回 `arch`（管理程序的 Go 架构）、`kernel`、`backend`、`ready`、`checks`、`bridges` 与 `bridgeLinks`。所有信息只代表当前挂载、网络命名空间和权限下的观察结果，不是对整台宿主机的全局鉴定。

| 值 | 含义 | 如何处理 |
| --- | --- | --- |
| `available` | 有正向证据，具体范围见 `detail` | 继续核对权限、资源和版本 |
| `missing` | 当前环境有明确缺项，例如标准路径没有客户端，或运行内核明确禁用该特性 | 先核实实际安装路径或内核版本，不自动修复 |
| `unknown` | 被权限、缺少证据、操作取消或探测策略限制 | 不视为成功，也不直接判定宿主不支持 |
| `optional: true` | 备选后端或补充诊断的检查 | 不阻断已核实后端的汇总结果 |

**飞牛安装包**在状态页和网络规划（含重复预检）中只检查 Incus 客户端文件，不执行客户端，也不连接 Incus 管理套接字。`incus-api` 始终为 `unknown`，不表示服务缺失或停机。仍可核实原生 LXC 工具并只读列出现有 OVS 网桥。

独立探测的 `backend` 优先选 `incus`，其次是 `lxc`；空字符串表示没有满足已定义证据门槛的后端。两者共用的检查不会因切换后端而跳过。`ready` 以同时包含 TUN 和 nftables TPROXY 的保守目标汇总，并不表示所有使用模式都需要两者。它**不是执行授权**。即便是 `true`，也不代表已核实从属 ID 空闲、cgroup 委派、镜像兼容、访问控制策略或网络运行状态。

### 后端与权限边界

1. **Incus（独立探测）**：先检测标准目录下的 `incus` 客户端。未发现时不碰高权限套接字，API 一项记为未核实。只访问 `/var/lib/incus/unix.socket`，拒绝末端符号链接、非 root 所有或其他用户可写的套接字；建立连接后再用 Linux `SO_PEERCRED` 核对对端 UID 为 0。只向本机发送 `GET /1.0`，要求 HTTP 200、同步响应、`auth=trusted` 且 `environment.server=incus`。超时 3 秒，响应头 32 KiB、正文 1 MiB 上限。拒绝压缩和重定向，不访问用户套接字、不读取远端配置、不转发原始响应。只读连接仍可能触发系统的套接字激活。UID 和接口字段不是软件签名验证；定制安装、用户命名空间或非常规套接字可能无法核实。
2. **原生 LXC**：在系统目录检查 `lxc-start`、`lxc-stop`、`lxc-info`、`lxc-attach` 的文件类型与可执行位，不启动它们。这不足以确认版本、所有动态链接库、执行权限或可用的安全策略。
3. **共享内核**：检查用户与网络命名空间可见性，若相应的 `max_*_namespaces` 为 0 则标记缺项；非零也不保证还有剩余配额。检查 cgroup v2 的 memory 控制器和 TUN 设备号 10:200。对 veth、nf_tables、nft_tproxy、nft_socket，接受运行内核明确内置、`/proc/modules` 显示 Live 或 sysfs 的 `initstate=live`。仅有模块目录、`CONFIG_*=m`、磁盘配置或 modules.builtin 不能证明已启用。内核完全禁用的功能不能通过容器内的安装包补齐。
4. **现有 OVS**：`Bridges(ctx)` 的唯一外部命令是 `ovs-vsctl --timeout=4 --dry-run --no-wait --real list-br`。只接受标准系统路径、root 所有、路径和文件均不可由组或其他用户写入的普通程序，拒绝 setuid/setgid。命令总时限 5 秒，退出后等待管道回收最多 500 毫秒，输出限 64 KiB。筛除 VLAN 假桥、回环、不合规名称、当前不可见的网卡和普通 Linux 网桥。严格筛选可能隐藏定制安装或自定义路径中的合法桥，不会自动改用其他设备。

旧查询即使只列桥，也可能[初始化空 OVSDB](https://manpages.debian.org/trixie/openvswitch-switch/ovs-vsctl.8.en.html)。没有 `Open_vSwitch` 记录与“已初始化但没有桥”不同。按上游 v3.5.0 的[事务逻辑](https://github.com/openvswitch/ovs/blob/v3.5.0/utilities/ovs-vsctl.c#L2771-L2793)，`--dry-run` 让含更新的事务以 [`abort` 结束](https://github.com/openvswitch/ovs/blob/v3.5.0/lib/ovsdb-idl.c#L3176-L3180)，不提交初始化或其他变更。`--no-wait` 不等 `ovs-vswitchd` 应用配置；它本身不阻止写入。`--real` 仍排除 VLAN 假桥。查询仍需访问本地数据库，选项不兼容或无访问权限时不去掉保护参数重试。

### Firewall4 与 IPv4 策略路由

管理器将下列 8 个必要项与原有的 `nf_tables`、`nft_socket`、`nft_tproxy` 分开显示。范围是本项目的保守目标：Firewall4、IPv4 TCP 重定向、UDP 透明代理及路由器 DNS 处理。不是每种 OpenClash 工作模式都需要全部能力，也不表示已验证 IPv6 转发。

| 预检项 | 需要核实的共享内核能力 |
| --- | --- |
| `nf_tables_inet`、`ip_multiple_tables` | [inet 表族](https://github.com/torvalds/linux/blob/v6.18/net/netfilter/Kconfig#L483-L489)和 [IPv4 策略路由](https://github.com/torvalds/linux/blob/v6.18/net/ipv4/Kconfig#L63-L72)。两者都是布尔配置，不能用同名模块记录代替。 |
| `nf_conntrack`、`nft_ct` | 连接跟踪与 [nft 的 ct 表达式](https://github.com/torvalds/linux/blob/v6.18/net/netfilter/Kconfig#L502-L507)。 |
| `nf_nat`、`nft_chain_nat`、`nft_redir` | [地址转换与重定向](https://github.com/torvalds/linux/blob/v6.18/net/netfilter/Kconfig#L552-L568)。[Linux 6.18 的 CONFIG_NFT_NAT](https://github.com/torvalds/linux/blob/v6.18/net/netfilter/Makefile#L108-L135) 同时构建 `nft_nat` 与 `nft_chain_nat`；只观察到前者不能证明 NAT 基础链可用。 |
| `nft_fib_inet` | [inet 表路由查询](https://github.com/torvalds/linux/blob/v6.18/net/netfilter/Kconfig#L620-L628)，用于[路由器 DNS 处理](https://github.com/vernesong/OpenClash/blob/v0.48.002/luci-app-openclash/root/etc/init.d/openclash#L1017-L1018)。 |

每个新增项要求运行内核的 `/proc/config.gz` 有唯一、可解释的配置。明确禁用记为缺项；配置缺失、不可读、重复或相互矛盾时记为待核实。可加载项编译为模块时，还要有同名模块的 `Live` 或 sysfs `initstate=live` 证据。只要有一项缺失或待核实，汇总都不会变成就绪。旧版本的 13 项实测仍是历史结果，不能按新标准补算。

另列四项可选的套接字诊断。[iStoreOS 的 `kmod-inet-diag`](https://github.com/istoreos/istoreos/blob/d981564d7e2fd77612a948f983dc4815c374f888/package/kernel/linux/modules/netsupport.mk#L1385-L1400) 覆盖 `inet_diag`、`tcp_diag`、`udp_diag` 和 `raw_diag`，对应[四个不同的内核配置项](https://github.com/torvalds/linux/blob/v6.18/net/ipv4/Makefile#L40-L43)。逐项沿用上面的配置和加载证据规则，不影响 `ready`。例如，只看到 `inet_diag` 不能推断 UDP 诊断已启用；未观察到模块也不等于内核明确禁用。预检不读取套接字列表。

[iStoreOS 的 Firewall4](https://github.com/istoreos/istoreos/blob/d981564d7e2fd77612a948f983dc4815c374f888/package/network/config/firewall4/Makefile#L21-L30) 会依赖多个来宾包，[nft-tproxy 与 nft-socket 分开打包](https://github.com/istoreos/istoreos/blob/d981564d7e2fd77612a948f983dc4815c374f888/package/kernel/linux/modules/netfilter.mk#L1431-L1451)。[OpenClash 0.48.002](https://github.com/vernesong/OpenClash/blob/v0.48.002/luci-app-openclash/root/etc/init.d/openclash#L714-L745) 识别到容器会跳过模块检查，未识别时可能请求加载模块。来宾包清单和插件无报错都不能证明宿主就绪。预检不执行插件、不加载模块、不更改转发；不得从来宾向宿主装载模块。即使全部通过，还要在获准的隔离环境中验证[实际规则、策略路由](https://github.com/vernesong/OpenClash/blob/v0.48.002/luci-app-openclash/root/etc/init.d/openclash#L1532-L1555)和端到端流量。

### 网桥可见不代表能转发

`bridges` 保留已核实的桥名，即使桥的本地接口暂时未启用。每条 `bridgeLinks` 包含 `bridge`、`operState`、`carrier`、`status`，读到有效值时还包含 `mtu`。只读取同名 netdev 的 sysfs 信息，每项最多 32 字节；采样前后再次核对接口索引。每次最多检查 256 个不同的候选桥名，超限时不返回部分清单。

| `status` | 判断依据 | 下一步 |
| --- | --- | --- |
| `up` | 本地接口运行状态为 up、载波为 on，采样时接口索引一致 | 仍须核对物理上联、VLAN 及实际转发 |
| `down` | 载波为 off，或接口报告 down、lowerlayerdown、notpresent | 保持来宾断网，不自动换到其他网口 |
| `unknown` | 无法读取、索引变化、接口状态未确定，或只有一项正向证据 | 核对当前网络命名空间、权限和桥状态，不推断硬件损坏 |

## 网络计划与禁止项

`Preview(ctx, bridge)` 再次核实选中的现有桥。`PreviewNetwork(ctx, bridge, guest.Network)` 还会验证候选网络参数并返回 `network`。返回值是**描述性方案**，不是 shell 命令、LXC 配置或已生效的安全策略。`isolated`、`unprivileged` 指目标，不是对运行实例的认证。

### 如何读候选地址检查

1. `network.link` 在上述采样基础上交叉核对本机接口名、索引和管理启用状态。`mac` 是这次的候选值，并未预留。完成地址与邻居检查后再次读取同一网桥的索引、运行状态、载波和 MTU。两次采样不一致时链路降为 `unknown`，方案为 `blocked`，即使索引未变也必须重新检查。同索引时保留已发现的冲突；接口更换时不沿用原 ARP 证据。两次快照不能排除间歇性变化，也不是链路锁定。
2. `hostIP`、`hostMAC` 在当前网络命名空间的**所有本机接口**中比对；即使其他接口暂未启用，也不应复用其地址。静态模式的 `hostGateway` 用同一份地址清单检查上游网关是否指向本机。此方案要求主路由独立于飞牛，若命中则保持断网；同一网段本身不构成冲突。DHCP 客户端不申请租约，`hostIP`、`hostGateway`、`arpIP` 均为 `not_applicable`。`arpIP`、`arpMAC` 只核对 `/proc/net/arp` 中**设备名与所选桥完全一致**的已完成以太网记录。不会把其他桥或 VLAN 子接口的记录算在该桥上。未完成的同 IP 记录是 `unknown`，不是已证实冲突。
3. `conflict` 代表本机匹配或缓存命中，缓存可能已过期。`not_seen` 仅表示本次未匹配。`unknown` 代表读取、解析、容量或接口一致性不足。只要发现冲突、缺少必要证据或链路未确认启用，`verdict` 均为 `blocked`；否则为 `review`，**仍须人工复核**，与 `ready` 相互独立。
4. Go 标准库先返回本机快照，应用最多逐项比较 4096 个接口、8192 个本机地址。ARP 文件上限 1 MiB，最多比较 8192 行，每行最多 512 字节。超限不作无冲突判断。API 不输出宿主地址清单、邻居清单、其他设备名称或原始系统错误。

本模块不发送 ARP、ICMP、DNS 或 DHCP 探测，不检查交换机转发表、上游 DHCP 池、离线设备、其他命名空间或未出现在该桥缓存的主机。接桥前须重新核实 IP 和 MAC、租约及地址保留项。迁移时，先让源端断网再让目标端试接；`rollback` 给出人工回退步骤，**不是自动撤回机制**。

### 权限和回退原则

- 原生 LXC 仅从本地从属 ID 文件选择当前账户至少 65536 个连续 UID、GID 的候选段，起点不低于 65536；发现与其他本地账户重叠时不建议该段。不预留、不输出别人的范围。需另行复核现有容器、外部身份源、映射工具、`lxc-user-nic` 与 `lxc-usernet` 的账户、桥名和配额。Incus 由守护进程隔离分配，不直接套用原生 LXC 的候选段。
- 首启只应有回环接口或未接桥的 veth。LXC 的 `empty` 不是 `none`，后者共享宿主网络；拒绝继承宿主网络命名空间、`lxc.namespace.share.net`、`lxc.namespace.keep` 保留网络以及向宿主写入路由的 veth router 模式。Incus 需复核合并配置和继承的设备，而非只看实例的局部配置。
- 不通过 `security.privileged`、`security.nesting`、`raw.lxc`、放宽 AppArmor/seccomp、允许全部设备或绑定宿主目录绕过问题。保留现有 `security.protection.delete`、`security.protection.start`、`security.protection.shift` 等保护，遇到阻断先查明原因。**不得将 Incus 管理套接字、宿主根目录或管理密钥交给来宾**；不要为了自检授予面板账户 incus-admin、放宽 socket 权限或开启远端 API。此模块不读取或重写实例保护配置。
- 管理员应在隔离环境验证来宾关闭 DHCP 服务及 IPv6 RA、确认 MAC/IP 无冲突，再考虑接桥。真实接桥会改变 OVS 端口成员，不是“完全不动网络”。应先验证一台测试终端，并准备只撤回本应用来宾端口的方案。自检不执行这些动作。

## 上游依据

- [LXC 网络和命名空间](https://linuxcontainers.org/lxc/manpages/man5/lxc.container.conf.5.html)、[非特权网络授权](https://linuxcontainers.org/lxc/manpages/man5/lxc-usernet.5.html)、[LXC stable-5.0 的 OVS 接入逻辑](https://github.com/lxc/lxc/blob/stable-5.0/src/lxc/network.c#L2563-L2647)。
- [Incus 安全边界](https://linuxcontainers.org/incus/docs/main/explanation/security/)、[实例选项与保护开关](https://linuxcontainers.org/incus/docs/main/reference/instance_options/)、[本地 REST API](https://linuxcontainers.org/incus/docs/main/rest-api/)、[用户映射](https://linuxcontainers.org/incus/docs/main/userns-idmap/)、[上游桥接实现](https://github.com/lxc/incus/blob/main/internal/server/device/nic_bridged.go#L981-L1004)。
- [Linux cgroup v2](https://docs.kernel.org/admin-guide/cgroup-v2.html)、[透明代理](https://docs.kernel.org/networking/tproxy.html)、[TUN/TAP](https://docs.kernel.org/networking/tuntap.html)、[OVS 参数手册](https://www.openvswitch.org/support/dist-docs/ovs-vsctl.8.html)。
- [Linux 网络接口运行状态](https://docs.kernel.org/networking/operstates.html)、[sysfs 网络接口字段](https://www.kernel.org/doc/Documentation/ABI/testing/sysfs-class-net)、[网络命名空间与 ARP 表格式](https://man7.org/linux/man-pages/man5/proc_pid_net.5.html)、[内核 ATF_COM 定义](https://github.com/torvalds/linux/blob/master/include/uapi/linux/if_arp.h)、[Go 本机地址枚举](https://pkg.go.dev/net#InterfaceAddrs)。

## 验证与尚未覆盖项

在仓库根目录执行：

```sh
go vet ./internal/lxcprobe
go test -race -count=1 ./internal/lxcprobe
CGO_ENABLED=0 go test -count=1 ./internal/lxcprobe
```

这些测试使用模拟文件系统、OVS、Incus、本机接口和 ARP 数据，覆盖同名桥更换、缓存过期风险、跨接口冲突、DHCP、超限、取消和返回数据脱敏。`TestReadOnlyBridgeQuery` 在启动进程前替换执行器，核对完整参数、空结果、可见桥、参数不支持和权限不足；它不验证真实 OVSDB 的行为，也不代表 fnOS OVS 已通过实测。仅在管理员授权的隔离测试虚拟机中，才可额外使用 `LXC_PROBE_READONLY=1 go test -count=1 -run TestOptInReadOnlyHostReport -v ./internal/lxcprobe` 获取当前环境的只读报告。测试运行通过不等于 `ready=true`。

[第一轮 OVSDB 实测](../../docs/offline-ovsdb.zh-CN.md)中，四组查询均未改写数据库；没有同名网络接口时，LXC 不会把桥记录当成可选网桥。[第二轮](../../docs/offline-ovsdb.zh-CN.md#第二轮真实内核接口与冲突预览)在 Debian 隔离环境加入同名的真实 OVS 内部端口，分别识别出本机 IPv4 和 MAC 冲突。链路关闭时，即使没有发现匹配也不会放行。两轮均未验证飞牛接桥或流量转发。

开发云环境（Linux 6.18.64 / amd64）未就绪：命名空间可见，VETH 和 NF_TABLES 内置，NFT_TPROXY 与 NFT_SOCKET 在运行内核中明确禁用。标准目录看不到 LXC、Incus、ovs-vsctl，未发现 TUN 节点，无法核实 cgroup v2。没有连接实际 Incus 守护进程、运行实际 OVS 命令、启动来宾或测试流量。这不是飞牛真机结果，不能外推到用户设备。
