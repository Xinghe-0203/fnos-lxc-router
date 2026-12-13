# LXC / Incus 宿主检查与接桥预览

这个模块回答两个问题：**当前进程看得见哪些必要能力？指定的 OVS 桥能否进入人工复核？** 它不安装软件、不加载模块、不启动容器、不打开 TUN，也不改路由、DNS、防火墙或网桥。检查通过不等于 iStoreOS 已经启动，更不证明 OpenClash 能正确转发。

## 读懂检查结果

`Preflight(ctx)` 返回 `arch`（管理程序的 Go 架构）、`kernel`、`backend`、`ready`、`checks` 与 `bridges`。所有信息只代表当前挂载、网络命名空间和权限下的观察结果，不是对整台宿主机的全局鉴定。

| 值 | 含义 | 如何处理 |
| --- | --- | --- |
| `available` | 有正向证据，具体范围见 `detail` | 继续核对权限、资源和版本 |
| `missing` | 当前环境有明确缺项，例如标准路径没有客户端，或运行内核明确禁用该特性 | 先核实实际安装路径或内核版本，不自动修复 |
| `unknown` | 被权限、缺少证据、操作取消或探测策略限制 | 不视为成功，也不直接判定宿主不支持 |
| `optional: true` | 备选后端的检查 | 不阻断已核实后端的汇总结果 |

`backend` 优先选 `incus`，其次是 `lxc`；空字符串表示没有满足已定义证据门槛的后端。两者共用的检查不会因切换后端而跳过。`ready` 以同时包含 TUN 和 nftables TPROXY 的保守目标汇总，并不表示所有使用模式都需要两者。它**不是执行授权**。即便是 `true`，也不代表已核实从属 ID 空闲、cgroup 委派、镜像兼容、访问控制策略或网络运行状态。

### 后端与权限边界

1. **Incus**：先检测标准目录下的 `incus` 客户端。未发现时不碰高权限套接字，API 一项记为未核实。只访问 `/var/lib/incus/unix.socket`，拒绝末端符号链接、非 root 所有或其他用户可写的套接字；建立连接后再用 Linux `SO_PEERCRED` 核对对端 UID 为 0。只向本机发送 `GET /1.0`，要求 HTTP 200、同步响应、`auth=trusted` 且 `environment.server=incus`。超时 3 秒，响应头 32 KiB、正文 1 MiB 上限。拒绝压缩和重定向，不访问用户套接字、不读取远端配置、不转发原始响应。只读连接仍可能触发系统的套接字激活。UID 和接口字段不是软件签名验证；定制安装、用户命名空间或非常规套接字可能无法核实。
2. **原生 LXC**：在系统目录检查 `lxc-start`、`lxc-stop`、`lxc-info`、`lxc-attach` 的文件类型与可执行位，不启动它们。这不足以确认版本、所有动态链接库、执行权限或可用的安全策略。
3. **共享内核**：检查用户与网络命名空间可见性，若相应的 `max_*_namespaces` 为 0 则标记缺项；非零也不保证还有剩余配额。检查 cgroup v2 的 memory 控制器和 TUN 设备号 10:200。对 veth、nf_tables、nft_tproxy、nft_socket，接受运行内核明确内置、`/proc/modules` 显示 Live 或 sysfs 的 `initstate=live`。仅有模块目录、`CONFIG_*=m`、磁盘配置或 modules.builtin 不能证明已启用。内核完全禁用的功能不能通过容器内的安装包补齐。
4. **现有 OVS**：`Bridges(ctx)` 的唯一外部命令是 `ovs-vsctl --timeout=4 --real list-br`。只接受标准系统路径、root 所有、路径和文件均不可由组或其他用户写入的普通程序，拒绝 setuid/setgid。命令总时限 5 秒，退出后等待管道回收最多 500 毫秒，输出限 64 KiB。筛除 VLAN 假桥、回环、不合规名称、当前不可见的网卡和普通 Linux 网桥。严格筛选可能隐藏定制安装或自定义路径中的合法桥，不会自动改用其他设备。

## 网络计划与禁止项

`Preview(ctx, bridge)` 再次核实选中的现有桥。返回值是**描述性方案**，不是 shell 命令、LXC 配置或已生效的安全策略。`isolated`、`unprivileged` 指目标，不是对运行实例的认证。

- 原生 LXC 仅从本地从属 ID 文件选择当前账户至少 65536 个连续 UID、GID 的候选段，起点不低于 65536；发现与其他本地账户重叠时不建议该段。不预留、不输出别人的范围。需另行复核现有容器、外部身份源、映射工具、`lxc-user-nic` 与 `lxc-usernet` 的账户、桥名和配额。Incus 由守护进程隔离分配，不直接套用原生 LXC 的候选段。
- 首启只应有回环接口或未接桥的 veth。LXC 的 `empty` 不是 `none`，后者共享宿主网络；拒绝继承宿主网络命名空间、`lxc.namespace.share.net`、`lxc.namespace.keep` 保留网络以及向宿主写入路由的 veth router 模式。Incus 需复核合并配置和继承的设备，而非只看实例的局部配置。
- 不通过 `security.privileged`、`security.nesting`、`raw.lxc`、放宽 AppArmor/seccomp、允许全部设备或绑定宿主目录绕过问题。保留现有 `security.protection.delete`、`security.protection.start`、`security.protection.shift` 等保护，遇到阻断先查明原因。**不得将 Incus 管理套接字、宿主根目录或管理密钥交给来宾**；不要为了自检授予面板账户 incus-admin、放宽 socket 权限或开启远端 API。此模块不读取或重写实例保护配置。
- 管理员应在隔离环境验证来宾关闭 DHCP 服务及 IPv6 RA、确认 MAC/IP 无冲突，再考虑接桥。真实接桥会改变 OVS 端口成员，不是“完全不动网络”。应先验证一台测试终端，并准备只撤回本应用来宾端口的方案。自检不执行这些动作。

## 上游依据

- [LXC 网络和命名空间](https://linuxcontainers.org/lxc/manpages/man5/lxc.container.conf.5.html)、[非特权网络授权](https://linuxcontainers.org/lxc/manpages/man5/lxc-usernet.5.html)、[LXC stable-5.0 的 OVS 接入逻辑](https://github.com/lxc/lxc/blob/stable-5.0/src/lxc/network.c#L2563-L2647)。
- [Incus 安全边界](https://linuxcontainers.org/incus/docs/main/explanation/security/)、[实例选项与保护开关](https://linuxcontainers.org/incus/docs/main/reference/instance_options/)、[本地 REST API](https://linuxcontainers.org/incus/docs/main/rest-api/)、[用户映射](https://linuxcontainers.org/incus/docs/main/userns-idmap/)、[上游桥接实现](https://github.com/lxc/incus/blob/main/internal/server/device/nic_bridged.go#L981-L1004)。
- [Linux cgroup v2](https://docs.kernel.org/admin-guide/cgroup-v2.html)、[透明代理](https://docs.kernel.org/networking/tproxy.html)、[TUN/TAP](https://docs.kernel.org/networking/tuntap.html)、[OVS 参数手册](https://www.openvswitch.org/support/dist-docs/ovs-vsctl.8.html)。

## 验证与尚未覆盖项

在仓库根目录执行：

```sh
go vet ./internal/lxcprobe
go test -race -count=1 ./internal/lxcprobe
CGO_ENABLED=0 go test -count=1 ./internal/lxcprobe
```

这些测试使用模拟文件系统、OVS 和 Incus 应答。经管理员授权后，额外使用 `LXC_PROBE_READONLY=1 go test -count=1 -run TestOptInReadOnlyHostReport -v ./internal/lxcprobe` 获取当前环境的只读报告。测试运行通过不等于 `ready=true`。

开发云环境（Linux 6.18.64 / amd64）未就绪：命名空间可见，VETH 和 NF_TABLES 内置，NFT_TPROXY 与 NFT_SOCKET 在运行内核中明确禁用。标准目录看不到 LXC、Incus、ovs-vsctl，未发现 TUN 节点，无法核实 cgroup v2。没有连接实际 Incus 守护进程、运行实际 OVS 命令、启动来宾或测试流量。这不是飞牛真机结果，不能外推到用户设备。
