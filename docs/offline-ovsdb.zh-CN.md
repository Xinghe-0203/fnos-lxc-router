# OVSDB 离线实测：列桥会不会改数据库？

**四组查询前后，数据库均未变化。** 2026-12-14（UTC+8），在无网卡的 Debian 13.8 amd64 虚拟机内，验证了源码 [b127ecb](https://github.com/Xinghe-0203/fnos-lxc-router/commit/b127ecbd853da6466fce6d0e5dfc0458a68e7f9a) 的 [LXC 探测](../internal/lxcprobe/README.md)与 [KVM 列桥](../internal/runtimevm/README.md)。这是**真实 OVSDB、合成桥记录**，不是飞牛网桥实测。修订晚于 [0.1.7 调试包](validation.zh-CN.md#017-更新后复测)，不能用来解释该包的 503。

## 观察结果

查询固定为 `ovs-vsctl --timeout=4 --dry-run --no-wait --real list-br`。行数按 `Open_vSwitch / Bridge / Port / Interface` 排列。

| 场景 | 查询前 → 查询后 | 实际结果 |
| --- | --- | --- |
| 库中没有初始化记录 | 0/0/0/0 → 0/0/0/0 | 正常返回空列表，未补建首行 |
| 已初始化，没有桥 | 1/0/0/0 → 1/0/0/0 | 正常返回空列表，配置计数器仍为 0 |
| 一条桥记录与一个 VLAN 假桥 | 1/1/2/2 → 1/1/2/2 | 原始查询和 KVM 列表仅有 `fnlab0`，不含 `fnv07`；LXC 未找到同名网络接口，保留空列表 |
| 另一个无权访问的账户 | 1/1/2/2 → 1/1/2/2 | 本地套接字返回 `EACCES`，两条查询路径均报错，不把失败当成空列表 |

每组前后比对了所选字段、数据库文件 SHA-256、inode、大小、修改时间和状态变更时间。组间由测试程序在同一个可写的 Unix 端点成功写入初始化记录和测试数据，排除了“服务端只读，所以没写入”的解释。对照查询能同时列出两个名字，单独查假桥则只有 `fnv07`。四组 LXC 预检均为 `ovs=unknown`、`ready=false`，均拒绝无可核实接口的网络计划。

## 验证边界

- 用 Debian 签名索引核对实际包大小和 SHA-256，选用 [openvswitch-common](https://packages.debian.org/trixie/openvswitch-common) 和 [openvswitch-switch](https://packages.debian.org/trixie/openvswitch-switch) 的 `3.5.0-1+b1`，OVS 3.5.0、数据库结构 8.8.0。只将必要文件放进实验私有目录，没有执行软件包安装脚本。测试入口直接调用项目代码，不经 Web 或 FPK。
- 前几次准备分别停在串口换行解析、缺少 DNS 配置文件和缺少私有临时目录。复测保留原有 DNS 缺失状态，仅在实验目录提供账户专用临时空间。服务和探测均无额外组、无有效能力，使用私有 Unix 套接字并核验可连接的对端身份。
- 六次检查均只有 `lo`，未见 TCP/UDP 记录及 OVS 或 Linux 桥模块。路由与 DNS 状态摘要不变，数据库与虚拟机正常关闭，离线磁盘检查通过。**没有启动 `ovs-vswitchd`**，未验证真实网桥接口、链路、地址冲突、接桥回滚或流量转发。后续要求见[网络验收](network-and-acceptance.zh-CN.md)。

## 第二轮：真实内核接口与冲突预览

**能列出桥，不等于可以接入。** 2026-12-14（UTC+8），用另一份无网卡 Debian 13.8 测试盘核对 [LXC 探测代码（673fc0e）](https://github.com/Xinghe-0203/fnos-lxc-router/tree/673fc0e83fc3b1be914fbb09095970919a92c36a/internal/lxcprobe)。实验程序在独立网络命名空间内准备了一条合成 OVSDB 桥记录和一个同名的真实 [Linux OVS 内部端口](https://github.com/gregkh/linux/blob/v6.12.117/net/openvswitch/datapath.c#L1748-L1756) `fnlab0`。只有本地端口 0，未启用链路、未接上联。实验地址是 `10.77.88.9/32`；候选地址仅传给预览函数。

| 预览输入或条件 | 本机 IPv4 / MAC | 结果 |
| --- | --- | --- |
| `.2` 与不同的本地单播 MAC | `not_seen` / `not_seen` | 链路 `down`，仍为 `blocked` |
| `.9` 与不同 MAC | `conflict` / `not_seen` | 识别出本机地址冲突，`blocked` |
| `.2` 与端口相同的 MAC | `not_seen` / `conflict` | 识别出本机 MAC 冲突，`blocked` |
| 另一账户可见接口、无权访问数据库 | 不生成比对结果 | 套接字返回 `EACCES`，列桥报错，`ovs=unknown`，拒绝预览 |

前三组均只列出 `fnlab0`，`ovs=available`、`carrier=unknown`，两项 ARP 均为 `not_seen`。这只说明空缓存里没有匹配项，**不能据此判断局域网地址空闲**。四组均为 `ready=false`，实验中没有 LXC 后端。

- **权限与来源**：Debian 签名索引对应的内核 `6.12.117+deb13-amd64`、OVS 3.5.0。实验程序负责准备和移除测试接口；项目探测进程无额外组或有效能力。首次预检发现系统原有 `x_tables` 和 `ip_tables`，在加载 OVS 前停止。复测未卸载两者，分别读取两个命名空间的[已注册表名](https://github.com/gregkh/linux/blob/v6.12.117/net/netfilter/x_tables.c#L1498-L1534)，均为零字节，未见其他防火墙表模块。
- **只读对照**：7 次检查前后，数据库字段、文件 SHA-256 和元数据不变。无能力账户用内核 GET/DUMP 独立核对，流表项、查找命中、未命中、丢失、收发计数均为 0。仅内部口处于混杂模式；唯一新增路由是内核自动生成的本地地址路由。
- **收尾**：核实名称、接口索引和 MAC 后只移除本轮测试对象，专用命名空间恢复为仅 `lo`、零路由。外层仍只有 `lo`，路由、策略规则、DNS 与租约摘要不变，IPv4/IPv6 转发均关闭，未见 TCP/UDP 记录。正常关机后磁盘检查通过。未启动 `ovs-vswitchd`，未验证飞牛 OVS、LXC 接桥与回滚、OpenClash 或实际转发。
