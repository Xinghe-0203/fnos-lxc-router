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
