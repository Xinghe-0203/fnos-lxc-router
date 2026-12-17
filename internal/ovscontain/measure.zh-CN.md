# 守卫如何核对实际网卡

[本机测量](measure_linux.go)是只读证据源，不是接网按钮。读一次状态不能证明没人改过网络，也不能证明管理端可达。它只支持专用隔离环境，不能在家庭桥或管理网卡上试用。

## 本机核对的范围

- **对象身份。** 守卫须在本轮开始前从受信环境取得原始描述符，不能在收到请求后按名称重新打开、接受面板传入的物件或借用原生所有者的接收队列。固定宿主和来宾网络命名空间、来宾 init 的 procfs 目录与启动时刻、两端的 sysfs 目录、原有桥口、物理上联、`ovs-system`、独立管理口以及只读解析器文件。来宾必须是该 PID 命名空间的 1 号进程，启用 `NoNewPrivs`，只见 `lo` 和 `eth0`。
- **链路。** [只读协议](measure_route_linux.go)要求两个已经绑定的独占 `NETLINK_ROUTE` 原始套接字，分别位于原宿主、原来宾网络命名空间。先用两个对端的原始 namespace FD 查已有映射，双向成功后才查网卡。零是合法 NSID，未分配不通过。两边同时核对设备类型、名称、MAC、MTU、ifindex、反向 iflink、命名空间对应关系和链路状态。上联和已接入的宿主 veth 还要核对 Linux master 的真实目录身份、索引与类型，而非只看 OVS 数据库中的网桥名。无地址演练不允许来宾网卡有任何 IPv4/IPv6 地址。
- **管理基线。** 独立管理口和上联必须是不同的非虚拟网卡；要求管理口处于运行状态。宿主的普通地址和路由仅允许回环与管理口，须有管理 IPv4 和相应出口。核对 IPv4、IPv6 地址、全部路由表和策略路由规则的原始有序内容。拒绝多路径、间接 nexthop、封装路径、不完整或受过滤的应答。固定本地 ext、XFS 或 btrfs 上受保护、无符号链接的 `/etc/resolv.conf` 身份、ctime 和全部字节。动态路由、地址寿命变化、解析器软链接或未知网络配置都会造成拒绝，不回退到比较默认网关。
- **可见旁路。** 只接受内核明确报告无 XDP 的目标链路；核对两边 qdisc（含隐藏队列），拒绝 ingress、clsact、共享块、硬件卸载标记和未识别的队列类型。这不能排除其他命名空间、TCX、硬件交换、特权进程或其他设备接管流量。
- **时序。** 每次取证连续完成两遍核查，并与事先批准的基线逐项比较。基线不包含尚未创建的 veth。来宾和新网卡身份、套接字、网络空间等在本轮单独绑定，不由第一次读取自动批准。任何读回失败都不产生成功凭据。

| 观察阶段 | 宿主 veth | 来宾 eth0 |
| --- | --- | --- |
| 接入前 | 关闭，无 master | 关闭，无地址 |
| 阻断接入 | 关闭，master 为原 `ovs-system` | 关闭，无地址 |
| 撤回后 | 关闭，无 master | 关闭，无地址 |
| 独立单客户端测试 | 开启，master 为原 `ovs-system` | 开启，核准的唯一私有静态 IPv4 与 /24 至 /29 前缀 |

最后一行只供另一轮授权独立检查，不能从前三步切换过去。两端状态、同名设备、当前 OVSDB 记录、`fail_mode`、空上联都不是连续隔离或转发验证。

## 上游依据与离线复核

[Linux v6.18.18 的 OVS 接收设备](https://github.com/gregkh/linux/blob/v6.18.18/net/openvswitch/vport-netdev.c#L71-L109)使用数据通道内部设备作为 master；[内部设备类型](https://github.com/gregkh/linux/blob/v6.18.18/net/openvswitch/vport-internal_dev.c#L85-L103)为 `openvswitch`。[rtnetlink](https://github.com/gregkh/linux/blob/v6.18.18/net/core/rtnetlink.c#L1753-L1772)可能在报告跨命名空间链路时分配缺失的映射；须先查询[既有 NSID](https://github.com/gregkh/linux/blob/v6.18.18/net/core/net_namespace.c#L931-L995)。内核[用户态 flags 投影](https://github.com/gregkh/linux/blob/v6.18.18/net/core/dev.c#L9010-L9037)与 sysfs 原始标志不同，须另查混杂计数。

`go test -race -shuffle=on -count=10 -vet=all -run '^TestMeasurement' ./internal/ovscontain` 使用合成的 Linux 消息、临时目录和离线数据，不建立网络连接。没有核对飞牛实际内核、驱动、设备或管理网络，不是生产环境验收。
