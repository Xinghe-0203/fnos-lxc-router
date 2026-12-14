# 原生 LXC 与 OVS 的接入前复核

**本次代码没有接网能力。** [PreflightActivation](activation_linux.go) 是面向独立本机管理程序的只读检查，不是启用开关。没有增加 FPK、HTTP、CLI、后台入口或授权，也不创建接口、改配置、发探测包、写 OVSDB、改宿主路由或防火墙。

## 为什么没有直接启用网卡

- [本机控制器的固定配置](../lxclocal/lxc_linux.go)只有 `empty`；[进程核验](../lxclocal/host_linux.go)要求来宾网络空间只有回环接口。[停机租约](../lxclocal/client_linux.go)只允许同步读取，退出时复核身份、停机状态和根目录。改原文件、提供另一份配置、在回调内开机或给运行实例临时插卡，都不能保持这些约束。上游 [lxc-device](https://linuxcontainers.org/lxc/manpages/man1/lxc-device.1.html) 能移动接口，不会替本项目完成身份变更或 OVS 回滚。
- 对照 LXC [v6.0.4](https://github.com/lxc/lxc/blob/v6.0.4/src/lxc/network.c#L681-L713)、[v6.0.6](https://github.com/lxc/lxc/blob/v6.0.6/src/lxc/network.c#L681-L713) 和 [v7.0.0](https://github.com/lxc/lxc/blob/v7.0.0/src/lxc/network.c#L681-L713) 的网络实现：先接桥，随后单独设置 VLAN，再拉起宿主 veth。以 v7.0.0 为例，[创建和删除端口](https://github.com/lxc/lxc/blob/v7.0.0/src/lxc/network.c#L2864-L2912)使用桥名与接口名，[设置 VLAN](https://github.com/lxc/lxc/blob/v7.0.0/src/lxc/network.c#L493-L538)是另一项操作。VLAN 设置失败有清理尝试，**这里没有证明出现了流量泄漏**；缺少的是本项目需要的原子提交、按精确归属撤回及异常中断后的独立证据。
- [OVS 的配置示例](https://docs.openvswitch.org/en/stable/faq/configuration/)区分默认 trunk 与带标签的 access 口；[ovs-vsctl](https://manpages.debian.org/trixie/openvswitch-switch/ovs-vsctl.8.en.html) 能把同一次调用内的操作合为一个数据库事务。单个 OVSDB 事务不涵盖 LXC 生命周期、内核链路、管理通道和断电恢复。

## 如何判读

只有已批准存档的 [Staged 回执](README.md) 和由本机管理员**另行核实**的 `AccessPin` 同时存在，才适用此检查。不要从面板或上传内容生成这个输入，不要把原始拓扑发给应用用户。

- v1 档案绑定桥名、桥 UUID、成员 Port UUID 集合、本地 Interface UUID 和 ifindex、MTU、实例身份、停机修订、UCI 及计划 VLAN。它没有保留上联接口历史、实际 VLAN 或 MAC；这些值不能从旧摘要还原，必须另行核实。本次检查不能倒推建档时未采集的值。
- 仅接受专用双端口实验桥：一个本地 internal 口和一个物理 system 上联，端口名与唯一成员名相同。两者必须明确为 access，标签不同；上联标签等于档案选定值。本地 [OpenFlow 端口](https://github.com/openvswitch/ovs/blob/v3.5.0/include/openflow/openflow-1.0.h#L28-L40) 为 65534。其他成员、bond、trunk、隧道、镜像、控制器接管、未知行或权限不足均拒绝。**不要为满足检查改造现有桥、管理 VLAN 或权限。**
- 专用实验桥的 `Bridge.auto_attach` 必须明确为空。[Auto Attach](https://github.com/openvswitch/ovs/blob/v3.5.0/vswitchd/vswitch.xml#L7159-L7192) 可配置 VLAN 与外部服务的映射。已有配置、字段缺失或无法读取都视为证据不足，不降级查询，也不要为通过预检而删除已有配置。该字段为空不证明链路隔离。
- 先持网卡记录锁，再取得控制器的停机租约。核对档案、实例身份及精确偶数修订（至少 4）、来宾 LAN/DHCP 文件和原有的只读选桥与冲突检查。两次测量要一致；租约结束后还要复核本机记录。任何一步不符不返回观察摘要。
- [只读事务](activation_ovs_linux.go)遵循 [RFC 7047 §4.1.3](https://www.rfc-editor.org/rfc/rfc7047#section-4.1.3) 和 [§5.2.2](https://www.rfc-editor.org/rfc/rfc7047#section-5.2.2)。每轮固定六个 UUID 限定的 `select`，核对 [Open_vSwitch、Bridge、Port、Interface](https://github.com/openvswitch/ovs/blob/v3.5.0/vswitchd/vswitch.ovsschema) 的引用、行版本、配置计数、精确成员、标签、MAC、MTU、ifindex、OpenFlow 端口及链路状态。回复限制 32 KiB，拒绝重复键、额外行、异步消息或混淆类型。
- [本机读取](activation_transport_linux.go)只向受保护的 `/run/openvswitch/db.sock` 发起上述只读请求，检查本机对端凭据，单次最多 4 秒，不接受参数指定的端点。独立读取内核 sysfs 的接口身份与状态。整个检查上限 90 秒。若事件、统计更新或守护进程重启造成行版本变化，宁可拒绝，不放宽核对。
- 即使完全匹配，仍返回 **`ErrActivationDisabled`** 和仅供本机诊断的摘要与阻断原因。其他错误表示证据不足或发生变化，返回空结果。任何结果都不表示授权、隔离已证明、地址可用、转发成功或端口已接入。两次快照不能替代连续性保证。

## 已实现的离线事务编码

[包内事务编解码器](activation_transaction_linux.go)没有发送入口。它针对已核实的专用双端口桥，按 [RFC 7047 §5.2](https://www.rfc-editor.org/rfc/rfc7047#section-5.2) 生成单次事务，使用 `wait` 的零超时比较六行版本、配置计数与原有拓扑。只在没有同名、归属或接口冲突时，才可在同一事务内插入带本轮标记的 Interface 与 access Port、变更目标桥成员及递增 `next_cfg`。回执必须逐项吻合，不能有额外的提交错误；否则保持待核实，不重试。

撤回针对**已经提交且另行核实的拓扑**。需要新读回的八行版本、原始插入结果中两个 UUID、同一实例和尝试的归属摘要、精确桥成员，且 `cur_cfg = next_cfg = 接入前计数 + 1`。还要匹配宿主侧 ifindex、MAC、MTU 的数据库投影，并排除额外引用和会被隐式删除的 Mirror 弱引用。仅按 UUID 撤回，不能按名称认领。若部分接入、链路属性缺失、计数未追上、原始回执丢失或配置漂移，可能无法生成或执行撤回事务，须保持隔离并核查；**不是失联自动回滚**。摘要不是签名，数据库投影也不能替代内核接口和命名空间核验。

[可复跑的 OVS 内存引擎测试](../../tests/ovs-memory/README.md)用合成行验证事务语义，不代表本机只读传输已获写入能力。

## 接入意图的离线持久化

[待核查记录](activation_pending_linux.go)只在隔离测试中写入。它复用[私有目录存储](store_linux.go)，将精确的已暂存档案、回执、接入前拓扑和行版本、本次尝试、宿主接口预期值及接入请求的 SHA-256 绑定到一份 `.activation-pending`。文件与普通档案的 `.pending` 分离，独占创建、0600、最多 8 KiB。写入后同步文件和目录，保持原文件打开，重新核对目录、档案、记录内容、生成的请求和文件身份。只有全部通过才表示**这次待定记录已写妥**，不表示接入获准、已发送或成功。

只要这份标记存在，整个网卡档案目录都不再允许普通操作。重新打开时，记录、档案和目录一致也只返回 `ErrPending`；包内诊断可同时得到记录指纹。记录截断、内容不符、归属不明或同时出现其他未决写入时，不给指纹。写入后取消或结果不确定时，保留现场，不能按文件名认领端口、重试、清理标记或自行宣布回滚。指纹不是签名，也不能证明存储设备在断电后保留了数据。

[回归测试](activation_pending_linux_test.go)覆盖重新打开、写后取消、同内容文件替换、并存的档案写入、异常文件与档案漂移。没有任何运行时调用者会创建这份记录；它不包含 OVSDB 插入回执或管理通道撤回结果，也不能替代控制器的停机租约和独立恢复措施。

## 真正接入仍缺什么

必须由原生控制器新增独立、明确授权、可持久复核的联网状态转换。保持现有无网配置和检查不变；新流程需在同一独占事务边界内核对精确档案、来源实例、停机修订、目标成员和独立管理通道，先落盘待定记录并准备不依赖面板、能限时生效的撤回措施。不能把这里返回的摘要当成执行票据。

在链路保持隔离时，通过受支持的机制绑定唯一 veth 对及实例身份。在**同一项有前置条件的 OVSDB 事务**内核验原有桥与成员，提交单个 access VLAN、端口、接口及归属标记，或者使用有等效保证的受支持上游接口。不能仅凭名称判断归属。复核新增行 UUID、控制器身份、来宾网络命名空间、内核接口、VLAN 与原拓扑，独立验证管理通道和失联撤回。失败只允许处置本次已核实的对象，无法核实时保持隔离与待核查状态。当前没有该写入路径。

## 离线测试

`go test -race -shuffle=on -count=5 ./internal/lxcnic`。使用临时档案、模拟停机锁、合成 OVSDB 字节流和模拟 sysfs 文件。包含错误 VLAN、端口复用、成员漂移、UCI 变化、取消、租约事后检查失败及拒绝泄露原始错误。没有连接真实套接字、网桥或来宾，未证明目标 fnOS 的版本、权限或运行期网络行为。
