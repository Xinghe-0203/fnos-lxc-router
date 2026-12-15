# OVS 旁路由：离线交叉核对

`verify-ovs` 只查找记录间的矛盾。它不接桥、不发包、不取得权限、不打开监督目录、不清理待核查标记。**没有真实采集器或经验证的转发结果。** 当前[隔离接入与撤回](../../internal/lxcnic/activation.zh-CN.md)要求禁止转发，不能拿这次演练硬凑一份可用旁路由的证明。不要为得到输入去改动宿主、启用来宾网卡、重开测试机或补造日志。

## 复核已经独立取得的副本

仅供另行获准的隔离实验。监督人员须先在私下核验每个采集者的身份、独立性、完整性、时间与来源。计划在试接前固定，最终审计摘要由独立监督方保管，不能从待验文件倒算后自证。不要把原始记录、拓扑、进程号、MAC、实例 ID 或网络地址提交至仓库、工单或面板。使用普通账户，在受保护目录中操作私有副本：

```sh
router-lxc-acceptance verify-ovs "$LAUNCH" "$MANAGER" "$ROOTFS" "$PLAN" "$AUDIT" < "$PRIVATE_COPY"
```

五个参数为互异、非全零、64 位小写十六进制 SHA-256。前三个沿用[断网验收的定义](../../docs/fnos-lxc-acceptance.zh-CN.md)。后两个是第 10、11 行各自**含末尾 LF**的原始字节摘要。输入严格为 11 行，不接受空行、改序、重复键、非规范编码或尾随数据。字段顺序以[类型定义](ovs_linux.go)及 Go 的 `encoding/json.Marshal` 为准。不要自行填充缺失观察。

1. 前九行：完整的同轮 `fnos-lxc-lab/v2` 断网启停原件。原来的 `verify` 仍只接受九行。
2. 第十行：最多 2,048 字节的 `ovsPlan`。仅接受 `Schema=fnos-lxc-ovs-witness/v2`、`Source=isolated-vm-witness`；标识本身**不能证明来源**。`NoNICSHA256` 覆盖前九行原始字节，`StagedSHA256` 为停机修订 4 的原网卡审批回执摘要。用原 UID/GID 基址、归档中的实例 ID 与身份重新核对同一断网主体。`HostSHA256` 为事前 `hostSample` 规范 JSON（不含 LF）的摘要，应含全部非回环 IPv4、默认网关、有效上游 DNS、完整路由与解析器配置摘要。`DHCPConfigSHA256` 来自主路由的事前配置，不只比较某一次应答。四个观察者标签和本轮随机挑战须独立固定且互异。
3. 第十一行：最多 320 KiB 的 `ovsAudit`，`PlanSHA256` 对应第十行。`Archive` 是[现有 OVS 私有记录的副本](../../internal/lxcnic/acceptance_export_linux.go)，字节字段为原样 Base64，**不补换行**。包括控制器的待定和插入记录、监督方的 `.armed` 及其独立插入回执的 SHA-256、接入前/接入后/撤回后的三次查询（原请求 ID、请求 SHA-256、原始回复），以及撤回请求 SHA-256 和原始回复。程序按固定拓扑重新构造请求，核对事务结果、端口与接口 UUID、精确归属、access VLAN、版本、配置计数和撤回后两行同时缺席。缺一项就停止。它不验证存储保全、实际断链或监督方是否曾失联。

## 五次网络观察

`Samples` 必须严格依序，`At` 为 Unix 毫秒，晚于第九行；整轮从第一行起不超过一小时。这是记录窗口，不会延长任何运行时授权或超时。

| 阶段 | 必须看到 |
| --- | --- |
| `isolated` | 对应接入前查询 ID；独立 veth 尚未接入，客户端仍走原网关、MAC 和 DNS |
| `attached` | 对应接入后查询 ID；已观测到原始回执绑定的端口、同一网桥和 VLAN、独立命名空间、双端 ifindex/iflink、链路、OpenFlow 端口、来宾地址及 eth0 默认路由 |
| `client-via-guest` | 只有测试终端临时使用来宾 IP、MAC 和 DNS。客户与来宾两处观测到同一挑战、跨网段私有目标、对应载荷与 DNS 回答摘要；分别记录来宾 DNS 及其真正上游，收发计数均有增量 |
| `client-restored` | 撤口前先恢复终端原有网关、邻居 MAC 和 DNS；同一端口仍在 |
| `withdrawn` | 对应撤回后查询 ID；端口已消失，终端和宿主基线保持，仍从独立路径确认管理可达 |

三次查询分别绑定首、次、末阶段的 `ReadID`，其余阶段留空。未接入时 `Port` 必须为 `null`。仅第三阶段允许流量见证。所有阶段都要求宿主路由、解析器、地址和主路由 DHCP 配置不变；独立监测点实测主路由应答和管理可达；来宾不提供 DHCPv4/v6、RA 或 NDP 代理。此版只核对关闭 IPv6 服务、主路由兼任 DHCP 的专用 IPv4 实验网，不代表其他拓扑通过。`Reserved` 与 `Effective` 用静态字段表示预期和实测的地址、前缀、上游网关与 DNS；DHCP 模式还要精确匹配主路由预留及发放者，静态模式不得填写租约发放者。

## 如何判读

- 返回 0、`offline_records_consistent_only`：记录未发现矛盾。来源认证、网关、转发、撤回和发布授权**一律为 false**。`hostPreflightAllSamples` 仅指前九行的只读检查。
- 返回 2 是调用错误；返回 3、`hold`、中断、无输出或缺原件均不得放行。只保全现场，不能自动重试、撤口或继续开机。
- [命令回归](ovs_linux_test.go)使用[隔离协调器测试替身](../../internal/lxcnic/acceptance_export_linux_test.go)的合成字节，不是真实地址、外部回执或兼容性证明。即使全部观测被一致地伪造，纯离线比对也无法识别。真实试验与[生产验收](../../docs/production-acceptance.zh-CN.md)必须另行完成。
