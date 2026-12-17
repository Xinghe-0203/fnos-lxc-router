# 专用双桥：一次 OVS 端口接入与撤回

这项操作回答一个具体问题：在**两座已经隔离的空桥**上，能否由独立本机进程分别完成 OVSDB 接入和撤回，且只删除本轮创建的端口？它不创建网桥、不接网线或来宾，不给设备配置 IP，不启用接口，不更改网关、DNS、DHCP、路由或防火墙。入口仅在本机管理员工具中，面板不能传入命令、套接字、目录、桥名或接口名。

**只可在另行获准、可丢弃、有独立控制台的测试系统运行。不要改造现网来满足条件。** `patch-cycle` 会真实地写入两座桥，并两次推进 OVS 的 `next_cfg`。网络命名空间、系统或磁盘故障、管理员并发修改、进程被强杀等情况可能留下端口或待核查记录；此命令不是断电恢复保证。没有得到授权时不要运行写入步骤。普通安装、升级、应用启动均不会启动它。

## 事先独立登记

- Linux 本机前台虚拟控制台（VT），经核对的 root 所有程序、真实及有效 UID/GID 均为 0、pidfd 可用。SSH、Web 终端、后台调用不合格。需要独立于测试桥的控制台及宿主恢复手段，期间不得有其他控制器或管理员修改 OVS。退出码不能交给自动重试流程。
- 仅连接固定的本机 Unix 套接字 `/run/openvswitch/db.sock`。程序核对受保护的路径、root 对端、进程出生、可执行文件及初始网络命名空间；没有 TCP、远端 OVS 或其他路径选项。需预先独立验证系统及 OVS 可信；身份连续性检查不是对系统的签名验证。
- **整个 OVS 实例恰好两座桥**，按顺序为 `fnr-lab-a`、`fnr-lab-b`，每座只有一个同名的 LOCAL Port 和 `internal` Interface，未设标签、trunk、bond、LACP、QoS、限速、CFM、BFD、LLDP 或自定义参数，LOCAL 端口及接口的 external_ids 为空。不能有其他 Port、Interface、Mirror、Controller 或 Manager。不得有物理口、业务接口、隧道、来宾、管理连接或外部流表。名单与配置会在事务内核对；工具不会审计全部主机流表或替代物理隔离。
- 两座桥都必须显式使用 `datapath_type=system`、`fail_mode=secure`，无 STP/RSTP、镜像、采样、自动接入、组播侦听、自定义流表或泛洪 VLAN。桥的 `external_ids` 只能有 `fnos-lxc-purpose=isolated-patch-v1`，`other_config` 只能有 `hwaddr` 对应其已登记的本地单播 MAC。Linux 端必须是关闭、无地址的虚拟设备，MAC、索引与 OVS 一致，LOCAL 的 `ofport` 是 65534。两端索引、MAC 不得重复。核对期间 Linux 收发包计数不得变化。
- 本机管理员独立核实当前启动 ID、Open_vSwitch 行 UUID、已同步且正数的 `cur_cfg=next_cfg` 和上述六个 UUID。在 root 专有的 `/var/lib/.fnos-lxc-patch-test`（0700）中提前登记唯一的 `approval.v1`（普通文件，root 所有，0600，单一硬链接）。祖先路径不允许符号链接或组、其他用户可写。工具不会创建或补全登记，也不会用待查系统自动生成一份批准。**不得把现网 UUID 写入此处。**

登记格式为下面的单行 JSON，字段顺序和大小写固定，行尾一个 LF，总计不超过 2048 字节。仅为格式示意；占位符、重复 UUID、错误启动 ID 均会拒绝。序号、两个索引、MAC 也要按隔离机实际值替换。Boot 是本次 Linux 启动的 UUID，不是磁盘 ID。Local 顺序固定为 A、B，内层三个 UUID 分别来自该桥、LOCAL 端口和内部接口，Index 是 Linux 接口索引。

```json
{"Schema":"fnos-lxc-isolated-patch/v1","Boot":"<启动 UUID>","Database":"<Open_vSwitch UUID>","Sequence":41,"Local":[{"Bridge":"<A 桥 UUID>","Port":"<A 端口 UUID>","Interface":"<A 接口 UUID>","Index":3,"MAC":"02:11:22:33:44:55"},{"Bridge":"<B 桥 UUID>","Port":"<B 端口 UUID>","Interface":"<B 接口 UUID>","Index":4,"MAC":"02:11:22:33:44:66"}]}
```

## 两次明确操作

```text
router-lxc-ovs-lab patch-check
router-lxc-ovs-lab patch-cycle <上一步的64位小写十六进制核对摘要>
```

1. 前一个操作只读，检查登记、内核、控制台、OVS 实例与完整拓扑。核对摘要绑定启动、登记文件、Linux 设备和包计数、OVS 对端；摘要本身不授予权限。出现任何差异、中断或额外记录都先停止。
2. 仅在单独明确授权后，管理员才可键入第二个操作。本地监督进程重新检查、持有专用目录锁、记录本轮随机数、目标进程及原始版本。它用同一程序的私有子进程提交接入。子进程自行核对父进程、pidfd、匿名管道、登记、控制台与新读取的全量行版本；在唯一一次写入前同步尝试记录。
3. [接入事务](../../internal/lxcnic/isolated_patch_ovs_linux.go)同时写入两个新的 `type=patch` 接口和两个端口，均为本轮生成的名字、相互指向、使用专用标记与受保护的 access VLAN 4094。两桥成员变更和序列号更新同一事务提交。只从原始插入回执提取四个新 UUID，不按名字寻找替代端口。使用成对 patch 是因为[上游 OVS](https://github.com/openvswitch/ovs/blob/v3.5.0/ofproto/ofproto-dpif.c#L3944-L3961)会把缺少对端视作错误。
4. [监督进程](../../internal/lxcnic/isolated_patch_operator_linux.go)独立连接、读回整套拓扑，在对端、登记和归属仍能确认时，用本轮四个 UUID、最新行版本、专有标记、原始回执摘要和撤回请求摘要保护唯一一次撤回事务。只在 `cur_cfg` 跟上且两端均有正常 `ofport`、无错误时才把接入计为生效。即使控制进程异常退出，只要留下可核实的本轮回执且归属未变，仍尝试撤回；无法确认生效但归属明确时也尝试撤回。任何写入结果不明都不重发。
5. 再次完整读回原始端口清单及更新后的 `cur_cfg`，检查两端口确已不在 OVSDB。写入及恢复阶段共用 20 秒预算，单连接不超过 2 秒；这不是内核故障或磁盘阻塞时的绝对时限。

## 结果及异常处理

- **退出码 3**：以文字为准。只读命令仅给核对摘要；写入命令表示本次专用端口对的 OVSDB 接入和撤回均已读回。未验证来宾启动、真实网口、独立 IP、DNS、转发或断电回滚。没有任何“生产通过”标记。
- **退出码 2 或异常终止**：保持隔离并保留现场。若提示撤回已读回但未完整核实生效或进程状态，不得算作完整成功。其余情况不推断是否已经接入或撤回。不要按名称删除，不要重跑、清空记录或把测试桥连入外网。
- 专用目录依次可能出现 `intent.v1`、`insert-attempt.v1`、`insert-receipt.v1`、`withdraw-attempt.v1`、`withdraw-receipt.v1`、`readback.v1`。保留这些本地敏感记录，结合独立 OVS 观测核查。尝试记录不是提交回执，回执也不是守护进程完成操作的证明。即便有完整读回，既有记录也会阻止再次启动。同一环境不自动解锁或复用。出现未知状态时由管理员在独立控制台决定是否弃用并恢复隔离测试系统的干净快照。

## 与 LXC 的边界及下一步

本操作不产生或冒充 LXC 网卡出生凭证。将来接入来宾时，需要在 [NativeCaptureHost](../../internal/lxcnic/activation_veth_capture_linux.go) 的 `Arm` 和 `Registered` 两阶段接入独立可信的注册事件来源，连续持有两端原始设备目录、网络命名空间与本次请求的关联证据，再由[保管端](../../internal/lxcnic/veth-owner.zh-CN.md)和独立阻断方核验。不能把这里的 patch UUID、root 权限、ACK 后查到的网卡名或测试退出码换作生产授权。

离线回归：`go test -race -run '^TestIsolatedPatch' ./internal/lxcnic ./cmd/router-lxc-ovs-lab`。已准备仓库固定版本的 `OVSDB_FIXTURE_TOOLS` 时，可另加 `-tags ovsfixture`，用实际 OVS 3.5.0 内存数据库执行事务。内存引擎的 `cur_cfg` 与 `ofport` 由测试显式模拟，无真实守护进程、控制台或网卡。
