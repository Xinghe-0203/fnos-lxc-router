# 独立的 Incus 离线验收工具

`router-offline` 是给隔离 Linux 测试机管理员使用的实验命令，**不随 FPK 安装，不是网页后台服务**。这里的“离线”指来宾只允许回环接口，不代表整个宿主或 Incus 守护进程没有网络权限。

想查看飞牛界面与宿主预检结果，请走[应用中心验收](validation.zh-CN.md)，不需要构建此工具。它不能补装缺失的 LXC / Incus，不能把下载的 rootfs 自动变成 Incus 镜像，也没有接桥、导入备份、执行来宾命令、强停或删除接口。

## 首次实测：Debian 上离线启动 OpenWrt

**首轮创建和启动通过，关机确认未通过。** 后续在独立副本完成了[启停复测](#复测确认正常关机)。

2026-12-14（UTC+8），用本地管理员命令连接真实 Incus。测试在另一台断网的 Debian 13.8 amd64 虚拟机内完成，不是飞牛应用中心，也没有使用 FPK。

- **环境**：内核 `6.12.117+deb13-amd64`，`incus-base`、`incus-client` 均为 `6.0.4-2+deb13u12`，`liblxc1t64` 为 `1:6.0.4-4+deb13u4`。使用受限项目，只提供受管根盘，不加网卡。
- **镜像**：核对[OpenWrt 25.12.6 x86-64 官方清单签名及 rootfs 摘要](validation.zh-CN.md#独立-linux-验证来源和大文件缓存)，原始归档字节不变。另制[可离线复现的 Incus 元数据](openwrt-incus-metadata.zh-CN.md)，仅在创建时补上原本缺失的网络配置，只有 `127.0.0.1/8` 回环，不配置 LAN、WAN 或 DHCP。元数据不含脚本，也不是官方签发的完整 Incus 镜像。

| 操作 | 实际观察 |
| --- | --- |
| 预留、创建、查询 | `reserve`、`create` 和 `inspect` 成功，确认非特权容器处于关机状态。 |
| 启动并复查 | `start` 成功。第一次查询为运行中，约 35 秒后再次查询，仍为同一 UUID、运行中，容器 PID 1 为 `procd`。这只是两次短时检查，不代表长期稳定。 |
| 核对隔离 | UID、GID 各映射 65,536 个，AppArmor 强制执行，seccomp 处于过滤模式。Debian 与容器均只有 `lo`，未创建 `incusbr0`。Debian 本身未观察到 TCP/UDP 监听，容器内部有自己的服务套接字。 |
| 仅请求关机一次 | 约 7 秒后，工具报告结果不确定。再过约 10 秒，只读查询看到同一 UUID 已停止，仍保留 `pending=stop`。独立查询 Incus 确认 PID 和进程数均为 0。**实际已停，不等于工具已确认完成。** |

未重发关机、未强停、未清除待处理记录。随后正常关闭 Debian 虚拟机，离线磁盘检查通过。未在 fnOS 中启动容器，未测试 iStoreOS、OVS 接桥、独立局域网地址、OpenClash 转发或跨机恢复。

## 复测：确认正常关机

**修订后的工具在断网 Debian 虚拟机上完成了一轮非特权 OpenWrt 启停。** 2026-12-14（UTC+8），沿用首轮的 Debian 内核与软件版本、OpenWrt 25.12.6 rootfs 和 444 字节元数据。用尚未创建专用项目的基线镜像另建测试盘，`reserve`、`create`、`start`、`stop` 各调用一次。首轮测试盘未挂载，校验值未变；没有重放旧操作或清除原记录。

| 阶段 | 实际观察 |
| --- | --- |
| 创建和启动 | 创建后先确认处于关机状态，再启动。启动后两次检查相隔约 41 秒，容器 UUID 不变，均为运行中。 |
| 隔离检查 | 两次运行复查均确认 PID 1 为 `procd`，UID、GID 各映射 65,536 个，AppArmor 强制执行、seccomp 处于过滤模式，容器只有 `lo`。 |
| 正常关机 | 只调用一次 `stop`，工具返回 `stopped`，退出码 0。按 Debian 内的 `/proc/uptime` 计，整条命令耗时约 8.31 秒。 |
| 关机后复核 | 约 23 秒后再次只读查询，同一 UUID 的实例仍处于关机状态，未留下待处理标记。另查 Incus，PID 和进程数均为 0，`network=null`，`procd` 已退出。 |

冷启动外层 Debian 虚拟机后，仅调用一次 `inspect`。容器没有自启动，UUID 不变，仍是 `stopped`，无待处理标记。Incus 报告 PID 和进程数为 0，`network=null`。两次正常关闭 Debian，QEMU 均以 0 退出。离线检查基础盘、已装包基线、首轮测试盘与本轮测试盘，四盘均无错误，前三者的 SHA-256 不变。

**为什么不能只看 HTTP 200？** [Incus 6.0.4 的等待接口](https://github.com/lxc/incus/blob/v6.0.4/cmd/incusd/operations.go#L950-L976)可先发出 200 响应头，再等待操作结束。超时后正文仍可能报告错误。现在，[客户端](../internal/incuslocal/transport_linux.go)在识别到特定超时响应或明确的等待中断时，只在该次读取的原时限内补查一次同一操作，不重发写请求。操作结果或目标身份无法确认时，仍保留待处理标记。

[模拟测试](../internal/incuslocal/transport_linux_test.go)覆盖上述响应。两轮实测都没有抓取原始 HTTP 交换，不能从耗时断言首轮原因或复测是否用到补查。

### 这一轮实际用了多少内存？

下面是同一个无网卡 OpenWrt 容器的四次取样。**运行时两次读数约为 1.83 和 4.58 MiB，只指容器所在的控制组。** 两次之间进程数从 7 变为 11，不能把任一值当作稳定占用或峰值。

| 取样项 | 创建未启 | 启动后首查 | 约 41 秒后 | 停止后复查 |
| --- | ---: | ---: | ---: | ---: |
| 容器 `memory.usage`（字节） | 0 | 1,916,928 | 4,800,512 | 0 |
| 容器进程数 | 0 | 7 | 11 | 0 |
| Debian `MemAvailable`（KiB） | 1,216,496 | 1,185,816 | 1,188,024 | 1,202,952 |
| `incus.service` 进程 `VmRSS`（KiB） | 68,736 | 69,480 | 69,260 | 70,008 |
| `lxcfs.service` 进程 `VmRSS`（KiB） | 2,464 | 2,472 | 2,540 | 2,540 |

[Incus 的用量字段](https://github.com/lxc/incus/blob/v6.0.4/internal/server/instance/drivers/driver_lxc.go#L7493-L7497)在 [cgroup v2 下读取 `memory.current`](https://github.com/lxc/incus/blob/v6.0.4/internal/server/cgroup/abstraction.go#L168-L197)，不是配置的 512 MiB 上限。[Debian 的可用内存估算与单进程驻留内存](https://docs.kernel.org/filesystems/proc.html)口径不同，**不能将各行相加或将可用内存之差视作容器成本**。

这组数不含 iStoreOS、OpenClash 或转发负载，不能据此预估飞牛设备所需内存或判断[比虚拟机省多少](network-and-acceptance.zh-CN.md#7-后续实验如何比较资源占用)。[面板管理器的进程取样](validation.zh-CN.md#演示管理器的进程开销样本)来自另一个环境。

## 普通用户可以验证什么

在 Linux 开发机的仓库根目录，用普通用户编译并查看帮助。随后检查普通用户权限边界，示例 ID 为合成值：

```sh
mkdir -p dist
go build -trimpath -o dist/router-offline ./cmd/router-offline
dist/router-offline --help
if [ "$(id -u)" -ne 0 ]; then
    dist/router-offline inspect 0123456789abcdef0123456789abcdef
fi
```

**预期第二次调用退出码为 1。** 在权限检查阶段应提示仅允许隔离测试机的本地管理员使用。不要把该错误当作安装故障，也不要提升权限重试。查看帮助和该拒绝路径不打开操作记录目录，不访问 Incus 套接字。

[命令入口](../cmd/router-offline/main_linux.go)要求实际和有效用户 ID 同为 0。不得设置 setuid、向普通包用户委派该命令、把它挂到 HTTP 路由，或把管理套接字开放给面板。管理器密钥不授予此工具的权限。

## 在考虑实际操作之前

实际操作需要**另行授权的、可回滚的独立测试环境**。没有环境或权限时，验证到上一步即止。

- 只接受本机单节点 Incus。已有专用项目 `fnos-router` 必须由这个执行器独占管理，隔离非特权用户映射并禁止网卡。保留[上游项目限制](https://linuxcontainers.org/incus/docs/main/reference/projects/)；不要为通过检查而放宽策略。
- 事先核验本地存储池、可用空间和与本机同架构的受信 Incus 系统容器镜像。这里需要完整的 64 位小写十六进制**镜像指纹**，不是别名、URL、磁盘摘要或裸 rootfs 的校验值。[文件区别](../internal/downloads/README.md#易混淆的三种文件)
- 仅支持受管根盘，不带网卡、TUN、额外挂载或宿主目录。来宾若依赖额外接口才能启动，不适用于这条路径。完整条件见[本机离线策略](../internal/incuslocal/README.md)。

## 断网启停与安装的边界

应用中心安装 FPK **不会**安装 Incus、创建项目、导入镜像或启动容器。网页中的管理员身份和管理密钥均不能代替 Linux 本机管理员。不要通过网页调用这个工具，也不要给面板用户访问管理套接字的权限。

在单独获准的隔离环境里，管理员先核对上面的前置条件，再按下列顺序逐步验收。每个动作都使用同一预留 ID，后续操作需由管理员单独发起，不要串成无条件执行的脚本。

1. **预留与创建**：`reserve` 后用 `status` 确认 `binding=reserved` 且无 `pending`。只有 `create` 回读到已关机实例且身份落盘成功，才算完成创建。
2. **启动与复查**：`inspect` 应当显示 `binding=bound`、预期 UUID、`state=stopped`，且无 `pending`。再用 `start` 启动，随后用 `inspect` 复核同一 UUID、运行状态和仅回环隔离。这不验证 DNS、转发或 OpenClash。
3. **正常关机**：`stop` 后再次 `inspect`，应为同一 UUID、`state=stopped`、无 `pending`。若外层测试机获准重启，冷启动后先复查同样的条件，不能通过再次启动来掩盖意外自启。
4. **异常停步**：任一步失败都先查日志，不自动继续。发现待处理标记、身份变化、非预期接口或无法确认结果时，保持隔离并按下方流程复核。

## 每个动作的边界

| 动作 | 参数 | 实际效果 |
| --- | --- | --- |
| `reserve` | 镜像指纹、已有存储池名 | 在本地生成并保存独立身份，返回预留 ID。此步不联系 Incus，不验证镜像存在，也不分配来宾磁盘。 |
| `status` | 预留 ID | 只读已有的本地日志，不联系 Incus，不新建目录或锁文件。只说明预留、绑定与待复核记录，不说明实例是否存在、运行或可以操作。 |
| `diagnostic` | 预留 ID | 只向标准输出写一行脱敏诊断，区分日志和容器观察，无身份、复核码或操作许可。 |
| `inspect` | 预留 ID | 向本机 Incus 读取并复核身份、状态与隔离。核对失败不输出旧状态；看到 UUID 不代表已绑定，也不会自动接管或解除待复核状态。 |
| `create` | 尚未绑定 UUID 的预留 ID | 请求创建处于关机状态的非特权容器。只有核实实例身份和关机状态后才绑定 UUID。不是安装 iStoreOS 或启动路由。 |
| `start` | 已绑定 UUID 的预留 ID | 只接受已关机、符合隔离策略的实例。启动后需再次检查身份及网络隔离。 |
| `stop` | 已绑定 UUID 的预留 ID | 请求正常关机并复核；不强制结束进程。 |
| `reconcile` | 预留 ID、原动作、核对过的 UUID、`review` | 仅由本机管理员明确确认。对 Incus 只读，复核通过后更新私有日志；不重放操作。 |

`status` 示例（合成记录）：`{"source":"local-journal","runtime":"not-checked","id":"0123456789abcdef0123456789abcdef","binding":"reserved","pending":"create"}`。这只表示创建结果待复核、本地尚未绑定 UUID。即使 `binding` 是 `bound`，只要仍有 `pending` 就不能继续创建或启停。日志缺失、权限不符、内容损坏或正在写入时，命令返回失败，不把未知情况解释为“尚未创建”。

**并非所有退出失败都意味着“什么都没发生”。** 本机可能已收到操作，随后响应丢失。不能用另一条命令、另一个名字或另一个管理端重复尝试。

## 需要分享诊断时

由本机管理员显式执行 `router-offline diagnostic <预留 ID>`。它不写日志、不创建锁文件、不发起管理操作，也不向 FPK 或网页传送数据。与包含身份的 `status`、`inspect` 不同，这行 JSON 不含实例名、ID、UUID、镜像指纹、日志路径、维护编号和复核码。**分享时只复制输出，不要附上命令或原始日志。**

- `journal.binding` 仅表示本地身份是否已绑定；`journal.pending=not-seen` 只表示这次没有看到该 ID 的待处理标记。
- `incus.state` 仅表示本次观察到的 `running`、`stopped` 或 `unknown`。只有已绑定且没有待处理项、未维护暂停时，才在同一把共享锁内调用本机只读核查，最多等待 5 秒。身份、状态、隔离或前后日志不一致，不能报告已运行或已停止。维护暂停时仍可看到本地信息，但不查询容器。
- `unknown` 不等于关机。退出码 0 只表示已输出诊断。单次观察不能证明后台无任务、可维护、可备份、可升级、网络畅通或恢复成功。

[格式与校验](../internal/offlinediag/snapshot.go)仅接受当前版本的紧凑 JSON，最多 256 字节，按读取起始时间 `observedAtMs` 计算，超过 30 秒或时间在未来即拒绝。快照不带签名或对象标识，不能用于授权、识别实例或拼接多次观察。仅用合成记录与内存应答测试，未接入面板。

## 备份前暂停本机执行器写入

如果需要在人工核查期间阻止其他管理员通过同一版 `router-offline` 写入同一份日志，可使用维护暂停。它**不会停止来宾、等待后台任务结束、验证备份或授权升级与恢复**。旧版本、其他管理程序和直接使用系统或 Incus 权限的操作不受这个约定限制。不要因此开放终端、管理套接字或额外权限。

1. 先按上文流程关机并核对所有相关实例和待处理项。暂停期间连 `stop` 和 `reconcile` 也会被拒绝。
2. 执行 `router-offline maintenance hold`。成功时返回 `scope=router-offline`、`runtime=not-checked`、`held=true` 和本次 `holdId`。若执行器正忙、本地日志不安全或已有暂停，命令会失败，不排队、不覆盖他人的暂停。不要把失败当作已经暂停。
3. 执行 `router-offline maintenance status` 核对本次编号。此时 `reserve`、`create`、`start`、`stop` 和 `reconcile` 均被拦截。`status <预留 ID>` 仍可只读本地记录；显式执行 `inspect <预留 ID>` 仍会只读访问 Incus。维护命令本身不连接 Incus。再次核对各实例与后台任务，不能仅凭 `held=true` 判断可以开始备份。
4. 确认本轮核查已结束且无人依赖此次暂停后，执行 `router-offline maintenance release <本次 holdId>`，再查 `maintenance status`。编号只防止误解除另一轮暂停，不是授权凭据。解除后不会重放操作、清空待处理项或自动启动来宾。

暂停保存在执行器的私有日志目录，不因进程退出或时间经过自动解除。若输出丢失，请先查 `maintenance status` 和操作记录，再由本机管理员核对；不要猜测结果或手工删改标记。日志目录或锁不存在时，查询和解除均不初始化它们。暂停标记损坏时拒绝写入，保留现场排查。

[维护暂停测试](../internal/offlinejournal/maintenance_linux_test.go)和[命令测试](../cmd/router-offline/maintenance_linux_test.go)使用临时日志、独立进程和模拟后端，不是飞牛实机、真实备份或跨机恢复验收。

## 结果不确定时怎么处理

[持久化操作记录](../internal/offlinejournal/journal_linux.go)位于管理员专用的 `/var/lib/fnos-router-helper`，与 FPK 的安装目录和数据目录分离。目录权限为 0700，私有文件为 0600。身份文件含独立密钥，不能复制到面板、调试截图或问题报告。

1. 在排他锁内先只读预检：`create` 核查服务、项目、镜像、存储池、同名实例与根卷；`start` 核查身份与关机状态。此阶段失败不写待处理标记。预检通过不是写入许可：`create` 和 `start` 先持久化待处理标记，再由后端重新核验并决定能否执行。`stop` 保留独立的安全停机检查，在写操作前同样持久化标记。
2. 完成后核对 ID、实例名、UUID 和预期状态。只有确认身份记录已同步保存，才能移除本次待处理标记。仅收到任务 ID、看到同名实例或观察到运行进程都不足以确认成功。
3. 若后台操作超时、身份不匹配、进程中断或写盘失败，先保持隔离并停止后续写入。**存在待处理标记时，创建和启停仍被禁止。** 先查 `status` 和 `inspect`；只读查询、程序重启不会自动解除标记，也不会重放请求。
4. 由获授权的测试管理员核对原操作、预留身份、实际实例及根卷。无法确认时保留现场，停止演练；不要手工删除或修改记录、复用 ID、强停或删除未知资源。

### 仅确认已经达到的目标状态

适用于操作回执丢失、但目标状态可能已经达成的情况。只在专用项目仍由这一个执行器独占时使用。**复核只能确认当前结果，不证明原操作的完整历史或因果关系。**

1. 用 `inspect` 核对原动作、实例名、UUID 与状态。`create`、`stop` 要求关机；`start` 要求运行且只有回环接口。仅当观察结果与目标一致时才返回 `review`。不确定的创建还须独立比对原始预留、镜像和根卷，不能因名称相同就认领实例。
2. 管理员确认无误后，单独执行 `router-offline reconcile <预留 ID> <原动作> <已核对的 UUID> <review>`。确认码绑定本次待处理记录和 UUID，不能当作管理员权限。新操作会生成新的随机标识；工具也能读取仅含动作的旧标记。
3. 执行器持锁核对本机受限项目、存储池、所有权与隔离，要求前后两次项目操作列表均为空、两次实时检查一致。即使是其他任务或暂未消失的已完成任务，也会保守拒绝。没有确认码、实例缺失、状态相反、身份不符或服务不可用时，不推断成功，不强制清除。
4. 先持久化核实后的 UUID，再将本次待处理标记原子改名为最近一次复核记录。成功时输出 `reconciled` 和 `binding=bound`。随后重新查看 `status`、`inspect`，确认无待处理项且 UUID 和状态相符。若命令中途失败或输出丢失，先查两者，不重复发起原动作。

复核路径只通过[合成日志](../internal/offlinejournal/reconcile_linux_test.go)和[内存接口应答](../internal/incuslocal/settled_linux_test.go)验证，未操作历史实测盘或实际 Incus 服务。

[操作记录测试](../internal/offlinejournal/journal_linux_test.go)使用临时目录和模拟后端，覆盖先记录再调用、异常重开后只读、错误身份拒绝、文件与锁异常。[只读状态与身份测试](../internal/offlinejournal/status_linux_test.go)补充验证缺失日志不创建、写锁冲突拒绝、读取不接管、错误结果不回显。新增预检和日志查询只做了合成回归，不属于上方历史虚拟机实测；模拟测试、命令帮助和非管理员拒绝路径都不能证明真实容器可以启动或正常联网。
