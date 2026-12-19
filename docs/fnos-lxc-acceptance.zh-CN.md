# 在隔离的飞牛测试机验收原生 LXC

**状态：待实测，不放行。** 这套流程只回答一个问题：同一份 FPK 能否由普通包账户提供面板，由本机 root 逐次核准，再从原生 LXC 独立读回同一个断网实例的创建、启动、持续运行和正常关机。它不接入 OVS，不接管网关或 DNS，也不证明 iStoreOS、OpenClash、迁移或长期稳定性。

**先处理上一轮。** [0.1.8 隔离副本的记录](validation.zh-CN.md#018-隔离副本冷启动服务自动恢复桌面入口未确认)不能证明外层虚拟机正常退出。只有原监督域按[退出核对单](vm-closeout.zh-CN.md)确认同轮来宾正常关机、QEMU 与控制器各自正常退出、两份租约均已释放，并获准继续时，才能安排新轮次。查不到进程不算证据。不要为跑本手册重开旧盘、动旧锁、强停或补造回执。**旧 0.1.8 不自动升级**，按[保全说明](upgrade.zh-CN.md)处理。下文仅给之后另行获准的隔离测试，不适用于真实 NAS 或家庭网络。

## 先分清谁在做什么

| 身份 | 职责 | 不应具有的权力 |
| --- | --- | --- |
| FPK 专用账户 | 运行 `router-manager`；同一 UID/GID 的 `probe` 读管理器状态 | 拒绝 root Web、身份切换和 root 附加组；`CapEff`、`CapPrm`、`CapAmb` 必须全为 0，不下放 LXC 或 Incus 管理权限 |
| 本机 root 管理员 | 在受控终端用 `router-lxc-review` 选择目标，独立确认一次操作；另用 `runtime` 采集原生回读 | 不提供常驻 root Web、免确认、任意命令或系统网络操作。验收工具自身不发送控制请求 |
| 独立验收人 | 持有预先固定的三份摘要和原始凭证，离线运行 `verify`，核查来源与缺口 | 不能仅凭 JSON、截图、返回码或摘要宣告通过 |

[验收程序](../cmd/router-lxc-acceptance/)是独立运行的 Linux 工具。FPK 的[本机工具归档](helper-pair.zh-CN.md#随包工具与独立授权)含其文件，但不负责安装、启动或授权。可在源码树离线进行以下检查，不读取已装应用或真实来宾：

```sh
go test -race ./cmd/router-lxc-acceptance
go vet ./cmd/router-lxc-acceptance
go build -trimpath -o "${OUT:?请指定私有构建目录}/router-lxc-acceptance" ./cmd/router-lxc-acceptance
```

这些测试用内存 HTTP 响应、模拟原生状态和临时文件。它们**没有**验证真实 fnOS 网关、AF_UNIX 对端身份和权限、前台终端、AppArmor、原生 LXC 开机或真实虚拟机；也不证明下载缓存能变成可启动的系统。

## 新测试的前提

1. **固定版本。** 由外部监督器保留本轮启动记录、实际 FPK 和独立摘要，确认包内管理器与同一源码构建产物一致。候选测试和正式验收分开；正式验收必须由平台验证签名，再用**同一份最终包**全程复测。调试包不能补作正式包证据。
2. **凭据和入口。** 在一次性空白副本验证向导留空生成随机密钥，另一个独立用例验证自设 32–128 位专用密钥，从未使用过的空目录开始。确认密钥由包用户独占，普通用户和未登录者不可读取。首次写入失败不得留下半截密钥，不覆盖已有密钥。冷启动后从真实管理员桌面打开并解锁，另用普通用户和未登录会话核对拒绝。管理器重启、升级和失败回退必须单独测，不混进下表的一轮。不要把密钥放入命令、环境变量、浏览器地址或工单。
3. **权限与宿主。** 只测试 amd64，真实 Linux 原生 LXC，不用 Incus 旧结果替代。管理员单独核对受信任的 `lxc-create`、`lxc-info`、`lxc-start`、`lxc-stop`，面板还须看到 `lxc-attach`、用户及网络命名空间和 cgroup v2。启动需支持 AppArmor 强制隔离及 CPU、内存、进程数限制。专属的从属 UID/GID 区间各 65,536 个，不覆盖真实用户、组或其他实例。管理器、前台工具、验收二进制均不应有 setuid/setgid 或组及其他用户写权限；后两者由 root 所有。禁止临时放宽系统安全策略来获得通过结果。
4. **受管存储。** 先核对本机现有的 `/var/lib/fnos-router-lxc`、`instances`、`prepared`、`records`、`reviews`（root 私有、0700）、现有专用 `.lock`（空、0600）和对应映射的隔离根目录。须由受审的准备步骤登记新根目录，不能把缓存、整盘镜像或手工解压目录冒充已登记实例。若尚无可核实的准备入口或与当前版本不符，**停在这里**。测试机上不得手工编写实例状态、挪用其他实例或删掉待核对标记。
5. **三个独立固定值。** `LAUNCH` 是[启动记录](vm-closeout.zh-CN.md)第一行含 LF 的 SHA-256；`MANAGER` 是被验 FPK 内 `router-manager` 二进制的 SHA-256；`ROOTFS` 是传入原生准备接口的来源摘要，必须与 `Inspect` 返回的 `RootfsSHA256` 相同。若使用 OpenWrt 新实例准备流程，固定经独立复算的 `Recipe.Fingerprint()`（包含原件、派生配置与映射），另存上游压缩包 SHA-256，不能拿压缩包摘要代替。底层准备接口本身不是可直接使用的安装命令。三值均为互异、非全零的 64 位小写十六进制，不从待验日志反推。

只有获准的测试监督器可在本轮放置 `/run/fnos-router-acceptance.pin`。单链接普通文件，root 所有、专用包组、0640；一行 ASCII，空格分隔，末尾一个 LF。格式如下（尖括号为占位符）：

```text
fnos-lxc-lab/v1 <LAUNCH> <MANAGER> <ROOTFS> <过期时刻的Unix秒数>
```

过期时刻须在文件状态变更时间起一小时内。没有标记、标记过期、身份不符或不确定是否隔离，均停止。这只是防误用的测试开关，不是授权书，也不是隔离证明。它不打开管理器的核对窗口。

## 采集九个检查点

每次只采一行，按下表记录在同一轮、同一管理器、同一密钥、同一实例下。禁用 shell 跟踪；不同账户分别写自己的私有记录，由验收人按顺序合并，不能让包账户写入 root 的输入或证据文件。

- **包账户采样**：`router-lxc-acceptance probe --isolated-fnos-test-vm off "$LAUNCH"`。将 `off` 换成表内对应阶段。仅经固定 `/var/apps/fnos-router/target/app.sock`；核对管理器启停记录、启动时间、二进制摘要、真实与有效等四组 UID/GID 和每次连接的 `SO_PEERCRED`，不转 TCP、不追随重定向。程序从固定包数据目录自行读取 0600 独占密钥，不输出密钥或其哈希。
- **管理员操作**：由 root 在独立本机终端为每个动作选择同一实例和准确的管理器进程，启动一次 `router-lxc-review`。创建还要核实来源摘要与 UID/GID 基址。先记录对应 `open-*` 行，再由已解锁的真实管理员面板提交窗口显示的同一动作和一次性票号，最后在本机终端逐项核对并确认。票据从预检起不足 60 秒有效。保留终端成功时的**原始单行 JSON 回执**，另核对面板结果。默认标准输出只有该回执；用[私有交接模式](native-review.zh-CN.md#可选为首次断网验收直接保存输入) `--acceptance-input` 可将本次实际实例 ID 和原回执直接保存为下述两行输入，不替代独立回读。HTTP 回应只有精简状态，不能代替终端回执。工具不会代按确认或自动重试。
- **root 独立回读**：例如 `router-lxc-acceptance runtime --isolated-fnos-test-vm created "$LAUNCH" < "$PRIVATE_INPUT"`。输入为 root 所有、0600、单链接的普通文件，第一行为已核对的 32 位小写十六进制实例 ID；第二行为刚才的原始成功回执，含 `source=native-lxc` 和 `operatorRole=root`，两行均以 LF 结尾。验收工具不从 HTTP、参数或环境变量取实例 ID。须在回执后 60 秒内完成回读；`stable` 的输入**只有第一行**。禁止从交互终端或管道拼接回执。原生检查短暂取得已有受管存储锁，调用只读 `lxc-info` 并复核本地归属、状态和隔离证据，不执行创建、启停、挂网或修复。

| 序号 | 命令和阶段 | 单独核对 |
| --- | --- | --- |
| 1 | `probe off` | 默认无窗口。未配置不是部署失败；核对面板不能直接启动容器 |
| 2 | `probe open-create` | root 为全新受管目标打开一次创建窗口；尚未确认，也尚未创建 |
| 3 | `runtime created` | 创建回执与原生回读均为 `stopped`，修订 2，未自动启动，无网卡配置 |
| 4 | `probe open-start` | 另开一次启动窗口，不复用上一张票 |
| 5 | `runtime started` | 启动回执与回读均为 `running`，修订 3，非特权映射，隔离网络命名空间内只有 `lo` |
| 6 | `runtime stable` | 距上一行至少 30 秒，同一实例、init 启动代次与修订；只回读，不再次启动 |
| 7 | `probe open-stop` | 单独确认目标及正常关机窗口 |
| 8 | `runtime stopped` | 正常关机回执与回读均为 `stopped`，修订 4，无运行 PID；不允许强停代替 |
| 9 | `probe closed` | 回到无窗口状态，管理器身份和密钥文件代次未变化 |

`probe` 只读 `status`、`instances` 和 `lxc/review` 三个接口。每个都核对匿名、非管理员、缺密钥、错密钥、仅有正确密钥但非管理员的拒绝结果，再核对管理员加正确密钥的 JSON。这里使用的是受限本机接口的**合成身份条件**，不能代替真实网关测试。预期为 LXC 非演示、非 KVM 实验，普通控制关闭，`reviewProtocol=local-once/v1`。无窗口须为 `not-configured`；`local-review-required` 只说明看到候选窗口，不说明已连接、已批准或已执行。`busy`、`untrusted`、超时或旧快照混入均不继续。宿主整体预检可能因断网而未通过，须单列，不能把原生启停成功说成旁路由可用。

## 复核与失败处置

```sh
router-lxc-acceptance verify "$LAUNCH" "$MANAGER" "$ROOTFS" < "$PRIVATE_TRACE"
```

- 九行记录均须使用 `schema=fnos-lxc-lab/v2`。隔离标记文件仍使用上文的 `fnos-lxc-lab/v1` 格式。v2 的 `processTag` 来自原生双回读核实的 init 启动代次（含宿主引导标识和进程启动时刻），不是单独比较 PID，也不输出原始代次。拒绝旧记录或混合版本，不能靠改字段迁移证据，须用同版观察器重新采样。
- 仅离线读九行原样 JSON Lines，每行最多 2,048 字节（含 LF），时间严格递增，首尾最多一小时。返回 0 且 `status=offline_records_consistent_only` 只代表记录之间未发现矛盾。`gatewayVerified`、`forwardingVerified`、`releaseAuthorized` 仍为 `false`。`hostPreflightAllSamples` 仅汇总面板的宿主读数。程序不验证签名或凭证签发者，不能判断人为重写、遗漏的外部事件、两次采样之间的异常或实际 VM 隔离情况。
- 返回 2 是调用错误；返回 3、`status=hold`、无输出、中断或写入失败均不通过。`package_manager_not_verified` 先核对包账户、进程和固定路径；`unexpected_review_switch` 对照一次窗口和状态；`missing_or_stale_operator_receipt` 检查同轮终端原件与时钟；`native_readback_unavailable` 或 `native_subject_or_state_changed` 则按结果未知处理。保留现场交原操作者对账，不自动发第二次指令、强停、删除记录或降低权限要求。
- 私下保存时间与时区、源码与最终包摘要、工具摘要、网关正反例、终端回执、脱敏记录及失败阶段。分别复核真实 Unix 套接字对端、管理器和终端进程身份、回执 SHA-256（含 LF）、同一受管根目录和两次运行态读数。不要公开日志、密钥、实例 ID、票号、订阅或备份。
- 本流程结束后仍需独立核实外层测试机退出。无网卡启动不证明来宾服务已就绪，30 秒抽样不等于连续稳定性测试。网络、OpenClash、跨设备恢复、升级回滚及最终签名仍按[生产发布验收单](production-acceptance.zh-CN.md)逐项验收。

另有[OVS 网络记录的离线交叉核对](../cmd/router-lxc-acceptance/ovs.zh-CN.md)。它复用前九行，但不取得任何新权限，不能把断网或合成演练当作实际转发通过。
