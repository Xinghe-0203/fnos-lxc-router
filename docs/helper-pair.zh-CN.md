# 让调试 FPK 与独立的本机工具配对

**只核对构建与交接资料，不安装、不授予权限、不放行。** FPK 以普通包用户运行管理器。随包工具只作为数据归档交付。`router-lxc-review` 须由本机 root 在独立终端单独运行，`router-lxc-acceptance` 是独立观察器。不要从应用目录执行工具、写进生命周期脚本或设置成后台服务。

先核对[飞牛权限模型](https://github.com/FNOSP/fnos-developer-skill/blob/ef941f19266db51ea8f8f3654e1c4ffc5d2a7286/references/package-model.md#5-权限模型)和[首次安装、网关测试要求](https://github.com/FNOSP/fnos-developer-skill/blob/ef941f19266db51ea8f8f3654e1c4ffc5d2a7286/references/build-test.md#3-首次安装测试)。**这些资料不证明某个 fnOS 版本支持独立 root 工具。** 需要另行核实指定目标的安装方式、管理政策和依赖条件。缺证就停在构建阶段。未经授权不要在真实 NAS 上安装或测试；[上轮退出缺证](vm-closeout.zh-CN.md)没有因构建成功而解决。

## 随包工具与独立授权

新构建在打包目录的 `app/server/operator-kit.tar` 中放置 `operator-kit.json` 和下列 8 个程序。归档权限为 `0644`，成员均为 `0600` 普通文件，不带执行位。**归档不提供特权保护，也不是可信安装目录。** 管理器和应用脚本不应解包、授权或运行这些文件。安装包中不得存放私钥、管理密钥或订阅。

| 程序 | 能核对或处理什么 | 不代表什么 |
| --- | --- | --- |
| [router-lxc-seed](../cmd/router-lxc-seed/README.md) | 固定版本 OpenWrt 的断网首盘 | 不含系统镜像，不安装 iStoreOS |
| [router-lxc-review](native-review.zh-CN.md) | 逐次核实待用盘、断网创建、启停和状态 | 不给网页 root 权限 |
| [router-lxc-acceptance](fnos-lxc-acceptance.zh-CN.md) | 独立记录断网运行证据 | 不是自动验收证明 |
| [router-lxc-pending](../cmd/router-lxc-pending/README.md) | 核查结果不明的历史操作 | 不重试、不解除阻塞 |
| [router-lxc-cold](../cmd/router-lxc-cold/README.md) | 停机导出、验签和同架构恢复 | 备份不随 FPK 携带，恢复盘不等于已启动 |
| [router-lxc-ovs-lab](../cmd/router-lxc-ovs-lab/README.md) | 只读核对实验记录；独立前台入口可创建隔离临时网口，或在两个新建私有空间间验证迁移 | 不移动到宿主、不接桥、不撤口 |
| [router-lxc-ovs-worker](../cmd/router-lxc-ovs-worker/README.md) | 受控构建另须独立授权与双向隔离 | 随包标准构建无授权公钥，不能直接接网 |
| [openclash-check](../cmd/openclash-check/README.md) | 核对缓存和来宾软件包；另有独立的 [24 版前台安装核准](../internal/openclashmeta/console.zh-CN.md) | 不含插件、核心或依赖；没有登记可信材料时拒绝安装 |

**三种检查不能互相替代：**

1. 包内 `operator-kit.json` 是归档目录清单（`fnos-operator-kit/v1`），不是独立信任根。下文未签名调试包的 `pair.json` 则用于核对特定工具组合；普通导出只交付复核工具与观察器，[新装配对](../packaging/fpk/README.md#首次准备无网根盘配套独立工具)另含首盘工具。不能因目录里没有其余程序就断定归档缺件。
2. [正式送签前后](../packaging/fpk/README.md#复核送签前后对应的本机工具)分别使用 `fnos-handoff-inventory/v3` 与 `fnos-return-inventory/v3`。`managerSha256` 对应管理器，`operatorKitSha256` 对应完整工具归档，`bundledToolSha256` 按名称列出八个程序的摘要。它们都不是最终 FPK 的整包摘要。不要复用旧版清单或自行改字段，须从送签前重新复核。
3. 实际部署还须有同包平台验签、目标系统支持依据、管理员单独核准的交付方式和运行时身份核实。即使归档逐字节一致，也不能从应用目录直接启动工具、给网页提权或跳过审批。

## 1. 构建者导出，独立审核人复核

使用两套可信、离线、非 root 的 Linux amd64 构建环境，安装相同的 Go 正式版本、Python 3.9+、`/usr/bin/git` 和 `/usr/bin/readelf`。在可信仓库根目录执行，[配对工具](../packaging/fpk/helper_pair.py)与本地校验脚本本身也须经过独立审查。使用可信 PATH 和私有临时目录，不从交付件内启动任何工具。

- `TREE`：审核人从批准的源码提交固定的**完整 Git 根树**（40 位小写十六进制），不是分支名或提交号。仓库应包含该树的完整对象。若维护者还在改动，先冻结版本。
- `TARGET`：计划测试的准确 fnOS 版本，三段十进制数字。工具仅比较清单所列最低版本并绑定指定值，不探测系统。最低版本不是可用性承诺。
- `FPK`：按[打包说明](../packaging/fpk/README.md)生成并留存的**同一个** fnpack 1.3.4 未签名调试包的绝对路径。`FPK_SHA` 是审核渠道单独记录的整包 SHA-256。即使源码不变，重新打包也可能产生不同字节。
- `BUNDLE`：将要新建的绝对路径，父目录须为本用户所有、0700。路径不能含符号链接；失败后不要复用半成品。下文所有 SHA-256 都是非全零的 64 位小写十六进制。

```sh
python3 -IB tests/test_helper_pair.py
python3 -IB packaging/fpk/helper_pair.py export "$TREE" "$TARGET" "$FPK" "$FPK_SHA" "$BUNDLE"
```

工具读取指定树内已跟踪的 Go 源码、面板和打包输入，使用新的空缓存，关闭自动下载，以 `CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOAMD64=v1`、`-trimpath -buildvcs=false -ldflags '-s -w'` 复核配对所用的管理器和工具。检查 ELF 无解释器和动态库依赖，按归档白名单核对管理器、工具归档、页面、身份、向导和脚本。**静态编译不包含宿主 LXC 工具或系统能力。**

导出目录只有 `pair.json`、`router-lxc-review` 和 `router-lxc-acceptance`，均为单链接 0600 普通文件，不能直接执行。清单记录应用和目标版本、Git 树、输入摘要、工具链版本、调试包和三个程序的摘要。`unapproved_export_only` 表示尚未批准。

审核人必须从独立批准的树、工具链和**这份 FPK**另行导出到自己的新目录，复核来源与政策，确认清单逐字节一致，将其 SHA-256 分渠道固定为 `APPROVED_PAIR_SHA`。不可把收到的 `pair.json` 或进程自己报告的摘要直接当批准值。再对**收到的交付件**执行：

```sh
python3 -IB packaging/fpk/helper_pair.py check "$TREE" "$TARGET" "$FPK" "$FPK_SHA" "$BUNDLE" "$APPROVED_PAIR_SHA"
```

`paired_bytes_only` 只说明独立重建与固定清单、交付文件一致。更换包、助手、编译参数、目标版本或源码树必须重新配对。正式签名包不走此调试包入口，不能删签名来套用；它须走[单独的签名与平台验收](../packaging/fpk/README.md)。

## 2. 仅限以后获准的隔离测试

1. 确认旧轮次已安全结束。由独立监督器固定新测试机的[启动记录](vm-closeout.zh-CN.md)，其中 `package_sha256` 必须等于 `FPK_SHA`。核对实际系统版本与架构，在应用中心对这份 FPK 做全新安装，记录包 UID 和主 GID。不同轮次、旧版本、旧盘或源码目录安装结果不能补用。
2. **分开核对交付与安装。** 只有目标版本明确支持、已单独获准的管理渠道才能交付本机工具。管理员复验安装前后的来源、文件及运行中映像摘要、受信任且不可被包用户改写的各级目录。前台助手须为 root:root、0700、单链接、无文件能力或额外授权；观察器由 root 管理，包用户只能使用其非特权采样入口。拒绝 setuid、setgid、免密提权、自动安装、开放系统管理接口或更改宿主策略。没有受支持的独立安装方式时，不继续。仅在获准安装后的首次准备前，按[首次部署只读核验](native-review.zh-CN.md#首次部署只读核验)比对本机工具与管理器；检查输出不代替独立交付和运行见证。
3. 对每次实际进程分别记录 `/proc` 身份。Web 的真实、有效、保存及文件系统 UID/GID 必须分别等于本轮非零包 UID/GID，无 root 附加组，`CapEff`、`CapPrm`、`CapAmb` 均为零。三次独立前台助手四组 UID/GID 均为零，`CapAmb` 为零。普通用户不能执行该助手或取得控制能力；不可为验证拒绝而放宽文件权限。
4. 从真实飞牛网关分别确认未登录、普通用户、普通用户即便具有专用测试密钥、管理员缺密钥均不能读取受保护 API 或发起控制。不得向真实普通用户透露密钥。管理员以独立测试会话从桌面解锁，只能在本机前台窗口内提交同一动作，并在独立 TTY 逐次核准。**管理套接字直连、伪造身份头、HTTP 回执、演示数据均不能代替此步骤。**
5. 先确认[原生运行条件](native-review.zh-CN.md)，再按[九步断网验收](fnos-lxc-acceptance.zh-CN.md)核实创建、首次启动、至少 30 秒后再次读回、正常停机。核对真实 AF_UNIX 对端、运行中二进制与终端回执；全程不接入 OVS。任一失败或结果未知立即保留现场，交原操作者对账，不删除待处理标记、不自动重试。

## 3. 核查同一轮次的见证索引

[脱敏回传见证](../tools/check-return-witness.py)可用三个独立固定摘要核对回传清单、安装包和最小权限见证是否对应。它不验签，不连接设备，也不批准安装或发行。

此处没有自动采集器。由独立见证人对照受保护的原始资料制作精简索引，不是应用自证。`EVIDENCE` 为本用户 0700 私有绝对目录，只放三份 0600 单链接普通文件。每行以 LF 结尾，摘要**包含 LF**。不提交这些资料或原件。

| 文件 | 内容 |
| --- | --- |
| `launch.json` | 原样的启动记录首行，最多 2,048 字节。`LAUNCH_SHA` 从启动前后独立封存的监督记录取得 |
| `trace.jsonl` | 同一轮的九条观察器输出，不能重排、重排版或补造。`RECIPE_SHA` 取自独立核实的本轮来源配方，不是从输出反读的值 |
| `witness.json` | 下述单行 ASCII JSON 对象，最多 8,192 字节，无额外字段或重复键。`WITNESS_SHA` 由独立见证人复查原件后分渠道提供 |

`witness.json` 的字段如下。程序只检查字段间是否一致，不为见证人背书。

- `schema` 固定 `fnos-helper-witness/v1`。`target`、`arch`、`app`、`version` 填实际系统版本、`amd64`、应用 ID 和已装版本。`packageSha256`、`pairSha256`、`launchSha256`、`rootfsSha256`、`traceSha256`、`observerSha256` 分别绑定本轮 FPK、批准清单、启动记录、来源配方、完整九行文件和已核实的观察器。`packageUid`、`packageGid` 填本轮分配的正整数。
- `web`：`sha256` 填管理器映像摘要；`uids`、`gids` 是按真实、有效、保存、文件系统顺序排列的四整数数组；`rootGroup` 为布尔假；`capEff`、`capPrm`、`capAmb` 均为字符串 `0000000000000000`。
- `helper`：已装前台助手 `sha256`、整数 `uid=0`、`gid=0`、`links=1`，字符串 `mode=0700`、`origin=separately-approved`，布尔 `fileCapabilities=false`、`trustedAncestors=true`。
- `operators` 是依次对应 `create`、`start`、`stop` 的三项数组。每项填 `action`、实际助手映像 `sha256`、本次 `uids`、`gids`、`capAmb`，以及终端原始回执的 `receiptSha256` 和回执内毫秒时间 `observedAtMs`。三份回执应与第 3、5、8 行的原生采样分别一致。
- `access` 的 `anonymous`、`ordinary`、`ordinaryWithKey`、`adminWithoutKey`、`nonRootHelper` 必须均为 `denied`；`adminWithKey`、`submission`、`confirmation` 分别为 `desktop`、`fnos-gateway`、`separate-tty`。
- `proofs` 为原始凭证的独立 SHA-256 索引。每份原件应绑定轮次与对象，分别核对签发者和时间，不共用摘要：`targetSupport`、`appCenterInstall`、`approvedHelperSource`、`separateRootInstall`、`webProcess`、`ordinaryDenied`、`ordinaryWithKeyDenied`、`anonymousDenied`、`adminWithoutKeyDenied`、`adminDesktop`、`nonRootHelperDenied`、`unixPeerChecks`、`independentTTY`、`sourcePreparation`、`nativeReadback`。

```sh
python3 -IB packaging/fpk/helper_pair.py audit "$TREE" "$TARGET" "$FPK" "$FPK_SHA" \
  "$BUNDLE" "$APPROVED_PAIR_SHA" "$EVIDENCE" "$LAUNCH_SHA" "$WITNESS_SHA" "$RECIPE_SHA"
```

`audit` 仅在重新构建并通过配对和见证核对后，调用**本地重新构建的观察器**执行纯离线 `verify`。不执行收到的二进制、root 助手、包内脚本或本机控制操作。退出码 2 为调用错误；3 或 `hold` 为缺证、冲突或构建失败。无输出、超时或异常退出均不可继续。成功也只会得到 `offline_witness_consistent_only`：无法自动确认原件真实、实际安装、平台支持或系统上线条件，仍需人工复核并单独执行[生产验收](production-acceptance.zh-CN.md)。
