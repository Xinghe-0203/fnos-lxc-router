# iStoreOS：从复核过的原件准备隔离首盘

**拿到普通 FPK 和官网下载的固件，仍不能直接装 iStoreOS。** FPK 中的 `router-lxc-seed` 包含下述双签核验、生成新盘和独立回读逻辑，不内置固件、公钥、签名、第三方转换器或默认密码。现有两份上游样本只有固定摘要，尚未取得下述可用的独立签署组合。正常情况应当拒绝。不要拿测试密钥、自签文件、同站校验和、随镜像提供的密钥或调低系统时间来代替独立认证。

这条路径是给能独立认证来源、复现制品并由管理员当面复核的隔离环境准备的。最终结果是**待用、无网的目录型根盘**，不是已启动的旁路由。无论上游版本、已审查原件或转换工具发生什么变化，都不能改摘要让文件过关。没有真实证据时，到[来源只读复核](../../docs/istoreos-offline.zh-CN.md#新装前只读核对-istoreos-来源)为止。

## 1. 选定版本和制品

只接受下列 [iStoreOS x86-64 Legacy](https://fw.koolcenter.com/iStoreOS/x86_64/) 整盘原件及其固定转换。管理器的固定目录可用于取回原件，应用缓存不能直接供管理员工具读取。**原件、转换结果、策略三者必须分别核对。**

| 后缀与目录 ID | 原件版本和字节数 | 原件 SHA-256 | 原始 tar 字节数和 SHA-256 |
| --- | --- | --- | --- |
| `istore24` · `istoreos-24-x86-64` | `24.10.8-2026073111` · 241428616 | `2ce609e2625f9ba67723ec29b0b509baa300c6b74f528596490d950909e09a9c` | 804098048 · `786230fd9cd90c2e6298e6a22247946448b2177513267cb318c89e376b59bf68` |
| `istore25` · `istoreos-x86-64` | `25.12.6-2026112721` · 234296378 | `da562d907bd3fbbece1a9dc54eccec74031f81a3ce7ee73ac588f8223bfda32f` | 740765184 · `3ea8d1c8e0b6fa17145dc838ffc88aee511b2b597c36577b4f4d903f5977312b` |

制品复核方在**独立、非特权**工作区按[本地复现](../../docs/istoreos-offline.zh-CN.md#本地复现)生成并核对 `rootfs.squashfs`，只保存 Debian `squashfs-tools-ng 1.3.2-1` 的原始输出。使用新建的私有目录，拒绝覆盖：

```bash
set -euo pipefail
set -C
umask 077
sqfs2tar --no-skip --root-becomes . "$work/rootfs.squashfs" > "$work/raw.tar"
wc -c < "$work/raw.tar"
sha256sum "$work/raw.tar"
```

不要传入后续生成的 `.tar.gz`、从研究缓存解压得到的精简 tar、第三方镜像、冷备、EFI 版或可写整盘。转换工具在复核端使用，不由管理员命令执行。工具只对两份固定字节流做独立核验，不把“转换可重复”解释为“上游可信”。

## 2. 核验两路签署

这是**本项目接受的证明格式**，不是声称上游正在发布这种文件。管理员须事前从独立认证渠道核验发布者身份及制品复核方身份，核准不同的 Ed25519 公钥和本次时限，在系统可信、时间可信的前提下分开保管。命令能区分键值，不能认定两个操作者是否独立。不能认证身份、来源未经确认、签名缺失或任何一方撤销信任时，不得放行。

三个管理目录都在 `/var/lib` 下，要求 root:root、0700，逐层禁止符号链接和非管理员写入。以下文件都必须是 root:root、0400、单链接的普通文件，和所在目录属于同一挂载。不要把管理目录映射给应用、来宾或共享文件夹。以下列出 24 版，25 版将**文件名前缀**统一改为 `istore25`。

| 位置 | 要求 |
| --- | --- |
| `fnos-router-lxc-authorities/istore24-trust.json` | 独立登记的信任策略，不能来自下载文件或来宾。格式如下。 |
| `fnos-router-lxc-seeds/istore24.img.gz` | 表中整盘原件的独立副本。 |
| `fnos-router-lxc-seeds/istore24.tar` | 表中的原始 `raw.tar` 的独立副本。 |
| `fnos-router-lxc-seeds/istore24-source.sig` | 发布者签名，原始二进制 64 字节。 |
| `fnos-router-lxc-seeds/istore24-build.sig` | 独立制品复核方签名，原始二进制 64 字节。 |
| `fnos-router-lxc-seeds/istore24-request.json` | [固定操作单](README.md#固定输入)，只将 `sourceSHA256` 填为本次整盘原件摘要，另行选择、核验该机专用映射和网络参数。 |
| `fnos-router-lxc-istore-work/` | 只用于写入时的匿名暂存。使用本地持久存储，不建议内存盘。另需预留新根盘空间，单版连同输入、暂存和输出建议至少 4 GiB。 |

策略 UTF-8 JSON 的**字段顺序、大小写和类型固定**，操作单和策略各不超过 4096 字节，只容许标记间排版空白。以下为字段示意，不是可用策略：

```text
{"version":1,"imageSHA256":"<原件摘要>","sourceKey":"<发布者公钥>","buildKey":"<制品复核方公钥>","notBefore":<开始秒>,"notAfter":<截止秒>}
```

公钥是 32 字节原始公钥的小写十六进制。时间为整数 Unix 秒，须满足 `0 < notBefore ≤ 当前时间 < notAfter`，窗口最长 90 天。策略摘要为规范紧凑 JSON（无排版空白、无末尾换行）的 SHA-256 小写十六进制。命令不自动登记或更换任何公钥，策略变动需要重新复核。

两条消息都按标准 Ed25519 对原始字节验签；**每行都以 LF 结尾，包括最后一行**。不带 BOM，十进制长度不带分隔符或前导零。签名文件本身不是十六进制、Base64 或 PEM。

- 来源消息一行：`<原件摘要> *istoreos-<原件版本>-x86-64-squashfs-combined.img.gz`。摘要后为一个 ASCII 空格、一个星号，然后是原始文件名，不是改名后的本地文件名。
- 制品复核消息八行，尖括号代表按表格及本次策略填入的值：

```text
fnos-router/lxcseed/istore-x86-64/isolated/v1
<策略摘要>
<目录 ID>
<原件版本>
<原件字节数>
<原件摘要>
<原始 tar 字节数>
<原始 tar 摘要>
```

依据：[固定版本与验签](../../internal/lxcseed/istore_linux.go)、[首盘变换与盘面核对](../../internal/lxcportable/istore_seed_linux.go)。不提供“现场签一对密钥就装”的捷径。

## 3. 核对隔离首盘

只有第 2 节全部成立后才进入这一步。先满足[本机管理员、终端、独占映射和存储要求](README.md#构建与前提)。按所选列**每次单独发起一步**，不串联、不传路径，不把输出发给网页、工单或日志。

| 操作 | 24 版 | 25 版 |
| --- | --- | --- |
| 核验输入、查看配方，不落盘 | `router-lxc-seed inspect-istore24` | `router-lxc-seed inspect-istore25` |
| 人工独立批准、只写新盘 | `router-lxc-seed prepare-istore24` | `router-lxc-seed prepare-istore25` |
| 独立复算并回读未消费的盘 | `router-lxc-seed verify-istore24` | `router-lxc-seed verify-istore25` |

核对两把公钥的 SHA-256 指纹、策略摘要、原件与原始 tar、目标标识、映射、地址、四个主要变化、隔离策略及生成树摘要。另行保管审批的 **配方 SHA-256**。输入摘要不是配方摘要，也不是已写磁盘标识。[确认要求、拒绝状态和异常处理](README.md#操作顺序)与原生首盘一致。60 秒内须进入写入租约，命令总时限 4 分钟；慢盘超时不得自动重试。入租约前重新复核固定输入和匿名暂存，实际落盘后逐项回读，由原生运行时独立封存并拒绝覆盖。签名过期、同内容换文件、控制终端丢失或映射变化均应停止。失去回执不代表未写盘。保留现场，禁止自动删除或重做。

### 隔离策略 v1

- 只保留原来宾文件系统，不附带分区表、引导或运行时设备。去掉 `dev/console`，对 `usr/bin` 下 `chage chfn chsh expiry gpasswd newgidmap newgrp newuidmap passwd su` 收回 setuid 位。
- 新增 `etc/config/network` 和最小 `etc/config/system`。替换 `etc/config/dhcp`、`etc/config/firewall` 和 `etc/init.d/boot`。前台单列的是网络、DHCP、防火墙、启动四项。其余变化也绑定到版本及整棵树摘要。
- 容器内预写 `eth0` 静态配置或 DHCP **客户端**；禁用 DHCP 服务、RA/NDP。初始防火墙拒绝来自 LAN 的输入和转发；这不是宿主隔离保障。
- `etc/inittab` 只保留系统启动与关机；`etc/hotplug.json` 和 `etc/hotplug-preinit.json` 改为空列表。`etc/rc.d` 仅保留 `S10boot S12log S12rpcd S19firewall S20network K89log K90network`。不自动启用 LuCI、SSH、Docker、磁盘服务、时钟同步或代理。不要为方便开放默认口令、扩大宿主权限或恢复未知自启项。
- 清除 `etc/uci-defaults`、`etc/board.d`、`etc/rc.button`、`etc/modules.d`、`etc/modules-boot.d`、`etc/modules-pending.d` 的非目录项。`lib/preinit` 只留 `00_preinit.conf`，`etc/hotplug.d` 只留 `iface/00-netstate` 和 `iface/20-firewall`。原有软件包数据库保留，不等于软件已经启动。
- 对省略项按原始 tar 顺序取规范相对路径（不含 `./` 或末尾 `/`），逐项用 Go `json.Encoder.Encode` 输出字符串与 LF 后连续取 SHA-256。24 版共 786 项，摘要 `5f073cd8c334b65005b504c8c81b6b313098549e939212c65748ddeb741f5d24`；25 版共 803 项，摘要 `0819ff72713b0636a4212a241bcfbb4c42294bcb2feae9510f33a494d6838588`。

## 4. 交接与验证范围

回读成功只证明**这一块原生根盘**符合批准的配方。后续[本机创建与启停](../../docs/native-review.zh-CN.md)必须独立批准；先保持无网。启动前应重新核对服务、凭据、内核能力及隔离边界；没有人工逐项验收，不能启用网络、对外管理页面或路由转发。此流程没有安装 OpenClash，不向 25 版混入 24 版软件包。

普通 Linux 用户可在私有测试目录按下例验证。本地样本路径只供测试读取，产品命令没有这些环境变量入口。真实原件和 tar 只按字节处理，签名由测试临时模拟；没有原件时实料用例会显示跳过。

```bash
go test -count=1 -race ./internal/lxcseed ./internal/lxcportable ./cmd/router-lxc-seed
ISTOREOS_24_FIXTURE=/独立核对的原件/24.img.gz ISTOREOS_24_RAW_TAR=/独立核对的制品/24.tar \
ISTOREOS_25_FIXTURE=/独立核对的原件/25.img.gz ISTOREOS_25_RAW_TAR=/独立核对的制品/25.tar \
go test -count=1 -v -run '^TestIStore(RealBytesWithSyntheticReview|SeedRawLayout)$' ./internal/lxcseed ./internal/lxcportable
```

正向文件测试验证原件和 tar 的完整长度及摘要、模拟双签、生成树、落盘回读、禁用的启动项和原有软件包数据库。反向测试覆盖错误签署者、过期策略、错误版本、同内容替换、链接、非法操作单、内容不符和拒绝覆盖。**不代表已经获得上游签名、实机通过、可直接接网或具备故障回滚能力。**

指定同一对 `ISTOREOS_24_RAW_TAR`、`ISTOREOS_25_RAW_TAR` 后还可运行 `python3 -IB tests/test_istore_native.py`，在测试专用 Go overlay 中生成 DHCP 客户端盘，核对两版确定性摘要，通过真实文件的原生接收端绑定、封存及回读，随后模拟 `lxc-create`。仅用当前普通账户写临时目录，主机身份检查、子 ID 映射与 LXC 进程均为模拟，不执行任何来宾文件。
