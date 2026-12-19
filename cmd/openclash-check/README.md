# OpenClash 离线依赖核验

**两份 iStoreOS 样本都缺 `ruby` 和 `ruby-yaml`。** 这是直接依赖的比对结果。按本次[独立核对的 OpenWrt 索引快照](ruby.zh-CN.md)，每份样本另缺 9 个间接依赖。把 OpenClash 插件放进缓存不会补齐这些包，也不能证明客体能运行代理。

`openclash-check` 是独立的 Linux 核查工具。FPK 的[工具归档](../../docs/helper-pair.zh-CN.md#随包工具与独立授权)收录该检查程序，但不附带插件、核心或依赖，也不自动安装工具。清单核验选项仅从现有缓存副本和可选的本地索引快照读取数据，不访问网络软件源，不写入或修复缓存，不执行安装脚本、固件或核心。

不编译命令行工具也能核对。在非演示 LXC 面板的[「依赖 → OpenClash · 离线依赖」](../../internal/downloads/README.md#核对-openclash-离线依赖)中，确认派生归档与对应插件已缓存，再点击 **核对离线清单**。面板和命令行复用同一个只读解析器；前者只检查管理器当前的本地槽位，后者还要求显式给出归档摘要。

## 本次核对的组合

| 来宾样本（x86-64） | 已装包记录 | 对应的 OpenClash 0.48.002 | 来宾内核包版本 | 缺少的直接依赖 |
| --- | ---: | --- | --- | --- |
| iStoreOS 24.10.8-2026073111 | opkg，1041 条 | IPK · `all`，10 项声明 | 6.6.144 | `ruby`、`ruby-yaml` |
| iStoreOS 25.12.6-2026112721 | apk，1065 条 | APK v3 · `noarch`，11 项声明 | 6.12.112 | `ruby`、`ruby-yaml` |

两种包都声明了 `libc`、`dnsmasq-full`、`bash`、`curl`、`ca-bundle`、`ip-full`、`ruby`、`ruby-yaml`、`kmod-tun` 和 `unzip`。APK 还声明了 `luci-compat`。另按[该版本发布说明](https://github.com/vernesong/OpenClash/releases/tag/v0.48.002)的 Firewall4 路径加查 `firewall4` 本身及文档要求的包，两份样本的缺项仍是这两个 Ruby 包。这里不评估 iptables 路径。

两个插件包的大小与 SHA-256 均匹配 [GitHub 发布记录](https://api.github.com/repos/vernesong/OpenClash/releases/tags/v0.48.002)和[项目固定清单](../../internal/downloads/README.md#固定版本及校验依据)。没有独立验证发布者签名。OpenClash 源码仓库采用 [MIT 许可](https://github.com/vernesong/OpenClash/blob/v0.48.002/LICENSE)，不据此推断其他组件或数据文件的授权。

## 断网复核

使用普通用户、已就绪的本机 Go 1.24+ 和可信的只读缓存副本。从仓库根目录进行构建；编译输出请放在缓存之外。无需管理密钥、订阅或任何运行中的服务。

每次只看一个版本。准备该版管理器 `downloads` 目录的**离线副本**，包含 `local-rootfs-x86-64` 的当前索引、对应的[派生归档](../../docs/istoreos-offline.zh-CN.md#验证与边界)，以及 `openclash-ipk`（24）或 `openclash-apk`（25）的缓存包。不要使用生产 NAS 上正在变化的目录。两份原厂 `.img.gz`、原始 tar、普通 OpenWrt rootfs、自行重压缩的归档或已修改的实例都不在范围内。

```bash
export GOTOOLCHAIN=local GOPROXY=off
go build -trimpath -o ./dist/openclash-check ./cmd/openclash-check
./dist/openclash-check --cache-dir /绝对路径/25/downloads \
  --rootfs-sha256 2887079195931992968a1588d7f09f236a78d33fad6ec33452aae194c630c6ec
```

24 版请同时改为其独立目录和摘要 `bc958805ed17536399d07f9297b1dcdbf13d3b7c94744d42e791e3f4684008df`。这两个摘要对应 Go 1.27.5 的输出。若使用 Go 1.26.9，请从[两种工具链的固定表](../../docs/istoreos-offline.zh-CN.md#验证与边界)选取对应的**压缩包**摘要。两种输出逐版解压后完全一致，参数仍须与实际缓存压缩字节精确匹配。不能混用摘要或接受自行重压缩文件。两种压缩变体仅供命令和面板只读核对；不改变安装策略。

| 退出码 | 含义 |
| --- | --- |
| `3` | 输出 JSON，发现缺包或 APK 来宾密钥核验未通过。**两份真实样本的预期结果。** |
| `0` | 清单未发现缺项，或只查看帮助。不能据此判定可运行。 |
| `1` | 不支持的摘要、缓存缺失、校验失败、记录含混、取消或输出错误。不要继续推断兼容性。 |
| `2` | 参数错误。使用 `--help` 查看格式。 |

## 如何解读结果

报告中的 `scope: offline-inventory-only` 表示只核对离线清单及限定的 APK 元数据。面板的[“已缓存”](../../internal/downloads/README.md#故障与维护)只说明文件存在且大小符合要求；本工具另行核对插件包的摘要和声明。两者都不能证明插件已安装、核心已启动、订阅能更新或流量能转发。

- `verifiedArtifact` 只说明缓存中的插件字节与固定摘要、名称、版本、格式、架构和依赖声明相符。IPK 从两层 gzip/tar 中读取 `control`；APK 从 `ADBd` 中读取 [ADB 元数据](https://github.com/alpinelinux/apk-tools/blob/master/src/apk_adb.h)。解析器只针对这两个已核对的文件。
- `missingDeclared` 列出插件直接声明的缺项，`missingFirewall4` 列出 Firewall4 清单的缺项。**统计时按包名去重，不要把两个数组的长度相加。** 对每份样本，两个数组都只有 `ruby` 和 `ruby-yaml`，合计缺 2 个包名。另有 9 个间接缺项来自[独立索引核对](ruby.zh-CN.md)，不在这两个数组中。
- 工具从 `/usr/lib/opkg/status` 或 `/lib/apk/db/installed` 读取记录，按完整包名比对，不把文件名、依赖文本或虚拟提供项当作已装包。遇到双数据库、重复记录、异常状态或不匹配的架构会停止。
- `openClashRecord`、`mihomoRecord` 均为 `false`，表示两份来宾数据库中没有相应包名。它们不是核心文件或进程探测。独立检查两个插件的文件清单，也未找到上游约定的 `/etc/openclash/core/clash_meta`。断网且未另外备好可信核心和依赖时，首次使用应停在核验阶段，不要将“已缓存”显示成“已启动”。
- `guestKernelPackageVersion` 来自来宾的 `kernel` 包。LXC 共享 fnOS 内核，来宾中的 `kmod-tun`、`kmod-inet-diag`、`kmod-nft-tproxy` 记录无法证明宿主具备对应能力。勿将来宾模块加载到宿主。`notChecked` 列出本次没有验证的项目。
- `kernelPackageRecords` 只列出上面三个包中在根盘数据库有确切记录的包名。依赖页把记录与[最近一次宿主预检](../../internal/lxcprobe/README.md#firewall4-与-ipv4-策略路由)并列显示，不发起额外探测。预检快照在面板上保留不到两分钟，过期后需要刷新。TUN 节点可见不等于容器被允许打开它；宿主启用某个模块也不代表来宾规则或转发可用。命令行工具仍只读离线文件。

## 24 版依赖实包验签

普通清单不会访问软件源。24 版还可以选择**原生索引与实包核对**。需要以下两份本地副本：

- 同一份 24 版 `downloads` 缓存，除派生根盘、当前摘要指针、插件外，必须含管理器已[缓存的 11 个 IPK](../../internal/downloads/README.md#24-版-ruby-依赖组)。保留原缓存槽位名，不能用同名旧版凑数。
- [已复核的索引快照](ruby.zh-CN.md#24-版实包复验)原件 `24-packages-Packages` 和 `24-packages-Packages.sig`；文件须独立、普通、无链接。不能传入 URL、公钥、信任开关或任意索引文件名。快照滚动更新后重新审核，不改用未签名索引。

```bash
./dist/openclash-check --cache-dir /绝对路径/24/downloads \
  --rootfs-sha256 bc958805ed17536399d07f9297b1dcdbf13d3b7c94744d42e791e3f4684008df \
  --ruby24-index-dir /绝对路径/索引副本
```

程序从固定来宾归档核对完整的三把 opkg 公钥，只用已独立固定的 OpenWrt 24.10 文件验证整份 usign 索引签名。再逐项核对索引、缓存内容和控制字段中的包名、版本、架构、大小、文件摘要及依赖顺序。名称相同但版本、内容、依赖或签名不一致时退出 `1`，不输出半份结果。成功时 `guestIPKCheck` 含 `signerKeyID: d310c6f2833e97f7`、11 项 `matchedDependencies` 与 `matchedBytes: 1642580`，且 `installAuthorized: false`。两种已固定的 24 版压缩输出均可查；25 版 APK 不适用。

**实包匹配不等于装进了来宾。** 原始数据库仍缺 Ruby，所以成功完成这项核验时清单的退出码仍为 `3`。这既不是 OpenClash 插件或核心的发布者签名，也不是版本冲突、ABI 或运行状态检查。操作只反映当次读到的字节，不是可用于下次安装的授权凭证。

可选回归：将 `FNOS_OPENCLASH_RUBY24_CACHE` 设为上述完整缓存的绝对路径，`FNOS_OPENCLASH_INDEXES` 设为索引目录，再运行 `go test -count=1 -v -run '^TestPinnedRubyCommand$' ./cmd/openclash-check`，确认没有跳过测试。

## 25 版插件与来宾密钥

**即使补齐 Ruby 依赖，这份 APK 仍不能放行。** 25 版的 `guestAPKCheck` 显示 `keyCount: 3`、`signerKeyID: 6106a7dc78ca3a7f9de126f4b12ecc77`、`status: no-matching-guest-key`。这是插件签名记录自报的 ID，在这份来宾的三把公钥中没有对应项。不能据此判断签名本身无效、插件恶意或其他版本一定失败。24 版 IPK 不适用这项检查，不输出该字段。

只读核验限于固定的 25 版派生包，从 `/etc/apk/keys/` 读取原有的 `istore.pem`、`openwrt-25.12.pem` 和 `public-key.pem`。不取用本机公钥，也不接受额外密钥。按 apk-tools 3.0.5 的 [mbedTLS 公钥指纹](https://github.com/alpinelinux/apk-tools/blob/v3.0.5/src/crypto_mbedtls.c#L191-L209)和 [ADB v0 验签规则](https://github.com/alpinelinux/apk-tools/blob/v3.0.5/src/adb.c#L1301-L1385)，仅当 ID 命中时验证 P-256 元数据签名。命中但验签不通过是 `invalid-metadata-signature`；通过也只是 `metadata-signature-only`，没有核验包内数据块、固件信任根或发布者身份。来宾密钥缺失、重复、格式不符或签名结构不支持时停止，不降级为只检查包名。

发布前需要分别取得以下证据，不能互相替代：

1. 依赖包：按对应发行版的[已签名索引](ruby.zh-CN.md)核对每份实际包和架构，在隔离来宾中核对 ABI、冲突及事务结果。索引中的 11 个缺项不是 11 份已验证的安装包。
2. 插件：取得能由目标系统既有信任链验证的发布物，并独立核实发布者来源。[package 分支的固定清单](https://github.com/vernesong/OpenClash/blob/2cb7e9a9e42c414be889240f0758c803967e656b/master/checksums.txt)与发布记录和两份实际包相符，但[该提交](https://github.com/vernesong/OpenClash/commit/2cb7e9a9e42c414be889240f0758c803967e656b)未签名，[构建流程](https://github.com/vernesong/OpenClash/blob/v0.48.002/.github/workflows/compile_new_ipk.yml#L60-L165)还使用浮动 SDK、最新规则和前端依赖。同源散列不是独立构建证明。不要关闭验签或临时添加公钥。
3. 核心：独立固定版本、架构、文件摘要及可信签名或构建证明；[Mihomo v1.19.35](https://github.com/MetaCubeX/mihomo/blob/v1.19.35/.github/workflows/build.yml#L159-L245)从定制 Go 发布渠道选择编译器并嵌入当次时间；[OpenClash 的另一条构建路径](https://github.com/vernesong/OpenClash/blob/v0.48.002/.github/workflows/compile_meta_core.yml#L40-L64)则跟踪 Alpha 分支。两者不能混作一份可复核的二进制证明；源码签名不覆盖下载的核心。没有上述证据时，不安装、不运行，不把缓存标成可用。

## 缓存与来宾安装分开

管理器现在能[批量缓存或核对 24 版 11 个 Ruby 候选 IPK](../../internal/downloads/README.md#24-版-ruby-依赖组)。这不会改变离线清单的缺项。所有清单核验选项仍然只读。独立的 [`provision-lxc24` 本机管理员子命令](../../internal/openclashmeta/console.zh-CN.md)不接受路径、自动确认或信任覆盖选项，不与清单命令组合。它连接来宾安装适配器，但当前没有获准的插件、核心与签名组合，会在读取介质、日志或来宾前拒绝（退出码 1）。

## 回归测试

```bash
GOTOOLCHAIN=local GOPROXY=off go test -race -count=1 ./internal/openclashmeta ./cmd/openclash-check
```

默认使用合成数据。真实文件回归需要两个相互独立的缓存副本，分别放在同一私有目录下的 `24/downloads` 和 `25/downloads`。测试会核对记录总数、缺项、输出边界及目录和文件的 inode、大小、权限、mtime、ctime；普通读取可能影响 atime。

```bash
GOTOOLCHAIN=local GOPROXY=off FNOS_OPENCLASH_FIXTURES=/测试副本所在目录 \
  go test -count=1 -run TestPinnedOfflineCopies -v ./cmd/openclash-check
```

上例核对原始 Go 1.27.5 组合。若核对 Go 1.26.9 的两份衍生包，改用 `FNOS_OPENCLASH_GO1269_FIXTURES`；也可分别指定两个目录，同时检查四种确切组合。该变量只供测试使用，不影响命令或安装策略。

使用相同的测试目录，改跑 `go test -count=1 -run '^TestOpenClashInventory' -v ./cmd/router-manager` 可通过本地 HTTP 处理器复核认证、条目选择、返回结果和拒绝路径。测试使用内存请求，不启动监听服务，不代表飞牛网关、真实容器或来宾安装已验收。

另外可用[固定索引快照](ruby.zh-CN.md#核验依据)作正对照，把已独立核对摘要和分离签名的 25 版三个原始索引分别命名为 `25-packages-packages.adb`、`25-base-packages.adb`、`25-core-packages.adb`。测试要求三份 ADB 元数据签名均能由来宾内置的 OpenWrt 公钥验证，同时拒绝改动后的元数据和不匹配的 ID。此测试不联网、不修改快照，不对插件赋予索引的信任。

```bash
GOTOOLCHAIN=local GOPROXY=off FNOS_OPENCLASH_FIXTURES=/测试副本所在目录 \
  FNOS_OPENCLASH_SIGNED_INDEXES=/固定索引所在目录 \
  go test -count=1 -run TestPinnedGuestIndexSignatures -v ./internal/openclashmeta
```
