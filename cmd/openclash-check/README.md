# OpenClash 离线依赖核验

**两份 iStoreOS 样本都缺 `ruby` 和 `ruby-yaml`。** 这是直接依赖的比对结果。按本次[独立核对的 OpenWrt 索引快照](ruby.zh-CN.md)，每份样本另缺 9 个间接依赖。把 OpenClash 插件放进缓存不会补齐这些包，也不能证明客体能运行代理。

`openclash-check` 是独立的 Linux 开发工具，不随 FPK 分发。它仅从一份现有缓存副本读取数据，不访问软件源，不写入或修复缓存，不执行安装脚本、固件或核心。

## 本次核对的组合

| 来宾样本（x86-64） | 已装包记录 | 对应的 OpenClash 0.48.002 | 来宾内核包版本 | 缺少的直接依赖 |
| --- | ---: | --- | --- | --- |
| iStoreOS 24.10.8-2026073111 | opkg，1041 条 | IPK · `all`，10 项声明 | 6.6.144 | `ruby`、`ruby-yaml` |
| iStoreOS 25.12.6-2026112721 | apk，1065 条 | APK v3 · `noarch`，11 项声明 | 6.12.112 | `ruby`、`ruby-yaml` |

两种包都声明了 `libc`、`dnsmasq-full`、`bash`、`curl`、`ca-bundle`、`ip-full`、`ruby`、`ruby-yaml`、`kmod-tun` 和 `unzip`。APK 还声明了 `luci-compat`。另按[该版本发布说明](https://github.com/vernesong/OpenClash/releases/tag/v0.48.002)的 Firewall4 路径加查 `firewall4` 本身及文档要求的包，两份样本的缺项仍是这两个 Ruby 包。这里不评估 iptables 路径。

两个插件包的大小与 SHA-256 均匹配 [GitHub 发布记录](https://api.github.com/repos/vernesong/OpenClash/releases/tags/v0.48.002)和[项目固定清单](../../internal/downloads/README.md#固定版本及校验依据)。没有独立验证发布者签名。OpenClash 源码仓库采用 [MIT 许可](https://github.com/vernesong/OpenClash/blob/v0.48.002/LICENSE)，不据此推断其他组件或数据文件的授权。

## 断网复核

使用普通用户、已就绪的本机 Go 1.24+ 和可信的只读缓存副本。从仓库根目录进行构建；编译输出请放在缓存之外。无需管理密钥、订阅或任何运行中的服务。

每次只看一个版本。准备该版管理器 `downloads` 目录的**离线副本**，包含 `local-rootfs-x86-64` 的当前索引、对应的[派生归档](../../docs/istoreos-offline.zh-CN.md#验证与边界)，以及 `openclash-ipk`（24）或 `openclash-apk`（25）的缓存包。不要使用生产 NAS 上正在变化的目录。两份原厂 `.img.gz`、原始 tar、普通 OpenWrt rootfs、重压缩的归档或已修改的实例都不在范围内。

```bash
export GOTOOLCHAIN=local GOPROXY=off
go build -trimpath -o ./dist/openclash-check ./cmd/openclash-check
./dist/openclash-check --cache-dir /绝对路径/25/downloads \
  --rootfs-sha256 2887079195931992968a1588d7f09f236a78d33fad6ec33452aae194c630c6ec
```

24 版请同时改为其独立目录和摘要 `bc958805ed17536399d07f9297b1dcdbf13d3b7c94744d42e791e3f4684008df`。摘要针对本项目用 Go 1.27.5 生成的压缩字节，不是原厂整盘摘要。参数用于选择已审查的样本，不能用任意摘要增加白名单。不同 Go 版本的压缩结果可能不同。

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

## 25 版插件与来宾密钥

**即使补齐 Ruby 依赖，这份 APK 仍不能放行。** 25 版的 `guestAPKCheck` 显示 `keyCount: 3`、`signerKeyID: 6106a7dc78ca3a7f9de126f4b12ecc77`、`status: no-matching-guest-key`。这是插件签名记录自报的 ID，在这份来宾的三把公钥中没有对应项。不能据此判断签名本身无效、插件恶意或其他版本一定失败。24 版 IPK 不适用这项检查，不输出该字段。

只读核验限于固定的 25 版派生包，从 `/etc/apk/keys/` 读取原有的 `istore.pem`、`openwrt-25.12.pem` 和 `public-key.pem`。不取用本机公钥，也不接受额外密钥。按 apk-tools 3.0.5 的 [mbedTLS 公钥指纹](https://github.com/alpinelinux/apk-tools/blob/v3.0.5/src/crypto_mbedtls.c#L191-L209)和 [ADB v0 验签规则](https://github.com/alpinelinux/apk-tools/blob/v3.0.5/src/adb.c#L1301-L1385)，仅当 ID 命中时验证 P-256 元数据签名。命中但验签不通过是 `invalid-metadata-signature`；通过也只是 `metadata-signature-only`，没有核验包内数据块、固件信任根或发布者身份。来宾密钥缺失、重复、格式不符或签名结构不支持时停止，不降级为只检查包名。

发布前需要分别取得以下证据，不能互相替代：

1. 依赖包：按对应发行版的[已签名索引](ruby.zh-CN.md)核对每份实际包和架构，在隔离来宾中核对 ABI、冲突及事务结果。索引中的 11 个缺项不是 11 份已验证的安装包。
2. 插件：取得能由目标系统既有信任链验证的发布物，并独立核实发布者来源。[OpenClash 构建流程](https://github.com/vernesong/OpenClash/blob/v0.48.002/.github/workflows/compile_new_ipk.yml#L192-L235)列出的散列不足以补上这条链。不要关闭验签或临时添加公钥。
3. 核心：独立固定版本、架构、文件摘要及可信签名或构建证明；[Mihomo 构建流程](https://github.com/MetaCubeX/mihomo/blob/bc76c13/.github/workflows/build.yml#L310-L350)生成的同源校验和不是独立认证。没有上述证据时，不安装、不运行，不把缓存标成可用。

## 缓存与来宾安装分开

管理器现在能[批量缓存或核对 24 版 11 个 Ruby 候选 IPK](../../internal/downloads/README.md#24-版-ruby-依赖组)。这不会改变离线清单的缺项。独立的[来宾一次性交接代码](../../internal/openclashmeta/provision.zh-CN.md)没有启用；当前没有获准的插件、核心与签名组合。此命令仍是只读工具，不提供安装或信任覆盖选项。

## 回归测试

```bash
GOTOOLCHAIN=local GOPROXY=off go test -race -count=1 ./internal/openclashmeta ./cmd/openclash-check
```

默认使用合成数据。真实文件回归需要两个相互独立的缓存副本，分别放在同一私有目录下的 `24/downloads` 和 `25/downloads`。测试会核对记录总数、缺项、输出边界及目录和文件的 inode、大小、权限、mtime、ctime；普通读取可能影响 atime。

```bash
GOTOOLCHAIN=local GOPROXY=off FNOS_OPENCLASH_FIXTURES=/测试副本所在目录 \
  go test -count=1 -run TestPinnedOfflineCopies -v ./cmd/openclash-check
```

另外可用[固定索引快照](ruby.zh-CN.md#核验依据)作正对照，把已独立核对摘要和分离签名的 25 版三个原始索引分别命名为 `25-packages-packages.adb`、`25-base-packages.adb`、`25-core-packages.adb`。测试要求三份 ADB 元数据签名均能由来宾内置的 OpenWrt 公钥验证，同时拒绝改动后的元数据和不匹配的 ID。此测试不联网、不修改快照，不对插件赋予索引的信任。

```bash
GOTOOLCHAIN=local GOPROXY=off FNOS_OPENCLASH_FIXTURES=/测试副本所在目录 \
  FNOS_OPENCLASH_SIGNED_INDEXES=/固定索引所在目录 \
  go test -count=1 -run TestPinnedGuestIndexSignatures -v ./internal/openclashmeta
```
