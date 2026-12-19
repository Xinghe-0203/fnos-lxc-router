# Ruby 还带来哪些依赖

[离线命令](README.md)在两份原始来宾清单中都看到了两个直接缺项：`ruby`、`ruby-yaml`。再查对应版本的 OpenWrt 官方 x86-64 仓库索引，按包名逐层比对，每份样本还缺 **9 个间接依赖，共 11 个包名**。这个数字包含前面的 2 个，不包括 OpenClash 插件和 Mihomo 核心。

这是一次独立的索引核验，不是运行时的安装计划。`openclash-check` 可以[核对 24 版离线签名索引与实际 IPK](README.md#24-版依赖实包验签)，不在线解析软件源，也不替代来宾原生依赖求解器。

## 两个版本不能混用

| 固定 iStoreOS 样本 | Ruby 包族版本 | Ruby 共享库 | YAML 库 |
| --- | --- | --- | --- |
| 24.10.8-2026073111 · opkg | `3.3.14-r2` | `libruby3.3` | `libyaml 0.2.5-r1` |
| 25.12.6-2026112721 · apk | `3.4.13-r1` | `libruby3.4` | `libyaml 0.2.5-r2` |

两份索引中，这条依赖链涉及的候选包架构都是 `x86_64`。OpenClash 插件的 `all` 或 `noarch` 标记并不适用于整套依赖。

| 从哪里引入 | 该层新增且来宾尚未记录的包名 |
| --- | --- |
| OpenClash 插件直接声明 | `ruby`、`ruby-yaml` |
| `ruby` | 对应版本的 `libruby3.3` 或 `libruby3.4` |
| `ruby-yaml` | `ruby-pstore`、`ruby-psych` |
| `ruby-pstore` | `ruby-digest`、`ruby-enc` |
| `ruby-psych` | `ruby-bigdecimal`、`ruby-date`、`ruby-stringio`、`libyaml`；它也依赖 `ruby-enc`，上行已计 |

计算从两个直接缺项开始。读取 opkg 的 `Depends` 或 APK 的 `ADBI_PI_DEPENDS`，遇到已装的同名记录就停止向下展开，同名依赖只计一次。来宾已有 `libc`、`libgmp10`、`libpthread`、`librt` 和 `zlib`。没有验证来宾已有库的完好性、二进制接口兼容性、包冲突或其他软件源的替代项。24 版的 11 份 IPK 已另行核对原件，未运行；25 版仍只核对索引。

**索引时间很重要。** 两个来宾的默认发行源使用镜像站，复核只取 OpenWrt 官方站上相同发行号和架构的索引。下列 `base` 和 `packages` 是核验时的滚动版本，比两份固件都新。不能据此还原固件发布日的依赖，也不能保证镜像站内容同步。例如两份来宾记录的 `zlib` 都是 `1.3.1-r1`，而两个 `base` 索引都是 `1.3.2-r2`。这不直接说明必须升级或一定不兼容。24 版来宾有 `libc 1.2.5-r4`；本次已签名的 24 版 `core` 索引未列同名记录，未用目录中的文件名替代签名证据。

## 核验依据

2026-12-13 UTC 核对了 6 份原始索引及其同名 `.asc` 分离签名。12 月 16 日更新了其中的 24.10.8 packages 索引，重新核验分离签名和 11 项依赖顺序；其他 5 行仍是原快照，不代表同一次构建。下表日期是 HTTP `Last-Modified` 的 UTC 日期，不代表每个包的构建时间。链接只指向索引，不指向程序文件。滚动索引刷新后，链接可能不再提供下表这批字节。

| 索引 | 日期（UTC） | SHA-256 |
| --- | --- | --- |
| [24.10.8 packages](https://downloads.openwrt.org/releases/24.10.8/packages/x86_64/packages/Packages) | 2026-12-14 | `ed5bd9e01b991092231b411ea8fabb93bdb8ba557890a087bf8296398d97da65` |
| [24.10.8 base](https://downloads.openwrt.org/releases/24.10.8/packages/x86_64/base/Packages) | 2026-12-11 | `06c954a1218b317cc73c870915ff689a47c47d15d4ae2f639f79af9585a4f43f` |
| [24.10.8 core](https://downloads.openwrt.org/releases/24.10.8/targets/x86/64/packages/Packages) | 2026-07-25 | `63b854c716ae6ed4641e3284910c3feb13bbcac9db0dd0bf8f565259d2bad006` |
| [25.12.6 packages](https://downloads.openwrt.org/releases/25.12.6/packages/x86_64/packages/packages.adb) | 2026-12-12 | `489a2df58f787e40778b7ea4b71b6d5b49fe20008740da84969f5282cfdf5608` |
| [25.12.6 base](https://downloads.openwrt.org/releases/25.12.6/packages/x86_64/base/packages.adb) | 2026-12-12 | `828bd46ef68eefb6c2946706cf365bbfeda9e146785cc68bdc499e64b6c57e44` |
| [25.12.6 core](https://downloads.openwrt.org/releases/25.12.6/targets/x86/64/packages/packages.adb) | 2026-10-18 | `e02db5e65f73e48359cc4fc75e8995d021ab392548d978d2cea8ed89c33c395c` |

六份分离签名都通过了 `sqv` 验证，对应[固定提交中的 OpenWrt 公钥](https://github.com/openwrt/keyring/blob/fbae29d730f81c892f52e0ff00fe867444aeeae6/gpg/0x1D53D1877742E911.asc)，主密钥指纹为 `8A8BC12F46B836C0F9CDB36F1D53D1877742E911`。这项验签只覆盖表中索引，不覆盖 iStoreOS 固件、派生归档、OpenClash 插件或任何单独的软件包。

## 24 版实包复验

OpenWrt 的软件源会原名重建。与 12 月 11 日相比，11 个包的名称、版本、架构均相同，整包 SHA-256 全变了。例如 `ruby_3.3.14-r2_x86_64.ipk` 前后都是 2,549 字节，不能凭文件名、大小或旧确认复用。使用[当前清单](../../internal/downloads/README.md#固定版本及校验依据)核对了 11 份实包，共 1,642,580 字节。9 份包的 `Description` 跨多行；只对匹配固定摘要和大小的 Ruby 依赖接受此末尾描述格式，不折叠包名、版本、架构、依赖，也不放宽插件和核心检查。

维护者先按下节用独立的 OpenPGP 公钥核对索引，再将同一份原始 `Packages` 和 [Packages.sig](https://downloads.openwrt.org/releases/24.10.8/packages/x86_64/packages/Packages.sig) 保存为 `24-packages-Packages` 和 `24-packages-Packages.sig`。手工复验时，12 月 14 日的 [Packages.asc](https://downloads.openwrt.org/releases/24.10.8/packages/x86_64/packages/Packages.asc) 和 `.sig` 文件摘要分别是 `2de8da2d9302e450eb0c9e20fd978cbb6d23798a7b1e512a38640130201740de`、`046f23ceea5cb8a5e0a542d1ab925a99be9cf4379d48c51f335465d87339775f`。

用原文件名将 11 个 IPK 放到另一个私有目录，执行：

```bash
GOTOOLCHAIN=local GOPROXY=off \
  FNOS_OPENCLASH_INDEXES=/本地索引目录 FNOS_RUBY24_IPKS=/本地实包目录 \
  go test -race -count=1 -v -run '^Test(Ruby24IndexSnapshot|GuestRuby24OfficialMedia)$' \
    ./internal/downloads ./internal/openclashmeta
```

第一项复验[独立固定的 24.10 usign 公钥](https://github.com/openwrt/keyring/blob/fbae29d730f81c892f52e0ff00fe867444aeeae6/usign/d310c6f2833e97f7)对完整索引的 Ed25519 签名，并逐项核对 11 个文件的名称、版本、架构、长度、摘要和依赖顺序。第二项在临时缓存按实际导入、读回和介质校验路径核对 IPK；核心和插件槽仍为测试替身。须确认两个测试都实际通过而非跳过。无来宾安装、服务启动或网络流量。两种签名都不为 iStoreOS 固件、OpenClash 或 Mihomo 作证。

## 仅用本地副本复核

把对应文件的 SHA-256 与上表逐一核对。例：在存有索引、同名签名和上述可信公钥的私有目录，用以下方法复核其中一份；其余五份分别替换文件名。若摘要或签名不符，停止使用该快照的结论。

```bash
set -eu
file=24-packages-Packages
sha256sum "$file"
signer=$(sqv --keyring 0x1D53D1877742E911.asc "$file.asc" "$file")
test "$signer" = 8A8BC12F46B836C0F9CDB36F1D53D1877742E911
```

[可选测试](../../internal/openclashmeta/ruby_snapshot_linux_test.go)只需两份 `packages` 索引，分别命名为 `24-packages-Packages`、`25-packages-packages.adb`，以及[两套只读来宾缓存](README.md#回归测试)。`base` 和 `core` 只用于上面的预装版本比对。测试只核对固定索引摘要、重读来宾已装包记录并计算缺项，不联网、不替代上面的独立验签。

```bash
GOTOOLCHAIN=local GOPROXY=off \
  FNOS_OPENCLASH_INDEXES=/本地索引目录 \
  FNOS_OPENCLASH_FIXTURES=/只读缓存副本所在目录 \
  go test -count=1 -v -run TestPinnedRubyIndexes ./internal/openclashmeta
```
