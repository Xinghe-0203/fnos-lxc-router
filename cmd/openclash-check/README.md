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
| `3` | 输出 JSON，发现缺项。**两份真实样本的预期结果。** |
| `0` | 清单未发现缺项，或只查看帮助。不能据此判定可运行。 |
| `1` | 不支持的摘要、缓存缺失、校验失败、记录含混、取消或输出错误。不要继续推断兼容性。 |
| `2` | 参数错误。使用 `--help` 查看格式。 |

## 如何解读结果

报告中的 `scope: offline-inventory-only` 表示只核对离线清单。面板的[“已缓存”](../../internal/downloads/README.md#故障与维护)只说明文件存在且大小符合要求；本工具另行核对插件包的摘要和声明。两者都不能证明插件已安装、核心已启动、订阅能更新或流量能转发。

- `verifiedArtifact` 只说明缓存中的插件字节与固定摘要、名称、版本、格式、架构和依赖声明相符。IPK 从两层 gzip/tar 中读取 `control`；APK 从 `ADBd` 中读取 [ADB 元数据](https://github.com/alpinelinux/apk-tools/blob/master/src/apk_adb.h)。解析器只针对这两个已核对的文件。
- `missingDeclared` 列出插件直接声明的缺项，`missingFirewall4` 列出 Firewall4 清单的缺项。**统计时按包名去重，不要把两个数组的长度相加。** 对每份样本，两个数组都只有 `ruby` 和 `ruby-yaml`，合计缺 2 个包名。另有 9 个间接缺项来自[独立索引核对](ruby.zh-CN.md)，不在这两个数组中。
- 工具从 `/usr/lib/opkg/status` 或 `/lib/apk/db/installed` 读取记录，按完整包名比对，不把文件名、依赖文本或虚拟提供项当作已装包。遇到双数据库、重复记录、异常状态或不匹配的架构会停止。
- `openClashRecord`、`mihomoRecord` 均为 `false`，表示两份来宾数据库中没有相应包名。它们不是核心文件或进程探测。独立检查两个插件的文件清单，也未找到上游约定的 `/etc/openclash/core/clash_meta`。断网且未另外备好可信核心和依赖时，首次使用应停在核验阶段，不要将“已缓存”显示成“已启动”。
- `guestKernelPackageVersion` 来自来宾的 `kernel` 包。LXC 共享 fnOS 内核，来宾中的 `kmod-tun`、`kmod-inet-diag`、`kmod-nft-tproxy` 记录无法证明宿主具备对应能力。勿将来宾模块加载到宿主。`notChecked` 列出本次没有验证的项目。

## 回归测试

```bash
GOTOOLCHAIN=local GOPROXY=off go test -race -count=1 ./internal/openclashmeta ./cmd/openclash-check
```

默认使用合成数据。真实文件回归需要两个相互独立的缓存副本，分别放在同一私有目录下的 `24/downloads` 和 `25/downloads`。测试会核对记录总数、缺项、输出边界及目录和文件的 inode、大小、权限、mtime、ctime；普通读取可能影响 atime。

```bash
GOTOOLCHAIN=local GOPROXY=off FNOS_OPENCLASH_FIXTURES=/测试副本所在目录 \
  go test -count=1 -run TestPinnedOfflineCopies -v ./cmd/openclash-check
```
