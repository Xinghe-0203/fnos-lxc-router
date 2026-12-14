# 依赖缓存：来源、校验与离线导入

管理器只缓存文件。安装 FPK、启动管理器或打开清单时不访问发布站点；下载由管理员触发。**已缓存不等于已安装，也不等于 NAS 能运行该文件。** 软件包不随 FPK 分发，不执行下载的脚本，不挂载镜像，不改宿主网络。

## 先选对文件

| 用途 | 条目 ID | 接受的文件 | 边界 |
| --- | --- | --- | --- |
| LXC 预览 | `openwrt-rootfs-x86-64` | OpenWrt x86-64 `rootfs.tar.gz` | 共享宿主内核的用户空间，不是 iStoreOS。 |
| LXC 自备 | `local-rootfs-x86-64` | 自行准备的 x86-64 `.tar.gz` | 可用于保存自建 iStoreOS rootfs，必须提供可信摘要。尚未验证容器启动。 |
| KVM 原型 | `istoreos-x86-64`、`istoreos-24-x86-64` | iStoreOS Legacy BIOS `.img.gz` | 包含 MBR 的整盘固件，不能当作容器 rootfs。 |
| KVM 自备 | `local-x86-64`、`local-raw-x86-64` | 分别是 `.img.gz`、`.img` | 不接受 GPT 保护分区或 EFI 专用镜像。 |
| 来宾插件 | `openclash-ipk`、`openclash-apk` | LuCI 插件包 | 在来宾中按实际包管理器选择 opkg 或 apk。不是完整代理内核、订阅或宿主依赖。 |

目前核对的 [iStoreOS 固件目录](https://fw.koolcenter.com/iStoreOS/x86_64/)提供磁盘镜像；[ImageBuilder 摘要清单](https://fw.koolcenter.com/iStoreOS/ib/x86_64/sha256sums)中的构建工具不是可直接导入的运行时 rootfs。没有将第三方容器包标记为官方 iStoreOS。LXC 共享 NAS 内核；即使文件校验通过，也仍需独立验证容器权限、OVS、TUN、nftables 和透明代理能力。

### 易混淆的三种文件

- **容器根文件系统**：例如 [OpenWrt 官方 x86-64 目录](https://downloads.openwrt.org/releases/25.12.6/targets/x86/64/)中的 `rootfs.tar.gz`。同目录的 `generic-targz-rootfs.tar.gz` 是另一份文件，摘要不能通用。安装 [iStore 软件中心](https://github.com/istoreos/istore)也不等于换成 iStoreOS 发行版。
- **Incus 镜像**：[上游定义](https://linuxcontainers.org/incus/docs/main/reference/image_format/)要求镜像元数据。统一镜像里含 `metadata.yaml` 和 `rootfs/`；拆分镜像则把元数据和根文件系统分开提供。只有根文件系统不等于已有完整镜像，更不证明来宾可以启动。
- **已用实例的备份**：应覆盖安装后的持久数据及必要配置，参见[恢复清单](../../docs/migration.md)。不能把下载缓存当成运行实例的备份，也不能把备份塞进“离线导入镜像”来恢复设置。

## 24 版 Ruby 依赖组

LXC 面板「依赖」里展开 **OpenWrt 24.10.8 · Ruby 依赖**。一次可缓存 11 个 x86_64 IPK（合计 1,642,649 字节），也可只核对本地文件。它们是[固定索引快照](../../cmd/openclash-check/ruby.zh-CN.md)中补齐 iStoreOS 24.10.8 原始清单缺项的候选文件，**不是为 25 版准备的 APK**。24 版来宾已有库的 ABI 和冲突仍需来宾包管理器独立检查。

- 从已验签的 `24-packages-Packages` 固定文件名、大小和整包 SHA-256，见 [ruby24.go](ruby24.go)。这里没有取得 11 个真实二进制做兼容性测试。上游滚动源可能已撤下旧文件；失败不换版本，不关闭校验。
- 显式缓存按顺序处理，失败时保留此前校验成功项。手动重试会先复核旧文件；只做整组核对时既不修复，也不下载。结果按文件逐一读取，不是原子快照，不作为安装许可。
- 两项操作仅在非演示 LXC 模式通过现有管理员认证后接受无请求体、无查询参数的 `POST /api/v1/dependency-sets/openwrt-24-ruby/download` 或 `/verify`。前者返回任务编号，后者返回每个固定文件的 `matched`、`missing`、`mismatch` 或 `unreadable`。已有单项导入接口接受固定 ID。
- 本组不含 OpenClash、Mihomo 或订阅。缓存操作不读写来宾，不启动插件、不装软件，不为 [插件及核心信任缺口](../../cmd/openclash-check/README.md)放行。

## 校验已有缓存

在非演示面板的「依赖」中，点击固定发布物旁的「校验缓存」。管理器会从本地重新读取文件，核对大小和 SHA-256。根文件系统还会复核归档结构，系统盘会检查 gzip 和 MBR；IPK、APK 不做包内结构验证。结果只适用于本次读取，不等于验签、安装或运行成功。自备文件不参与这项固定摘要校验。

每次只校验一个文件，期间同一条目不能下载、导入或删除。请求设有 2 分钟超时；断开或超时后，若没收到成功结果，请重新核对。校验不会访问发布站点、覆盖或自动修复缓存。提示摘要不符时，不要使用该文件；请核实来源及版本后再重新导入。

## 固定版本及校验依据

下表为文件本身的字节数与 SHA-256（压缩文件不先解压）。[catalog.go](catalog.go) 中的 `releases()` 是运行时唯一来源。上游的滚动版本说明可能已经指向别的版本，应用不会在安装或下载时读取它来替换摘要。

| 发布依据 | 条目 ID | 版本 | 字节数 | SHA-256 |
| --- | --- | --- | ---: | --- |
| [OpenWrt x86-64 rootfs](https://downloads.openwrt.org/releases/25.12.6/targets/x86/64/sha256sums) | `openwrt-rootfs-x86-64` | 25.12.6 | 4828527 | `55e52bb34de582a1ebe56bd50f94ff54ac7c77f5bca9cae807656d1930456da4` |
| [iStoreOS 25 Legacy](https://fw.koolcenter.com/iStoreOS/x86_64/version.latest.v2) | `istoreos-x86-64` | 25.12.6-2026112721 | 234296378 | `da562d907bd3fbbece1a9dc54eccec74031f81a3ce7ee73ac588f8223bfda32f` |
| [iStoreOS 24 Legacy](https://fw.koolcenter.com/iStoreOS/x86_64/version.latest) | `istoreos-24-x86-64` | 24.10.8-2026073111 | 241428616 | `2ce609e2625f9ba67723ec29b0b509baa300c6b74f528596490d950909e09a9c` |
| [OpenClash IPK](https://api.github.com/repos/vernesong/OpenClash/releases/tags/v0.48.002) | `openclash-ipk` | 0.48.002 | 10710754 | `f3f0d0514553aea8d542c62dc52ac26d1f79dbda24204280f1cb8ea7fff71e9e` |
| [OpenClash APK](https://api.github.com/repos/vernesong/OpenClash/releases/tags/v0.48.002) | `openclash-apk` | 0.48.002 | 10702048 | `f7ebbd43f9be15c5e6df26e5d0c03d50d0bb8f7fa4cc0d2c2bf048b08c0b155b` |
| OpenWrt 24.10.8 · libruby3.3 | `owrt24-libruby3-3` | 3.3.14-r2 | 1391343 | `a9a8450a9cd948728cad71662d8ac4aa00f15cf7260de9bbf1765cef5df695f2` |
| OpenWrt 24.10.8 · libyaml | `owrt24-libyaml` | 0.2.5-r1 | 42303 | `ef81f5c420ee4dce419552229d633e9662c0706a9c01f56f5347bcef59ee93b4` |
| OpenWrt 24.10.8 · ruby | `owrt24-ruby` | 3.3.14-r2 | 2549 | `9b873245d9d5b3f5138c773d7979e4a772774301304ac064636fe4ae7c1fc2e5` |
| OpenWrt 24.10.8 · ruby-bigdecimal | `owrt24-ruby-bigdecimal` | 3.3.14-r2 | 43772 | `33516da86b15cb4cff92334edd288fe51bd7e3aad68bcc079c9ff5166dfba09c` |
| OpenWrt 24.10.8 · ruby-date | `owrt24-ruby-date` | 3.3.14-r2 | 64409 | `8cae77180919cb23393a9fc48d667157b878e3b7e09ce118e1a4908be8fd5c9b` |
| OpenWrt 24.10.8 · ruby-digest | `owrt24-ruby-digest` | 3.3.14-r2 | 25805 | `a3cee4196c9a39b8ae5c1d0b807a8d6fa90b202f1b2977150e5ddbbdc6636f03` |
| OpenWrt 24.10.8 · ruby-enc | `owrt24-ruby-enc` | 3.3.14-r2 | 10560 | `6f16b8c356290b8848321a415fa8be0a3a5db830575d915624e19d1b3f2c653c` |
| OpenWrt 24.10.8 · ruby-stringio | `owrt24-ruby-stringio` | 3.3.14-r2 | 13368 | `ff579958ebdc64a171a77b2f7ec14d22df6083c588f7efa6307b1c7d6bcad4c0` |
| OpenWrt 24.10.8 · ruby-pstore | `owrt24-ruby-pstore` | 3.3.14-r2 | 7936 | `12b58e13937c665a49a11d3da88aeaeb21627522886fafec36215c491c79a95d` |
| OpenWrt 24.10.8 · ruby-psych | `owrt24-ruby-psych` | 3.3.14-r2 | 35212 | `e3c7931713ae8e6525d521c30f2cbb593abf8a3a7522962e5af7511d137ff771` |
| OpenWrt 24.10.8 · ruby-yaml | `owrt24-ruby-yaml` | 3.3.14-r2 | 5392 | `ad2399d681134b55217c713a61da184bc0c94249bbe681192bc61fca38bd188a` |

[OpenWrt](https://github.com/openwrt/openwrt/blob/v25.12.6/COPYING) 与 [iStoreOS](https://github.com/istoreos/istoreos/blob/istoreos-25.12/COPYING) 的主仓库 COPYING 标注 GPL-2.0-only，其他组件可能使用不同许可证；[OpenClash v0.48.002](https://github.com/vernesong/OpenClash/blob/v0.48.002/LICENSE) 主仓库为 MIT。不要据此推断第三方包、代理内核或数据文件的许可范围。

在仓库根目录可离线重跑面板回调与整组核对回归：`node --test tests/ruby_cache_ui.js` 和 `GOPROXY=off go test -race -run TestRuby24 ./internal/downloads ./cmd/router-manager`。如设置 `FNOS_OPENCLASH_INDEXES` 为本地索引目录的绝对路径，还会复核 11 项固定清单与上述快照的文件名、大小、摘要和依赖顺序；该测试本身不替代独立验签。网络接口使用进程内合成应答，并未获取真实二进制。

### 摘要一致和来源验签是两种检查

- **OpenWrt 25.12.6 x86-64 rootfs**：维护者在独立环境以[固定版官方公钥](https://github.com/openwrt/keyring/blob/fbae29d730f81c892f52e0ff00fe867444aeeae6/gpg/0x1D53D1877742E911.asc)核对 [`sha256sums.asc`](https://downloads.openwrt.org/releases/25.12.6/targets/x86/64/sha256sums.asc) 对摘要清单的签名，主密钥指纹为 `8A8BC12F46B836C0F9CDB36F1D53D1877742E911`。再用清单中指定文件的摘要核对原件。此结论不扩展到同目录的其它文件。
- **两版 iStoreOS 和两个 OpenClash 插件包**：核对固定发布摘要和文件字节，未独立验证发布者签名。iStoreOS 24 固件中的签名记录、文件扩展名和下载成功都不能替代验签。插件未在来宾安装。
- **运行中的管理器**使用固定清单，不自动下载公钥或执行验签工具；自备衍生归档的摘要也不代表上游为它签名。可查阅[iStoreOS 离线准备和来源边界](../../docs/istoreos-offline.zh-CN.md)。

## 如何离线导入

1. 先从可信发布记录或自己的受控构建环境取得预期的 64 位十六进制 SHA-256。对下载后才拿到的未知文件自行计算摘要，只能检查后续传输是否改变文件，不能证明来源安全。
2. 在 Linux 用 `sha256sum 文件名`，或在 PowerShell 用 `Get-FileHash -Algorithm SHA256 文件名`，将本地结果与预期值核对。对 `.tar.gz` 或 `.img.gz` 计算压缩包本身的摘要。
3. 在非演示模式选择对应的离线条目，提交原始文件和摘要。接口是已授权的 `POST /api/v1/dependencies/{id}/import`，请求体为文件原始字节，摘要放在 `X-Artifact-SHA256`，不是 multipart。若导入官方条目，仍必须匹配内置大小和摘要，不能用请求头覆盖。

`.tar.gz` 和 `.img.gz` 上限各 512 MiB；磁盘解压或原始镜像上限 8 GiB。HTTP 层和网关还可能限制单次上传大小。来宾软件包上限 32 MiB，且必须与固定版本大小完全相同。

### 容器 rootfs 的检查范围

官方与自备 rootfs 在写入前以及通过 `OpenRootFS` 或 `Path` 使用前，都会在同一个文件描述符上核对 SHA-256 和归档结构。只读压缩流，不释放文件、不挂载、不执行来宾代码。

- 接受一个 gzip 数据流，校验 CRC 和长度。tar 必须以两个空块结束，之后只允许不超过 1 MiB、按 512 字节对齐的全零填充。解压后总计不超过 2 GiB，单文件不超过 512 MiB，最多 65,536 个条目。单次读取头信息上限 64 KiB，头信息和条目间填充累计上限 128 MiB，名称和链接总计上限 8 MiB。
- 只接受普通文件、目录和软链接。路径按来宾根目录解释，允许 `./etc/os-release → ../usr/lib/os-release` 和 `/tmp/resolv.conf` 等来宾目标。拒绝绝对条目名、重复路径、越界、穿过软链接的条目、循环或过深的链接、设备、硬链接、稀疏文件、setuid/setgid 和扩展属性。UID/GID 范围为 0–65535。
- 需要常规文件 `etc/openwrt_release` 中的发行标识（OpenWrt 或 iStoreOS）、`DISTRIB_TARGET=x86/64` 和 `DISTRIB_ARCH=x86_64`。`bin/sh`、`sbin/init` 允许通过链接指向有执行位的 x86-64 ELF 文件头。自制的脚本式 init、其他发行版及不同架构不在支持范围内。
- **通过的是格式检查，不是安全认证或启动验证。** 发行标识及 ELF 头可以伪造。未来导入器仍须验证来源、将访问限制在全新的来宾根目录、独立检查映射和运行权限，不能直接在宿主上解包。该接口也不是 Incus 实例迁移包导入器。
- 升级不会自动删除旧缓存。“已缓存”只表示文件存在且大小符合限制。旧版仅检查 gzip 文件头的缓存可保留，但不符合新规则时会拒绝使用。导入校验失败不会覆盖原文件；重新导入通过检查的文件才会替换旧版本。

## 故障与维护

- **下载失败**：仅请求清单内固定 HTTPS 地址，允许 OpenClash 官方 GitHub 发布页向发布资源 CDN 跳转一次。若上游路径变更、发生二次跳转或网络超时，先核对上游，再选离线导入；不要取消校验。
- **摘要不符**：核对版本、架构、文件名、压缩格式和大小。不要将报错中的文件摘要直接写回清单。替换版本时由维护者核实发布信息、签名或可信摘要及实际文件，再同步更新 URL、大小、摘要与本文表格。
- **缓存状态**：`Catalog` 只检查是否存在以及大小，不对大文件反复计算摘要。`OpenRootFS`、`Extract` 和 `Path` 使用前重新校验。前两者通过同一文件描述符读取；调用方须关闭 `OpenRootFS` 返回的文件，`Extract` 写入失败须丢弃临时磁盘。
- **并发与中断**：一个私有目录只运行一个管理器。同一条目不能同时写入或删除。核验完成后才在同目录改名；本地条目以独立摘要指针切换版本。普通失败或取消会清理临时文件，突然断电仍可能留下未引用文件。缓存不是备份，实例盘和迁移包必须分目录保存。离线上传调用方负责中断阻塞的请求体。
- **验证范围**：从仓库根目录执行 `go test -race ./internal/downloads` 与 `go vet ./internal/downloads`。测试使用临时目录、合成镜像和本地 TLS 服务，不下载固件，不启动来宾，不连接真实 NAS。另可用已核对的官方文件运行离线复验：`OPENWRT_ROOTFS_FIXTURE=/绝对路径/openwrt-25.12.6-x86-64-rootfs.tar.gz go test ./internal/downloads -run TestOfficialOpenWrtRootFS -count=1 -v`。
