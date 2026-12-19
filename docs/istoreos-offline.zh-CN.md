# 从固定版 iStoreOS 整盘固件准备离线测试归档

**这不是一键部署，也不是官方容器镜像。** [离线开发工具](../tools/istore-rootfs/main.go)只处理下表两份 x86-64 Legacy 原厂固件。它复用管理器的校验和解压逻辑，并使用 Debian 的 `sqfs2tar` 做用户态格式转换。不需要 root、挂载、回环块设备、Docker 或正在运行的 Incus。工具、第三方程序和固件都不放进 FPK。

## 手动管理员包：整盘镜像直接转容器 rootfs

手动管理员包不需要本工具：创建容器时选择已缓存的 `istoreos-x86-64`（25.12.6）或 `istoreos-24-x86-64`（24.10.8）系统盘镜像，本机 root 服务会重新校验大小与 SHA-256、定位 MBR 中的 squashfs 根分区并解压为容器 rootfs（缓存于 `/var/lib/fnos-router-lxc/rootfs`）。转换结果与本工具的共同点是**只取第二分区原厂 SquashFS**：没有第一分区启动盘与第三分区数据，容器根目录直接可写，因此**不能用 sysupgrade 升级**，升级请重新下载新镜像再创建容器。本页的独立验签结论与该转换无关：转换只校验发布清单固定的字节摘要。

## 先分清文件

- [iStoreOS 发布目录](https://fw.koolcenter.com/iStoreOS/x86_64/)中这两份 `.img.gz` 是整盘，并非现成的容器 rootfs。[iStore 软件中心](https://github.com/istoreos/istore)只是该系统的一个组件；安装到原版 OpenWrt 也不等同于完整 iStoreOS。
- 本工具只读第二分区中的原厂 SquashFS。它不包含第一分区的启动盘，也不包含第三分区的用户数据，**不能迁移已安装的 OpenClash、订阅或个人设置**。迁移既有实例应走[实例备份路线](migration.md)。
- 生成的 `.tar.gz` 只适合本地自备 rootfs 的格式验证。它没有 Incus 的 `metadata.yaml`，不是能直接恢复的实例或完整的 [Incus 镜像](https://linuxcontainers.org/incus/docs/main/reference/image_format/)。不能把磁盘或 SquashFS 改扩展名后直接导入。

## 可复核的输入

原厂压缩文件的大小、下载地址和 SHA-256 由[发布清单](../internal/downloads/catalog.go)固定，见[校验依据](../internal/downloads/README.md)。版本说明是滚动页面，不能用后来的内容自动更新旧版摘要。以下是从固定输入独立测得的中间值，不是上游对衍生包的签名。

| 清单 ID 与发行版 | 阶段 | 字节数 | SHA-256 |
| --- | --- | ---: | --- |
| `istoreos-x86-64` · [25.12.6-2026112721](https://fw.koolcenter.com/iStoreOS/x86_64/version.latest.v2) | SquashFS | 223673321 | `6bfef27bb74236deae1db76f1ef5a44f53e7fc13f5f467ba79120cf7619e4477` |
| 同上 | 原始 tar | 740765184 | `3ea8d1c8e0b6fa17145dc838ffc88aee511b2b597c36577b4f4d903f5977312b` |
| `istoreos-24-x86-64` · [24.10.8-2026073111](https://fw.koolcenter.com/iStoreOS/x86_64/version.latest) | SquashFS | 230567680 | `eb71c816421c1620df4f98ec9395faca9d6c943c2d1a34c12f9274251bc602a0` |
| 同上 | 原始 tar | 804098048 | `786230fd9cd90c2e6298e6a22247946448b2177513267cb318c89e376b59bf68` |

[iStoreOS 分区源码](https://github.com/istoreos/istoreos/blob/istoreos-25.12/scripts/gen_image_generic.sh)将 rootfs 放在第二分区。两份实际文件的 MBR 第二分区均从第 263168 个 512 字节扇区开始，长 524288 个扇区。工具只复制 [SquashFS 4 的 bytes_used](https://github.com/torvalds/linux/blob/v6.12/fs/squashfs/squashfs_fs.h) 对应的固定字节范围，校验其摘要，并读完整个 gzip 以检查流尾和磁盘长度。24.10 这一份原厂文件在 gzip 之后还有 532 字节 [FWx0 签名记录](https://github.com/openwrt/fwtool/blob/master/fwimage.h)，转换路径仅对该固定发布物核对整包及尾部摘要；没有独立认证签名者。自备磁盘仍拒绝额外尾部。

## 哪些来源做过独立验签

iStoreOS 两版和 [OpenClash 0.48.002 两个插件包](https://api.github.com/repos/vernesong/OpenClash/releases/tags/v0.48.002)核对的是发布源 SHA-256 与实际文件，并非全部做过独立签名验证。下面的 OpenPGP 复核只针对**另外一项**官方 OpenWrt 25.12.6 x86-64 rootfs；不能用它担保 iStoreOS 或第三方软件。管理器运行时本身依赖内置摘要，不下载或执行验签工具。

在独立目录备好 [OpenWrt 固定版目录](https://downloads.openwrt.org/releases/25.12.6/targets/x86/64/)的 `sha256sums`、`sha256sums.asc` 和 `openwrt-25.12.6-x86-64-rootfs.tar.gz`，以及 [OpenWrt 公钥库固定快照](https://github.com/openwrt/keyring/blob/fbae29d730f81c892f52e0ff00fe867444aeeae6/gpg/0x1D53D1877742E911.asc)中的原始公钥文件。本次用 `sqv` 验证了清单签名及主密钥指纹，再核对清单中的指定文件，未将该目录中其他文件列为已验证。

```bash
set -euo pipefail
signer=$(sqv --keyring 0x1D53D1877742E911.asc --signature-file sha256sums.asc sha256sums)
test "$signer" = 8A8BC12F46B836C0F9CDB36F1D53D1877742E911
name=openwrt-25.12.6-x86-64-rootfs.tar.gz
pin=$(awk -v file="*$name" '$2==file {print $1}' sha256sums)
test "$pin" = 55e52bb34de582a1ebe56bd50f94ff54ac7c77f5bca9cae807656d1930456da4
printf '%s  %s\n' "$pin" "$name" | sha256sum --check -
```

### 新装前只读核对 iStoreOS 来源

[离线诊断](../tools/istore-rootfs/source.go)仅检查上述原厂文件。先核对原文件名、长度和完整 SHA-256，再按固定发行版读取记录；不写盘、不联网、不接受自选公钥或时间。它不随 FPK 分发，不能用作[首盘授权](../cmd/router-lxc-seed/README.md)。

- **24.10.8-2026073111：**用尾部自带的公钥复算，证书自签和压缩镜像的 Ed25519 签名均与该键一致。此键来自同一文件，不能证明发布者身份。证书有效期从 2025-04-18 06:30:09 UTC 到 2026-04-18 06:30:09 UTC，早于该版发布日期就已失效。参见 [24.10 的构建步骤](https://github.com/istoreos/istoreos/blob/istoreos-24.10/include/image-commands.mk#L85-L92)、[ucert 版本](https://github.com/istoreos/istoreos/blob/istoreos-24.10/package/system/ucert/Makefile#L6-L10)和[对应的有效期检查](https://github.com/openwrt/ucert/blob/00b921d80ac0dc47339305d803f865ff43c56d63/ucert.c#L313-L327)。这不能推断固件的实际签署时刻。
- **25.12.6-2026112721：**固定镜像末尾无 FWx0 记录；这不代表其他渠道一定不存在分离签名。

用下文构建的 `prepare` 和同一组 `id`、`image`，不要传 `-out`。24 版复算原始 Ed25519 消息时需在开发机内存中保存约 230 MiB 的压缩镜像；25 版流式读取。

```bash
"$work/prepare" -stage audit-source -id "$id" -in "$image"
```

两版正常核对都会输出 `publisherVerified: false`、`firstDiskAuthorized: false`，并以 **3** 退出，表示来源未获独立认证；输入或记录不符为 1，用法错误为 2。不要将此命令与安装串联。下文的格式转换是独立实验，不改变核对结论。

## 本地复现

在普通 Linux x86-64 用户的可信私有目录进行。只使用未改动的官方固件、已安装的 Go 1.24+ 和可信软件源的 [Debian 13 squashfs-tools-ng 1.3.2-1](https://manpages.debian.org/trixie/squashfs-tools-ng/sqfs2tar.1.en.html)。实测使用 Debian 签名软件索引校验工具包，未执行固件中的任何程序。每次准备一个版本建议预留至少 4 GiB 可用磁盘，选支持硬链接的本地文件系统，避免把大文件放在内存盘。下例从仓库根目录执行，输出目录在仓库之外。

```bash
set -euo pipefail
umask 077
work=$(mktemp -d "$HOME/istore-audit.XXXXXXXX")
export TMPDIR="$work"
id=istoreos-x86-64
image="$HOME/Downloads/istoreos-25.12.6-2026112721-x86-64-squashfs-combined.img.gz"

GOTOOLCHAIN=local GOPROXY=off go build -o "$work/prepare" ./tools/istore-rootfs
"$work/prepare" -stage squashfs -id "$id" -in "$image" -out "$work/rootfs.squashfs"
sqfs2tar --no-skip --root-becomes . "$work/rootfs.squashfs" |
  "$work/prepare" -stage rootfs -id "$id" -in - -out "$work/staging.tar.gz"
```

对 24.10 单独新建目录，将 `id` 改为 `istoreos-24-x86-64`、文件改为 `istoreos-24.10.8-2026073111-x86-64-squashfs-combined.img.gz`。工具不会覆盖已有文件。转换器版本、参数或输入变动造成摘要不同时，应停止排查，不要重新写入未知摘要。中断后如留下 `.istore-stage-*`，先确认任务已退出并核对目录所有者，再清理本次测试的临时目录。

工具先按原始 tar 的大小和 SHA-256 验证私有副本，再逐条读写，不在宿主还原文件树。两版都只去掉设备节点 `dev/console`（字符设备 5:1），把 10 个指定程序从 04755 降为 0755；非 root 的改密、切换用户等行为可能改变。不接受新增设备、其他特权项目或条目数变化。生成后再由管理器按[容器 rootfs 规则](../internal/downloads/README.md)核验。

## 验证与边界

**同一 tar 可能得到不同的 gzip。** 两款固件分别经上文工具和 Debian `sqfs2tar` 1.3.2-1 转换，再用[官方 Go Linux amd64 工具链](https://go.dev/dl/) 1.27.5 和 1.26.9 从同一份原始 tar 构建。两次均使用 `gzip.BestSpeed`；每个版本的两个 gzip 流解压后做完整字节比较，内容完全相同，压缩字节不同。两个工具链归档本身的 SHA-256 分别为 `174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91` 与 `42d158b4d8f7b61ac0a830567c940a86098fb7aac52e467a5ebec03ef5cc2f8d`。下表只用于[只读核对](../cmd/openclash-check/README.md#断网复核)，不是默认下载清单、上游签名或来宾安装授权。

| 衍生归档 | Go | 压缩字节数 | 压缩包 SHA-256 |
| --- | --- | ---: | --- |
| 25.12.6 | 1.27.5 | 324349453 | `2887079195931992968a1588d7f09f236a78d33fad6ec33452aae194c630c6ec` |
| 25.12.6 | 1.26.9 | 317720377 | `f7b282ce1f7edecc57dadfc2c18f73a9675e24204b6c568977bbd42242d997fb` |
| 24.10.8 | 1.27.5 | 339934505 | `bc958805ed17536399d07f9297b1dcdbf13d3b7c94744d42e791e3f4684008df` |
| 24.10.8 | 1.26.9 | 333250442 | `64a32c1586786d95885df75d2aedad65f41f850e0db5252606fad53cc0bababb` |

| 系统 | 条目 | 衍生 tar 字节数 | 衍生 tar SHA-256（非 `.tar.gz` 摘要） | 冷备格式重编码字节数 |
| --- | ---: | ---: | --- | ---: |
| 25.12.6 | 8021 | 740764672 | `3804b722ae091f4420475121798a8eacab8a23a5b70b1a7bf43ff3d454c9e19c` | 740768768 |
| 24.10.8 | 10130 | 804097536 | `2ee5f3f9458b35f7de01a28d301b6e83fe317d0f93ff5c772b95e4b11edcdbb9` | 804099584 |

冷备列是**静态格式**结果：从固定衍生包读取文件，套用受管根盘的路径、类型、链接与容量限制，按冷备 PAX 格式写入临时归档并独立读回比较。它不是已签名的实例备份，也没有验证实际 UID/GID 映射、扩展属性、挂载、停机或重启。不要按压缩包大小填写冷备上限；实际实例请用[源端容量测量](../cmd/router-lxc-cold/README.md#源端)。在含 `24/downloads`、`25/downloads` 的独立本地缓存副本上可复测格式；每个档案须命中上表对应版本的一个压缩包摘要。

```bash
GOTOOLCHAIN=local GOPROXY=off FNOS_COLD_LAYOUT_FIXTURES=/测试副本所在目录 \
  go test -count=1 -run '^TestIStoreColdLayout$' -v ./internal/lxcportable
```

基础测试 `go test -race ./tools/istore-rootfs ./internal/downloads` 不联网。真实样本复验时，将上例 `sqfs2tar` 的原始输出另存为 `$work/raw.tar`（不是 gzip），执行：

```bash
ISTOREOS_25_FIXTURE="$image" ISTOREOS_25_RAW_TAR="$work/raw.tar" \
  go test ./tools/istore-rootfs -run TestOfficialInputs/25 -count=1 -v
```

24 版将变量名中的 `25` 与测试过滤条件中的 `/25` 一并换成 `24` 和 `/24`。测试会重新生成输出，验证 `Import → OpenRootFS` 和读回摘要，不会启动容器。

**不能直接接网。** 原厂网络、LAN DHCP 配置、dnsmasq、odhcpd 和其他启动服务未改动。需要在断网、非特权的测试实例中独立验证首次启动、控制台、地址分配、DNS、宿主内核能力和网络回滚。可对照 [Linux Containers 的 OpenWrt 构建定义](https://github.com/lxc/lxc-ci/blob/4e018d8a4e61858814a920e2821078d7a1ebe345/images/openwrt.yaml)审查差异，它不是 iStoreOS 兼容性保证。

两版均能看到 iStore 软件中心和 Firewall4 的软件清单，25 使用 apk、24 使用 opkg；未发现 OpenClash、Ruby 或 ruby-yaml。按 [OpenClash v0.48.002 的依赖说明](https://github.com/vernesong/OpenClash/blob/v0.48.002/README.md)，仅缓存插件不会安装依赖或提供 Mihomo 内核。来宾里即使有 kmod 包，LXC 仍共享 fnOS 内核，不能据此确认 TUN、TPROXY 等能力，更不能将来宾模块加载到 NAS。

[iStoreOS 主仓库](https://github.com/istoreos/istoreos/blob/istoreos-25.12/COPYING)标注 GPL-2.0-only，[OpenClash 主仓库](https://github.com/vernesong/OpenClash/blob/v0.48.002/LICENSE)为 MIT。各组件、商标及其他文件仍受各自条款约束。本仓库只提供工具和校验记录，不分发原厂固件、衍生归档或 OpenClash。

### 24.10.8 启动前审查

**只读观察，未执行来宾程序。** `/sbin/init` 有容器判断，但启动链仍包含特殊挂载和 `kmodloader`（S10）、`block mount`（S11）及有条件的 `rmmod`（S25）。`99-default_network` 找不到 `eth` 接口就返回。QuickStart、Docker、LinkEase 均有启动链接，Docker 配置引用 `docker0`。S45 调用 `is-opkg arch` 和 `link_meta`，不足以判断开机是否联网下载。

**待验证。** 容器共享测试宿主内核，挂载或模块操作可能被拒；即使只在容器内生成 `docker0` 网桥，也不符合仅有 `lo` 的条件。保留非特权、无网卡、仅受管根盘的隔离，不开放模块权限或透传设备。下一轮 Debian Incus 停机复测只用 OpenWrt，不加入原版 iStoreOS。模拟和 OpenWrt 实测均不能证明 iStoreOS 兼容。

### 有现成的 iStoreOS 容器镜像吗？

截至 2026-12-13，在核对的公开来源中，**未找到同时满足本次条件且已验签的 iStoreOS x86-64 成品或经验证的启动方案**：非特权、默认断网（仅 `lo`）、只用宿主已加载的模块、不透传设备、不启动 Docker 和 LinkEase。

- [Linux Containers 的构建定义](https://github.com/lxc/lxc-ci/blob/4e018d8a4e61858814a920e2821078d7a1ebe345/images/openwrt.yaml#L1-L10)使用普通 OpenWrt，可以参考来源校验，不代表 iStoreOS 通过了同样的测试。
- [Jeafly 的 Unraid 模板](https://github.com/Jeafly/unraid_lxc_iStoreOS/blob/05cb8c0f1f0c6b95e22bc6c8782cacffdc161a6e/lxc_container_template.xml#L1-L10)标注的是 `openwrt` 24。关闭实例自启不等于断网或停用来宾服务。
- [tonc 的 25.12.6 版本](https://github.com/tonc/istoreos/blob/0f0be9cc48366de86c4f95b1d7cc201ca27a582b/README.md#L5-L21)标注可用于 PVE LXC，但其 [rootfs 来自 EFI 整盘的分区再打包](https://github.com/tonc/istoreos/blob/0f0be9cc48366de86c4f95b1d7cc201ca27a582b/process_image.sh#L96-L134)，不能据此认定是已验签的非特权镜像。
- **优先复用上游构建能力。** iStoreOS 源码中已有 [ImageBuilder 包清单和服务控制](https://github.com/istoreos/istoreos/blob/d981564d7e2fd77612a948f983dc4815c374f888/target/imagebuilder/files/Makefile#L44-L64)及 [rootfs.tar.gz 目标](https://github.com/istoreos/istoreos/blob/d981564d7e2fd77612a948f983dc4815c374f888/include/image.mk#L372-L377)。[发布目录](https://fw.koolcenter.com/iStoreOS/ib/x86_64/)列有 SHA-256 清单，不能代替签名。适用版本、发行签名和实际启动行为仍须独立验证。

## x86-64 ImageBuilder：构建前先验什么

**目前停在来源核验。** 下面是 [25.12.6 的 20261127 发布记录](https://github.com/istoreos/istoreos/discussions/3094)对应的通用包单与本地固件对照，不是精简版的构建报告。未下载或执行构建器，未启动 iStoreOS。

### 已核对的两份小文件

2026-12-13（UTC）读取[官方滚动目录](https://fw.koolcenter.com/iStoreOS/ib/x86_64/)；以下摘要固定当时的内容。文件名不带版本，不能拿日后同名文件替换。

| 文件 | 字节数 | SHA-256 | 含义 |
| --- | ---: | --- | --- |
| [sha256sums](https://fw.koolcenter.com/iStoreOS/ib/x86_64/sha256sums) | 215 | `9bdca44678a6697bddd403c50abeb74c74a5c1fac63eba456e8cf3ac4c921a15` | 实测；两行，每行是 64 个十六进制字符、一个空格、星号和精确文件名 |
| [istoreos-x86-64-generic.manifest](https://fw.koolcenter.com/iStoreOS/ib/x86_64/istoreos-x86-64-generic.manifest) | 32408 | `a6f432dbd331d88b35bc2b348cc11346fd505416eb34d4cb812420c56a68eaa2` | 实测，与第一份清单中的对应项一致 |
| `istoreos-imagebuilder-x86-64.Linux-x86_64.tar.zst` | 未测 | `aba79d516e3f5a0f59e328e502fb6a893b23a460b9cbc61b2c1652d39c81a010` | 仅转录清单值，未核对构建器本体 |

从上文核对过摘要的 25.12.6 派生归档读取 `/etc/openwrt_release`（修订号 `2026112721`）与 `/lib/apk/db/installed`。按包名排序，将每条记录的 `P:`、`V:` 写成 `包名 - 版本` 加 LF，1,065 条无重名，重建结果与上述 manifest 长度和摘要相同。**这只说明包名和版本一致**，不认证包内容、构建器或签名者。

### 后续验收清单（待验证）

- [ ] **来源。** 目录未见可独立复核的发行签名。须从独立可信渠道确认 iStoreOS 签名者和公钥指纹，按上游指定格式验原始清单签名，再逐一核对唯一同名项、大小、摘要、目标架构和版本。包索引及依赖也要单独验签并固定版本。有未确认项就不运行构建器。[OpenWrt 同版目录](https://downloads.openwrt.org/releases/25.12.6/targets/x86/64/)中的 OpenPGP `.asc`、usign `.sig` 不能替 iStoreOS 作证。
- [ ] **包与依赖。** 保留配置、预期清单与实际输出包库，逐项比对差异。原厂依赖链包括 `luci-app-dockerman → dockerd → containerd → runc`、`luci-app-linkease → linkease`、`luci-app-quickstart → quickstart`。核对语言包和依赖是否将它们带回，另验 iStore 软件中心所需依赖仍完整。
- [ ] **服务。** [禁用参数只处理符合条件的初始化脚本](https://github.com/istoreos/istoreos/blob/d981564d7e2fd77612a948f983dc4815c374f888/include/rootfs.mk#L104-L113)。Docker、LinkEase、QuickStart 应移除或证明持续停用。除自启链接外，原厂 `quickstart` 包还提供 `S93startdhns` 的目标脚本，`09-quickstart` 升级分支会尝试重新启用服务；`istoreos-files` 另带 `99_docker_nat_fw4` 和 `41_uhttpd_proxy_linkease`。核查首次启动、重启及升级后的进程、监听、网络规则与代理残留，不能只看包名。
- [ ] **隔离。** 仅在另行批准的[离线测试环境](offline-incus.zh-CN.md)验证。非特权、禁止嵌套、仅受管根盘与 `lo`，不透传设备，不挂载宿主目录，不装卸内核模块。核对共享内核能力、初始化完成及正常关机；多出内部网桥或需要增权就停止，不据此宣称 OVS、OpenClash 或 fnOS 可用。
- [ ] **迁移。** 构建包不含个人数据。按[实例迁移验收](migration.md)，用合成配置与测试文件做冷备、验签，再以新身份断网恢复，逐项比对内容摘要、权限和持久化结果，确认原实例不变。缺少受限恢复能力时保持未通过。
