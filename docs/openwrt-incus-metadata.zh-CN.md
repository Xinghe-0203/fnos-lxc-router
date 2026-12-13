# 复现离线 OpenWrt 的 Incus 元数据

这里复现的是[独立 Debian 实验](offline-incus.zh-CN.md#首次实测debian-上离线启动-openwrt)使用的 444 字节元数据。**官方签名覆盖的是 OpenWrt 的摘要清单，不是这份元数据或组合镜像。** 这也不是 iStoreOS、完整实例备份或 FPK。

先按[独立 OpenPGP 复核步骤](istoreos-offline.zh-CN.md#哪些来源做过独立验签)验证 OpenWrt 25.12.6 x86-64 原始 rootfs，再用普通用户在 Linux 仓库根目录操作。仅需带有 `lzma` 的 Python 3 和支持硬链接的本地文件系统。输入、输出都应位于本人控制的可信目录。

```bash
set -euo pipefail
rootfs="$HOME/Downloads/openwrt-25.12.6-x86-64-rootfs.tar.gz"
out=$(mktemp -d)
python3 -OB tools/openwrt-incus-metadata.py "$rootfs" "$out"
sha256sum "$rootfs" "$out/incus.tar.xz"
cat "$out/incus.tar.xz" "$rootfs" | sha256sum
```

[工具源码](../tools/openwrt-incus-metadata.py)固定核对原包大小与 SHA-256，**不代替验签**。它只读原包，不解压、不改写；仅向本人所有的 `0700` 目录新建 `incus.tar.xz`，不覆盖已有目标。若本机压缩结果不同，工具停止而不是接受新指纹。

| 核对项 | SHA-256 |
| --- | --- |
| OpenWrt 原包（4,828,527 字节） | `55e52bb34de582a1ebe56bd50f94ff54ac7c77f5bca9cae807656d1930456da4` |
| 本地元数据 | `b9743ed83da6d51e2b525a893af9395d215cf05646f1b6ff29c6655852520e5d` |
| 组合指纹（先元数据，后原包，按顺序连续计算） | `34c923402d05e06935affcfde85839a8e098eedb1bbd9bac7d59a0dca9727006` |

元数据仅含 `metadata.yaml` 和 `templates/loopback.tpl`，不含命令或脚本。模板仅在首次创建且 `/etc/config/network` 缺失时写入回环配置 `lo / 127.0.0.1/8`。**它本身不隔离网络**：原版服务仍可能启动，必须由外部隔离环境与受限项目阻止添加网卡。工具不下载、导入、注册或启动任何镜像，不联系 Incus，也不随 FPK 发布。

[离线回归](../tests/test_openwrt_metadata.py)：`python3 -OB tests/test_openwrt_metadata.py`。若已独立验签，另运行 `OPENWRT_25_ROOTFS="$rootfs" python3 -OB tests/test_openwrt_metadata.py`，用真样本比对原包、元数据及组合指纹。
