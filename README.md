# 飞牛旁路由管理器 · fnos-router

一个给飞牛 fnOS 用的 **LXC 旁路由预检与规划工具**。目标是让 iStoreOS 共享 NAS 的 Linux 内核，通过已有的 Open vSwitch（OVS）网桥取得独立局域网 IP，再由你选择哪些设备使用它。

> **当前是开发预览版，不是可用的旁路由。** FPK 可检查宿主环境、按需缓存文件、预览网络计划。不能创建或启动真实 LXC 容器、接桥、安装 OpenClash 或迁移容器。请勿把终端的网关或 DNS 改成预览中的地址。

![飞牛旁路由运行仪表盘：LXC 环境预检](docs/images/manager-preview.webp)

*真实管理程序的 Chromium 截屏，运行于隔离演示模式；画面不代表已接桥或开启代理。* [Linux 只读探测](docs/images/manager-readonly.webp) · [手机仪表盘](docs/images/manager-mobile.webp) · [深色仪表盘](docs/images/manager-dark.webp) · [OVS 计划预览](docs/images/ovs-plan-preview.webp)

**在飞牛里实际跑过吗？** 在隔离的 fnOS 1.2.1202 虚拟机上，应用中心完成了 [0.1.6 → 0.1.7 原位更新](docs/upgrade.zh-CN.md#版本记录)，原管理密钥可用，两份测试缓存完整保留。新版[只读换机核对单](docs/validation.zh-CN.md#017-更新后复测)可打开，但宿主预检仍只通过 5/13 项，网桥查询失败。这是未签名调试包的结果，不是正式安装版。

**容器启动过吗？** 在断网的 Debian 虚拟机上，[独立工具复测](docs/offline-incus.zh-CN.md#复测确认正常关机)完成了 OpenWrt 非特权容器的创建、启动和正常关机。容器只有回环接口；这不代表飞牛上已能运行 iStoreOS。

**接桥和换机验证到哪一步？** 在隔离 Debian 中实测了 [OVS 只读探测和 IP / MAC 冲突提示](docs/offline-ovsdb.zh-CN.md#第二轮真实内核接口与冲突预览)，没有上联或转发；另在离线副本上完成了一次 [OpenWrt 原生停机导出](docs/migration.md#第三轮只验证了原生导出)，原容器保持关机、身份不变。没有验证真正接桥、OpenClash 转发或导入恢复。

## 现在能做什么

| 操作 | 实际效果 |
| --- | --- |
| 查看运行仪表盘 | 显示管理器在线时长、最近探测时间、宿主能力和可读的 OVS 网桥。计划 IP 不等于已分配地址；LXC 预览不报告来宾运行、OpenClash 流量或备份历史。 |
| 调整显示 | 默认玻璃质感与大圆角，可跟随系统或手动选亮色、深色，并可降低透明度。面板在浏览器里只保存显示偏好，不保存管理密钥。 |
| 检查运行环境 | 只读检查原生 LXC 或已有的本机 Incus、命名空间、cgroup、OVS、TUN 和透明代理相关内核能力。权限不足时可能只得到“待确认”。 |
| 准备依赖 | 非演示模式可下载固定版本的 OpenWrt x86-64 rootfs、OpenClash 插件包，或导入自备的 rootfs。会写入应用私有缓存，不会安装。 |
| 预览网络 | 选择已存在的网桥，填写独立 MAC、静态 IPv4 或上游 DHCP 客户端参数，查看隔离步骤与缺项。不会修改宿主路由、DNS、DHCP 或网桥。 |
| 评估换机 | 「LXC 换机核对单」只读展示宿主预检、可见网桥和应用缓存。面板[不能跨设备恢复 iStoreOS 或 OpenClash](docs/migration.md)，KVM 归档也不适用于 LXC。 |

FPK 只带管理器、内嵌网页及飞牛集成文件，不带系统镜像、插件、代理核心、LXC 或 Incus。选用 **OpenWrt 并不会得到 iStoreOS**。当前没有内置可信的 iStoreOS 容器下载源。iStoreOS 的 `.img.gz` 是整盘固件，不能直接用作容器根文件系统。开发者可在 Linux 上[从两份固定版本固件离线准备测试归档](docs/istoreos-offline.zh-CN.md)，但尚未据此验证容器启动。

**OpenClash 还缺什么？** iStoreOS 24.10.8 和 25.12.6 的[已装包清单](cmd/openclash-check/README.md)都缺直接依赖 `ruby`、`ruby-yaml`。按[已验签的 OpenWrt 索引快照](cmd/openclash-check/ruby.zh-CN.md)追踪，两份样本各另缺 9 个间接依赖。这里只核对包名，未验证二进制兼容性、安装或运行。

## 不用 NAS，先看演示

在 Linux x86-64 和 Go 1.24+ 环境中，从项目根目录运行。用普通用户即可，无须安装虚拟化运行时、Node.js 或 fnpack。

```sh
demo=$(mktemp -d)
printf '演示目录：%s\n' "$demo"
go run ./cmd/router-manager --demo --runtime lxc \
  --listen 127.0.0.1:8975 --data-dir "$demo"
```

1. 在同一台电脑访问 <http://127.0.0.1:8975/>。在另一个本机终端读取上面输出目录里的 `management.key`，仅在面板输入它。
2. 打开「实例与网络」，选择模拟网桥、演示镜像和「由上游 DHCP 分配」，预览计划。**模拟结果不代表 NAS 可用**，也不会下载真实依赖。
3. 用 `Ctrl+C` 停止。目录仍保留管理密钥，勿上传或与其他模式共用。

## 在隔离的飞牛测试机上预检

目标为 x86-64，安装清单要求 fnOS ≥ 1.1.3100。未签名包只适合开发调试；请先看 [构建、校验与安装](packaging/fpk/README.md)，不要在承担家庭网络的设备上试装。

1. 校验自己构建的 FPK 与摘要。通过飞牛安装向导设置独立管理密钥，或留空让应用生成。
2. 管理员通过飞牛应用入口 `/app/fnos-router/` 打开面板。没有额外的 LAN 监听端口。密钥的授权读取方法见打包说明。
3. 先看「运行概览」。若运行时、网桥或内核能力缺失，记录检查结果并暂停网络规划，**不要为通过预检而给应用 root 权限**。
4. 若已有可核实的 OVS 网桥，可在「实例与网络」选择「暂不选择，仅预览网络」，先看地址比对和回退预案，不用下载 rootfs。即使选中缓存，**网络预览也不验证镜像**。
5. 需要准备文件时，再到「依赖」下载或导入。自备 rootfs 必须是 x86-64 `.tar.gz`，并提供最终上传文件的可信 SHA-256，不能填转换前的整盘摘要。

**验证边界：** 单元与竞态测试、浏览器演示、离线打包检查都不能证明 fnOS 网关、非特权容器、真实转发、资源占用或跨机恢复可用。[隔离网络验收](docs/network-and-acceptance.zh-CN.md)列出后续硬件测试要求，未测项不视为通过。

## 继续阅读

[文档目录与排障](docs/README.md) · [架构与数据范围](docs/architecture.zh-CN.md) · [开发、测试与 API](docs/development.zh-CN.md) · [迁移边界](docs/migration.md)
