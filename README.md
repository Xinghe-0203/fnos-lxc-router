# 飞牛旁路由管理器

**让飞牛 NAS 承载一台有独立局域网 IP 的旁路由。** 项目采用非特权 LXC，复用飞牛的 Linux 内核，面向 iStoreOS 与 OpenClash。网络设计复用已有的 Open vSwitch（OVS）网桥，按设备选择是否走旁路由，不要求改全家的默认网关。迁移设计将来宾配置与数据同目标设备的网桥、地址分开，换机时可以重新核对网络，而不必重配来宾里的全部设置。

> **生产发布尚未放行。** 当前没有经过签名和完整验收的正式 FPK。不要在承担上网的 NAS 安装调试包，也不要把局域网设备的网关或 DNS 指向测试地址。下表列出什么已实测、什么还不能用。

## 能力与验收

| 能力 | 已验证和待验 |
| --- | --- |
| 飞牛管理后台 | 隔离 x86-64 fnOS 虚拟机验证了历史调试包的安装、原位升级、密钥与缓存保留。面板显示真实采集结果和最近刷新时间，数据过期或未探测时直接提示。当前源码的全部入口、权限、重装和回退仍待实测。 |
| LXC 创建与启停 | 独立 Debian 虚拟机曾用 Incus 验证非特权 OpenWrt 的无网卡启停。当前原生 LXC 源码另加了[一次性本机 root 核对助手](docs/native-review.zh-CN.md)，网页保持非 root；端到端仅完成离线模拟，[本机准备工具](cmd/router-lxc-seed/README.md)已离线验证固定版本 OpenWrt 根文件系统的制作和回读，实际飞牛上的准备、创建和启停仍待验。 |
| 独立 IP、接桥与回退 | 已隔离测试 OVS 只读检查、IP/MAC 冲突提示和断开端口的到期撤回。飞牛上的实际接桥、单终端 DNS、转发和故障回退未通过验收。 |
| iStoreOS / OpenClash | 管理器可检查和缓存列出的依赖，不会自动安装。离线核对已识别样本缺失的依赖；还没有验证 iStoreOS 容器启动、OpenClash 核心运行、规则生效或订阅更新。 |
| 备份与换机 | 隔离 OpenWrt 已验证停机原生导出；原生 LXC 的[本机签名冷备工具](cmd/router-lxc-cold/README.md)已在临时目录完成导出、验签和恢复读回，尚未接入面板。跨设备导入、启动、配置及数据回读仍待验收。 |

FPK 不打包固件、插件、代理核心或虚拟化运行时。固定来源的依赖按需下载，或由管理员离线导入并核对摘要。OpenWrt 与 iStoreOS 不是同一个系统；iStoreOS 的整盘固件也不能直接当作 LXC 根文件系统。详见[依赖管理](internal/downloads/README.md)、[iStoreOS 离线准备](docs/istoreos-offline.zh-CN.md)和 [OpenClash 依赖核对](cmd/openclash-check/README.md)。

## 运行界面

![飞牛旁路由管理器：隔离 fnOS 测试机的仪表盘](docs/images/fnos-vm-dashboard-0.1.4.webp)

*上图来自隔离 fnOS 虚拟机的历史调试包，展示管理界面，不代表旁路由已接网。* [深色实拍](docs/images/fnos-vm-dark-0.1.5.png) · [窄屏实拍](docs/images/fnos-vm-mobile320-0.1.5.png)

仪表盘把管理服务、宿主环境、网桥、应用缓存分开显示。OpenClash 有安装包缓存，不等于来宾里的插件已安装或正在运行。界面支持浅色、深色和降低透明度，浏览器只保留显示偏好，不保存管理密钥。

## 安装与维护

1. **正式部署**：等签名 FPK 与对应验收记录发布后，再按支持范围部署。当前没有正式安装入口。历史测试只覆盖隔离的 x86-64 fnOS，不据此宣称支持 ARM 或实体设备。
2. **隔离测试**：开发者按[构建与校验说明](packaging/fpk/README.md)准备测试包，只在隔离环境安装。用飞牛管理员入口打开，设置独立管理密钥，不开放额外局域网端口。先查[隔离验收手册](docs/fnos-lxc-acceptance.zh-CN.md)。新的[原生 LXC 本机核对](docs/native-review.zh-CN.md)默认关闭；历史 [Incus 离线工具](docs/offline-incus.zh-CN.md#断网启停与安装的边界)是独立入口，不由网页调用。
3. **升级或回退**：先核对原包版本、摘要和独立备份，再按[升级与恢复手册](docs/upgrade.zh-CN.md)操作。没有本次正常停机回执时，不自动覆盖或卸载。旧调试包不能直接套用新版本的停机结论。
4. **接网与换机**：以[网络验收顺序](docs/network-and-acceptance.zh-CN.md)和[迁移与回退手册](docs/migration.md)为准，先断网核对，再做单终端试接。验签通过不是恢复成功，也不能代替目标设备上的数据回读。

[使用与维护手册](docs/README.md) · [逐轮实测记录](docs/validation.zh-CN.md) · [架构与权限](docs/architecture.zh-CN.md) · [源码构建、测试及本机演示](docs/development.zh-CN.md)
