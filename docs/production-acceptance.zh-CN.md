# 生产发布验收单

**结论：不放行。** [候选 `6f5fef8`](https://github.com/Xinghe-0203/fnos-lxc-router/commit/6f5fef80ffbf45aabce6be35077daf2d9b99eef8) 的 [源代码 CI](https://github.com/Xinghe-0203/fnos-lxc-router/actions/runs/49370444149) 已通过；在云端以两种不同的构建权限掩码生成无签名 FPK，归档权限与助手载荷核对通过。这不是应用中心验签或飞牛安装结果。候选包含 [root 本机根盘准备工具](../cmd/router-lxc-seed/README.md)、[独立 root 核对入口](native-review.zh-CN.md)和 [OVS 只读预检](../internal/lxcnic/activation.zh-CN.md)。网页面板以普通包账户运行，预检不接网。飞牛上的原生启停、实际转发和换机恢复仍未验证；请勿把家庭网关或 DNS 指向候选地址。

**后续源码验证：** [OVS 接入与撤回事务候选 `b04906d`](https://github.com/Xinghe-0203/fnos-lxc-router/commit/b04906d6f05610c5ea16f436ca809b97cb387c17) 的 [CI](https://github.com/Xinghe-0203/fnos-lxc-router/actions/runs/49388565570) 已通过。另用 OVS 3.5.0 的内存引擎验证了原子提交、冲突拒绝和撤回，未连接网桥或来宾。这是[离线事务编码](../internal/lxcnic/activation.zh-CN.md#已实现的离线事务编码)，没有发送入口，不能计为接网、故障回退或已装包证据。此提交未生成新的签名 FPK。

## 先辨认操作入口

| 在哪里操作 | 能做什么 | 到哪一步必须停 |
| --- | --- | --- |
| 飞牛管理员桌面 | [包用户](https://github.com/Xinghe-0203/fnos-lxc-router/blob/2bf714788e51c89e32c0acda647487dc860b61e3/packaging/fpk/src/config/privilege#L2)按固定的 LXC 模式[启动管理器](https://github.com/Xinghe-0203/fnos-lxc-router/blob/2bf714788e51c89e32c0acda647487dc860b61e3/packaging/fpk/src/cmd/main#L217-L219)，API 还需[独立管理密钥](https://github.com/Xinghe-0203/fnos-lxc-router/blob/2bf714788e51c89e32c0acda647487dc860b61e3/cmd/router-manager/http.go#L159-L192)。[圆角半透明仪表盘](https://github.com/Xinghe-0203/fnos-lxc-router/blob/2bf714788e51c89e32c0acda647487dc860b61e3/internal/panel/static/style.css#L192-L212)显示管理服务、宿主检查、缓存与数据时效。 | [LXC 表单](https://github.com/Xinghe-0203/fnos-lxc-router/blob/2bf714788e51c89e32c0acda647487dc860b61e3/internal/panel/static/app.js#L1353-L1367)只生成网络计划；[换机页](https://github.com/Xinghe-0203/fnos-lxc-router/blob/2bf714788e51c89e32c0acda647487dc860b61e3/internal/panel/static/app.js#L579-L592)只核对本机。没有实际来宾 IP 或转发结果。 |
| 面板「依赖」 | 按[固定清单](https://github.com/Xinghe-0203/fnos-lxc-router/blob/2bf714788e51c89e32c0acda647487dc860b61e3/internal/downloads/catalog.go#L61-L89)下载并校验 OpenWrt rootfs 和 OpenClash 插件包，或导入自备 rootfs。 | [导入只写缓存](https://github.com/Xinghe-0203/fnos-lxc-router/blob/2bf714788e51c89e32c0acda647487dc860b61e3/internal/panel/static/app.js#L1375-L1388)。[LXC 页面不列整盘镜像](https://github.com/Xinghe-0203/fnos-lxc-router/blob/2bf714788e51c89e32c0acda647487dc860b61e3/internal/panel/static/app.js#L823-L840)；[iStoreOS 派生包](istoreos-offline.zh-CN.md)不是可直接启动的 Incus 镜像，也不含旧机数据。 |
| 本机管理员原生 LXC 工具 | `router-lxc-seed` 准备新的 OpenWrt 根盘；`router-lxc-review` 对同一隔离实例逐次核准创建、启动和正常停止；两者不在 FPK 内。 | [隔离验收](fnos-lxc-acceptance.zh-CN.md)仍待执行。不能用 OpenWrt 代替 iStoreOS，不能用 OVS 预检或下载缓存代替转发和 OpenClash 运行实测。 |
| 独立 KVM 实验 | [创建、导出、导入的开关](https://github.com/Xinghe-0203/fnos-lxc-router/blob/2bf714788e51c89e32c0acda647487dc860b61e3/cmd/router-manager/http.go#L222)仅适用于 KVM 演示或显式开启的实验模式。真实操作核对[归属与设备](https://github.com/Xinghe-0203/fnos-lxc-router/blob/2bf714788e51c89e32c0acda647487dc860b61e3/internal/runtimevm/domain.go#L270-L281)。 | [导入副本](https://github.com/Xinghe-0203/fnos-lxc-router/blob/2bf714788e51c89e32c0acda647487dc860b61e3/cmd/router-manager/http.go#L1061-L1079)仍待网络或固件复核。不是 LXC 恢复；[LXC 模式拒绝执行开关](https://github.com/Xinghe-0203/fnos-lxc-router/blob/2bf714788e51c89e32c0acda647487dc860b61e3/cmd/router-manager/main.go#L35-L43)。 |
| 本机管理员离线工具 | [router-offline](https://github.com/Xinghe-0203/fnos-lxc-router/blob/2bf714788e51c89e32c0acda647487dc860b61e3/cmd/router-offline/main_linux.go#L21-L31)仅对受管实例执行断网创建、核查、启停与对账。启停时核对[归属标记](https://github.com/Xinghe-0203/fnos-lxc-router/blob/2bf714788e51c89e32c0acda647487dc860b61e3/internal/incuslocal/record_linux.go#L102-L112)和独立 UUID。 | [当前只允许根盘](https://github.com/Xinghe-0203/fnos-lxc-router/blob/2bf714788e51c89e32c0acda647487dc860b61e3/internal/incuslocal/policy_linux.go#L203-L225)，不带网卡、TUN 或额外卷。[router-verify](../cmd/router-verify/README.md)只验包。两者均不是面板操作。 |

## 放行顺序与交接

| 阶段 | 可交付证据 | 失败或缺证时 |
| --- | --- | --- |
| 离线准备（可并行） | 同一提交的单测、构建、无签名 FPK 验包；插件出处和可信根确认 | 可以继续修复和回归，不制作生产标签 |
| 原生 LXC 断网验收 | 同一轮飞牛环境与同一包摘要，记录无网卡创建、启动、重启及正常停止 | 原虚拟机退出不明时不启动下一轮 |
| OVS 隔离接入与撤回 | 在始终禁止转发的条件下，观察实际接桥、正常撤回与断线后的回退；独立确认隔离仍在、管理路径可达、宿主路由及 DNS 不变 | 预检、内存事务测试和回执只读核对均不能替代实际接桥；未通过不得引入客户端 |
| 单客户端旁路由 | 单独获准后，才证明来宾独立地址、指定私有目标的实际转发、DNS 和故障回退 | 不改宿主默认路由或 DNS，不把家用终端指向候选路由 |
| 冷迁移与升级 | 目标重新选择地址，数据指纹相符；升级失败时能保住数据并按流程恢复 | 保存源机和备份，不拼接不同轮次的通过记录 |
| 正式签名与最终复测 | 持证人签名，平台验证，使用同一签名包复跑首装、核心功能和回滚 | 仅交接候选与缺项，不称作生产包 |

## 按顺序验收

以下是待办，不是实测结果。仅限获准的隔离测试虚拟机，硬件验收需另行授权。开发验证通过后，由持证人按[签名流程](../packaging/fpk/README.md)办理正式签名。载荷比对不能验签，须由平台校验**同一份最终 FPK**，再用它重跑全套产品验收。

- [ ] **测试机维护者：先确认上一轮退出。** [冷启动记录](validation.zh-CN.md#018-隔离副本冷启动服务自动恢复桌面入口未确认)仍缺完整关机证据。按[退出核对单](vm-closeout.zh-CN.md)核实同轮来宾正常关机、虚拟机进程与控制器正常退出、两份租约释放。缺一项就不再开机，不动原盘或锁。
- [ ] **发布与界面：验证实际安装包。** 在应用中心核对首装、冷启桌面入口、权限拒绝、浅深色与减少透明度、窄屏大字、过期数据提示。另用不同版本号和独立确认字段，验证停机、升级、失败回退和独立测试副本上的卸载重装。
- [ ] **运行时：在飞牛验证面板到受限执行器。** 先按[调试包与本机工具配对](helper-pair.zh-CN.md)核对同一份装包和独立助手。按[隔离验收流程](fnos-lxc-acceptance.zh-CN.md)先用可信 OpenWrt 根文件系统实测原生非特权 LXC 的断网创建、启动、运行状态独立读回和正常关机，后续验证重启与异常对账。不给包用户宿主运行时的管理权限。[Debian / Incus 的历史实测](offline-incus.zh-CN.md)不替代原生 LXC 验收；iStoreOS 整盘镜像不可当作容器根文件系统。
- [ ] **依赖：从空缓存走完按需获取和安装。** FPK 不夹带固件或第三方依赖。核对[缺失包](../cmd/openclash-check/ruby.zh-CN.md)、[插件信任与核心来源](../cmd/openclash-check/README.md)，再验证来宾内安装、核心启动、规则加载和重启。25 版样本的 APK 签名者 ID 未匹配来宾公钥，不跳过验签。
- [ ] **OVS：先验证禁止转发的接入与撤回。** [当前 OVS 入口](../cmd/router-lxc-ovs-lab/README.md)只核对准备条件，不执行接桥。实际验收须在隔离环境中独立观察正常撤回及控制链路断开后的撤回，记录网卡归属、隔离持续生效和管理路径。未通过前不接入客户端。
- [ ] **旁路由：另做单客户端转发验收。** 先确认来宾不发放 DHCP 租约或 IPv6 路由通告。核实独立 IP、实际 DNS 路径、跨网段转发、直连与 OpenClash 规则、隔离网内测试订阅更新。按[故障撤回顺序](network-and-acceptance.zh-CN.md#5-单终端试接和故障撤回)断链复测，管理终端始终可达，宿主路由与 DNS 不变。
- [ ] **迁移：在第二台兼容目标恢复。** 核实目标服务端和客户端的[复制导入能力](https://github.com/Xinghe-0203/fnos-lxc-router/blob/2bf714788e51c89e32c0acda647487dc860b61e3/internal/lxcmigrate/plan.go#L29-L33)，[已核对的 7.7.0 服务端源码](migration.md#开发版客户端已验证帮助选项仍不能恢复)缺少 `backup_import_copy`。停机导出，保留源机；目标以新身份断网恢复，对照根盘、卷、配置、插件、规则和测试数据。重选桥与地址后复测，验证能退回源机。外部存储须另行备份和回读。结果不明时[先隔离、核对，不重试](migration.md#4-恢复与验收)。
- [ ] **验收负责人：复核稳定性与适用范围。** 预先约定持续时间、负载、故障恢复与资源预算，按[同口径测量](network-and-acceptance.zh-CN.md#7-后续实验如何比较资源占用)记录内存、DNS 延迟、失败数和恢复时间。虚拟机结果不能代替目标设备验收。

**旧 0.1.8 不能自动升级。** 旧管理器不产生新版要求的停机回执。[新版守卫](https://github.com/Xinghe-0203/fnos-lxc-router/blob/2bf714788e51c89e32c0acda647487dc860b61e3/packaging/fpk/src/cmd/main#L42-L52)会阻止自动原位升级，不能用卸载重装、删除记录或修改权限绕过。保留原安装并按[旧版保全要求](upgrade.zh-CN.md#停机回执与旧版升级候选源码未在应用中心验收)独立核实；迁移流程须单独评审和验证，保全本身不解锁升级。

每项记录：轮次、时间与时区、源码提交、最终包 SHA-256、环境版本、结果（通过 / 未通过 / 未验证）和脱敏证据索引。任一项缺证或失败即不放行。不同包或不同轮次不得拼接成一次通过；不要提交密钥、订阅、原始日志或备份。
