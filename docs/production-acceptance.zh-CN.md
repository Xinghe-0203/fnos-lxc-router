# 生产发布验收单

**1.0.0 生产状态待验收。** 手动管理员包已包含真实 LXC 操作和归档管理，按[当前权限清单](manual-admin-acceptance.zh-CN.md)和[版本记录](../CHANGELOG.md)复测。以下带提交号的旧候选记录保留作追溯，其中的独立密钥与面板功能限制仅适用于对应旧构建。

**结论：不放行。** [候选 `6f5fef8`](https://github.com/Xinghe-0203/fnos-lxc-router/commit/6f5fef80ffbf45aabce6be35077daf2d9b99eef8) 的 [源代码 CI](https://github.com/Xinghe-0203/fnos-lxc-router/actions/runs/49370444149) 已通过；在云端以两种不同的构建权限掩码生成无签名 FPK，归档权限与助手载荷核对通过。这不是应用中心验签或飞牛安装结果。候选包含 [root 本机根盘准备工具](../cmd/router-lxc-seed/README.md)、[独立 root 核对入口](native-review.zh-CN.md)和 [OVS 只读预检](../internal/lxcnic/activation.zh-CN.md)。网页面板以普通包账户运行，预检不接网。飞牛上的原生启停、实际转发和换机恢复仍未验证；请勿把家庭网关或 DNS 指向候选地址。

**后续源码验证：** [OVS 接入与撤回事务候选 `b04906d`](https://github.com/Xinghe-0203/fnos-lxc-router/commit/b04906d6f05610c5ea16f436ca809b97cb387c17) 的 [CI](https://github.com/Xinghe-0203/fnos-lxc-router/actions/runs/49388565570) 已通过。另用 OVS 3.5.0 的内存引擎验证了原子提交、冲突拒绝和撤回，未连接网桥或来宾。这是[离线事务编码](../internal/lxcnic/activation.zh-CN.md#已实现的离线事务编码)，没有发送入口，不能计为接网、故障回退或已装包证据。此提交未生成新的签名 FPK。

## 先确认本次验收对象

源码合并、包签名、产品发布是三件事。不完整的功能不以正式版名义合并；实现完整并通过源码审查与离线检查后，可以把源码交给接手的 Agent 按下表测试。将候选标成正式发布前，必须取得同一份最终签名 FPK 的平台验签及隔离实机证据。不要把旧调试包、其他轮次或未签名候选的结果算到正式包名下。

每轮只使用一套环境标识与包摘要，按顺序记录四个独立结果：**包已安装、来宾已启动、网络已验证、迁移后可用**。前一项通过不推定后一项；任一项未跑填「未验证」，不要填「失败」或「通过」。面板和工具所列的离线能力见[给飞牛测试 Agent 的交接清单](agent-handoff.zh-CN.md)。

## 先辨认操作入口

| 在哪里操作 | 能做什么 | 到哪一步必须停 |
| --- | --- | --- |
| 飞牛管理员桌面 | [包用户](https://github.com/Xinghe-0203/fnos-lxc-router/blob/2bf714788e51c89e32c0acda647487dc860b61e3/packaging/fpk/src/config/privilege#L2)按固定的 LXC 模式[启动管理器](https://github.com/Xinghe-0203/fnos-lxc-router/blob/2bf714788e51c89e32c0acda647487dc860b61e3/packaging/fpk/src/cmd/main#L217-L219)，API 还需[独立管理密钥](https://github.com/Xinghe-0203/fnos-lxc-router/blob/2bf714788e51c89e32c0acda647487dc860b61e3/cmd/router-manager/http.go#L159-L192)。[圆角半透明仪表盘](https://github.com/Xinghe-0203/fnos-lxc-router/blob/2bf714788e51c89e32c0acda647487dc860b61e3/internal/panel/static/style.css#L192-L212)显示管理服务、宿主检查、缓存与数据时效。 | [LXC 表单](https://github.com/Xinghe-0203/fnos-lxc-router/blob/2bf714788e51c89e32c0acda647487dc860b61e3/internal/panel/static/app.js#L1353-L1367)只生成网络计划；[换机页](https://github.com/Xinghe-0203/fnos-lxc-router/blob/2bf714788e51c89e32c0acda647487dc860b61e3/internal/panel/static/app.js#L579-L592)只核对本机。没有实际来宾 IP 或转发结果。 |
| 面板「依赖」 | 按[固定清单](https://github.com/Xinghe-0203/fnos-lxc-router/blob/2bf714788e51c89e32c0acda647487dc860b61e3/internal/downloads/catalog.go#L61-L89)下载并校验 OpenWrt rootfs 和 OpenClash 插件包，或导入自备 rootfs。 | [导入只写缓存](https://github.com/Xinghe-0203/fnos-lxc-router/blob/2bf714788e51c89e32c0acda647487dc860b61e3/internal/panel/static/app.js#L1375-L1388)。[LXC 页面不列整盘镜像](https://github.com/Xinghe-0203/fnos-lxc-router/blob/2bf714788e51c89e32c0acda647487dc860b61e3/internal/panel/static/app.js#L823-L840)；[iStoreOS 派生包](istoreos-offline.zh-CN.md)不是可直接启动的 Incus 镜像，也不含旧机数据。 |
| 本机管理员原生 LXC 工具 | `router-lxc-seed` 准备新的 OpenWrt 根盘；[iStoreOS 根盘](../cmd/router-lxc-seed/istore.zh-CN.md)另须提交固定原件、转换结果和独立双签；`router-lxc-review` 对同一隔离实例逐次核准创建、启动和正常停止；两者均作为[归档数据](helper-pair.zh-CN.md#随包工具与独立授权)随包交付，执行副本须独立核准。 | [隔离验收](fnos-lxc-acceptance.zh-CN.md)仍待执行。不能用 OpenWrt 代替 iStoreOS，不能用 OVS 预检或下载缓存代替转发和 OpenClash 运行实测。 |
| 独立 KVM 实验 | [创建、导出、导入的开关](https://github.com/Xinghe-0203/fnos-lxc-router/blob/2bf714788e51c89e32c0acda647487dc860b61e3/cmd/router-manager/http.go#L222)仅适用于 KVM 演示或显式开启的实验模式。真实操作核对[归属与设备](https://github.com/Xinghe-0203/fnos-lxc-router/blob/2bf714788e51c89e32c0acda647487dc860b61e3/internal/runtimevm/domain.go#L270-L281)。 | [导入副本](https://github.com/Xinghe-0203/fnos-lxc-router/blob/2bf714788e51c89e32c0acda647487dc860b61e3/cmd/router-manager/http.go#L1061-L1079)仍待网络或固件复核。不是 LXC 恢复；[LXC 模式拒绝执行开关](https://github.com/Xinghe-0203/fnos-lxc-router/blob/2bf714788e51c89e32c0acda647487dc860b61e3/cmd/router-manager/main.go#L35-L43)。 |
| 本机管理员离线工具 | [router-offline](https://github.com/Xinghe-0203/fnos-lxc-router/blob/2bf714788e51c89e32c0acda647487dc860b61e3/cmd/router-offline/main_linux.go#L21-L31)仅对受管实例执行断网创建、核查、启停与对账。启停时核对[归属标记](https://github.com/Xinghe-0203/fnos-lxc-router/blob/2bf714788e51c89e32c0acda647487dc860b61e3/internal/incuslocal/record_linux.go#L102-L112)和独立 UUID。 | [当前只允许根盘](https://github.com/Xinghe-0203/fnos-lxc-router/blob/2bf714788e51c89e32c0acda647487dc860b61e3/internal/incuslocal/policy_linux.go#L203-L225)，不带网卡、TUN 或额外卷。[router-verify](../cmd/router-verify/README.md)只验包。两者均不是面板操作。 |

## 放行顺序与交接

| 阶段 | 可交付证据 | 失败或缺证时 |
| --- | --- | --- |
| 离线准备（可并行） | 同一提交的单测、构建、无签名 FPK 验包；插件出处和可信根确认 | 可以继续修复和回归，不制作生产标签 |
| 原生 LXC 断网验收 | 同一轮飞牛环境与同一包摘要，记录无网卡创建、启动、重启及正常停止 | 原环境退出不明时不复用；完全独立的新环境须另获授权 |
| OVS 隔离接入与撤回 | 在始终禁止转发的条件下，观察实际接桥、正常撤回与断线后的回退；独立确认隔离仍在、管理路径可达、宿主路由及 DNS 不变 | 预检、内存事务测试和回执只读核对均不能替代实际接桥；未通过不得引入客户端 |
| 单客户端旁路由 | 单独获准后，才证明来宾独立地址、指定私有目标的实际转发、DNS 和故障回退 | 不改宿主默认路由或 DNS，不把家用终端指向候选路由 |
| 冷迁移与升级 | 目标重新选择地址，数据指纹相符；升级失败时能保住数据并按流程恢复 | 保存源机和备份，不拼接不同轮次的通过记录 |
| 正式签名与最终复测 | 持证人签名，平台验证，使用同一签名包复跑首装、核心功能和回滚 | 仅交接候选与缺项，不称作生产包 |

## 按顺序验收

以下是待办，不是实测结果。仅限获准的隔离测试虚拟机，硬件验收需另行授权。开发验证通过后，由持证人按[签名流程](../packaging/fpk/README.md)办理正式签名。载荷比对不能验签，须由平台校验**同一份最终 FPK**，再用它重跑全套产品验收。

- [ ] **测试机维护者：确认是否复用上一轮环境。** [冷启动记录](validation.zh-CN.md#018-隔离副本冷启动服务自动恢复桌面入口未确认)仍缺完整关机证据。按[退出核对单](vm-closeout.zh-CN.md)核实同轮来宾正常关机、虚拟机进程与控制器正常退出、两份租约释放。缺一项就不复用旧环境，不动原盘或锁。若另获授权使用完全独立的环境，须确认不共享来宾、磁盘、上联或租约；新测试不证明旧环境已退出。
- [ ] **发布与界面：验证实际安装包。** 在应用中心核对首装、冷启桌面入口、权限拒绝、浅深色与减少透明度、窄屏大字、过期数据提示。另用不同版本号和独立确认字段，验证停机、升级、失败回退和独立测试副本上的卸载重装。
- [ ] **运行时：在飞牛验证面板到受限执行器。** 先按[调试包与本机工具配对](helper-pair.zh-CN.md)核对同一份装包和独立助手。按[隔离验收流程](fnos-lxc-acceptance.zh-CN.md)先用可信 OpenWrt 根文件系统实测原生非特权 LXC 的断网创建、启动、运行状态独立读回和正常关机，后续验证重启与异常对账。不给包用户宿主运行时的管理权限。[Debian / Incus 的历史实测](offline-incus.zh-CN.md)不替代原生 LXC 验收；iStoreOS 整盘镜像不可当作容器根文件系统。
- [ ] **依赖：从空缓存走完按需获取和安装。** FPK 不夹带固件或第三方依赖。核对[缺失包](../cmd/openclash-check/ruby.zh-CN.md)、[插件信任与核心来源](../cmd/openclash-check/README.md)，再验证来宾内安装、核心启动、规则加载和重启。25 版样本的 APK 签名者 ID 未匹配来宾公钥，不跳过验签。
- [ ] **OVS：先验证禁止转发的接入与撤回。** [当前 OVS 工具](../cmd/router-lxc-ovs-lab/README.md)可核对准备条件与中断记录；专用入口只建立关闭的临时网口、或核对单端在两个新建私有空间之间的迁移，不执行接桥或撤口。实际验收须在隔离环境中独立观察正常撤回及控制链路断开后的撤回，记录网卡归属、隔离持续生效和管理路径。未通过前不接入客户端。
- [ ] **旁路由：另做单客户端转发验收。** 先确认来宾不发放 DHCP 租约或 IPv6 路由通告。核实独立 IP、实际 DNS 路径、跨网段转发、直连与 OpenClash 规则、隔离网内测试订阅更新。按[故障撤回顺序](network-and-acceptance.zh-CN.md#5-单终端试接和故障撤回)断链复测，管理终端始终可达，宿主路由与 DNS 不变。
- [ ] **原生 LXC 换机。** 按[换机验收表](#原生-lxc-换机验收)在第二台兼容目标上验证。无需补装来宾软件，即可用原有配置、规则和数据启动，才算保留了已安装的系统。
- [ ] **仅限 Incus 备选方案。** 核实目标服务端和客户端的[复制导入能力](https://github.com/Xinghe-0203/fnos-lxc-router/blob/2bf714788e51c89e32c0acda647487dc860b61e3/internal/lxcmigrate/plan.go#L29-L33)，[已核对的 7.7.0 服务端源码](migration.md#开发版客户端已验证帮助选项仍不能恢复)缺少 `backup_import_copy`。此项不作为原生 LXC 冷备的前提。若采用 Incus，还须停机导出、以新身份断网恢复、比对根盘和依赖卷、核验外部备份并演练回退。结果不明时[先隔离、核对，不重试](migration.md#4-恢复与验收)。
- [ ] **验收负责人：复核稳定性与适用范围。** 预先约定持续时间、负载、故障恢复与资源预算，按[同口径测量](network-and-acceptance.zh-CN.md#7-后续实验如何比较资源占用)记录内存、DNS 延迟、失败数和恢复时间。虚拟机结果不能代替目标设备验收。

**旧 0.1.8 不能自动升级。** 旧管理器不产生新版要求的停机回执。[新版守卫](https://github.com/Xinghe-0203/fnos-lxc-router/blob/2bf714788e51c89e32c0acda647487dc860b61e3/packaging/fpk/src/cmd/main#L42-L52)会阻止自动原位升级，不能用卸载重装、删除记录或修改权限绕过。保留原安装并按[旧版保全要求](upgrade.zh-CN.md#停机回执与旧版升级候选源码未在应用中心验收)独立核实；迁移流程须单独评审和验证，保全本身不解锁升级。

每项记录：轮次、时间与时区、源码提交、最终包 SHA-256、环境版本、结果（通过 / 未通过 / 未验证）和脱敏证据索引。任一项缺证或失败即不放行。不同包或不同轮次不得拼接成一次通过；不要提交密钥、订阅、原始日志或备份。

## 原生 LXC 换机验收

**尚未实测。** 新装 FPK 不附带固件、插件和核心；迁移则要证明备份保留了来宾中已安装的系统、依赖和数据。仅在隔离测试获批准、环境符合上文的独立或可复用要求，而且可信的 iStoreOS 和 OpenClash 已能在受管来宾中运行时，才可执行下表。普通 OpenWrt 根盘、原厂固件和合成文件测试都不能替代这次验收。

| 阶段 | 通过条件 |
| --- | --- |
| 源端清点 | 用专用、可丢弃的测试实例，记录 iStoreOS、插件、依赖和核心的版本，留存核心、配置、规则库及一份持久化测试文件的摘要。记录一份已停用的测试策略及各项数据的实际挂载位置，另留源机隔离分流测试的基线。保留源机和原始备份，禁止两端同时上线。 |
| 归档范围 | [原生格式](../internal/lxcportable/README.md#数据范围和保护)只覆盖同架构、已停机的非特权容器的一个受管目录根盘。仅支持链接数完全对得上的同根盘普通文件硬链接；须在目标端复核同组 inode、链接数与映射。来宾目录和普通文件仅支持九种白名单用户标注，核对接收端 `userAttrs` 支持及恢复后的实际值。跨根盘链接、ACL、其他扩展属性或子挂载仍会导致整包拒绝。外部存储不随包迁移，须另行备份、恢复并回读。缺少必要数据就停止，不能删改源文件来换取通过。 |
| 文件已验证 | 停机后按[冷备工具](../cmd/router-lxc-cold/README.md)导出签名备份。接收方用独立确认的公钥验签，核对来源、停机代次、清单与完整备份摘要。可按[版本 4 操作单](../cmd/router-lxc-cold/README.md#核对应用数据版本-4)用独立来源的应用摘要核对同一份签名归档里的 iStoreOS 与 OpenClash 持久文件。单独验包的 `verified-only` 不批准恢复。 |
| 磁盘已准备 | 为恢复单独核准新的 UID/GID 映射，原样恢复后独立回读封存数据。核实 `prepared-only` 和 `preparedIdentity`，仅表示待用磁盘已封存。提交结果不明时保留现场，先核对，不重试。 |
| 来宾可重启 | 按[原生核对流程](native-review.zh-CN.md)复核磁盘标识，以新身份创建，确认初始关机。无网卡启动、正常关机、再次无网卡启动，每步单独核准并独立回读。两次均核对仅有回环接口、版本和持久文件摘要相符、测试策略仍停用，用本地核心离线校验测试配置，不补装、不下载。核对两次启动代次不同，最后正常关机。 |
| 换机后可用 | 另行核对目标桥、VLAN、地址冲突与 DNS。需要改址时保留原样盘；`prepared-lan-only` 只是未签名的本地派生盘，须对该盘重新做上一步。另获授权并通过禁止转发的 OVS 接入与撤回后，再按[服务分流矩阵](service-policy-migration.zh-CN.md#后续隔离来宾验收尚未执行)一次仅接一台隔离终端，对照源机复测 DNS、出口、故障切换和退回源机。使用独立核准的测试配置，不部署合成夹具。 |
