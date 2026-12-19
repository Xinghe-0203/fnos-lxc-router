# 原生 LXC：从固定 OpenWrt 新建无网根盘

**能做什么**：在受信的本机管理程序内核对来源、生成新装方案，获独立批准后，在原生运行时的独占租约内把真实文件写入一棵全新的、未发布的根目录，并逐项回读。运行时再独立封存。没有下载、安装宿主依赖、执行来宾程序、接网或启动操作；不提供 Web 路由、套接字、命令解释器或自动同意入口。FPK 不内置此根盘。

**不能用于**：恢复已有实例、升级旧盘、修改已创建的来宾、任意 tar 导入。默认 `Inspect` 和 `Prepare` 只支持官方 **OpenWrt 25.12.6 x86-64**，不是 iStoreOS，也不是 Incus 镜像或备份。**不要与 24.10.8 的 Ruby24 依赖集混装。** 没有安装、启用或验证 OpenClash。

iStoreOS 只能走[独立的双签隔离首盘](../../cmd/router-lxc-seed/istore.zh-CN.md)：本库认证固定原件、原始 tar 与预登记证明，`lxcportable.IStoreSeed` 做首盘转换和回读。没有实际有效的发布者和制品复核方签名时拒绝；不能将冷备或其他根盘当作首盘证明。

独立管理员可使用[本机新装命令](../../cmd/router-lxc-seed/README.md)完成核对、准备和回读。FPK 只归档首盘工具，不附带根盘；文件交付不能代替独立批准或安装。

## 输入与批准

1. 只在获准的隔离环境中，由独立管理员按[原始清单和公钥复核步骤](../../docs/istoreos-offline.zh-CN.md#哪些来源做过独立验签)认证原件。固定签名者主密钥指纹 `8A8BC12F46B836C0F9CDB36F1D53D1877742E911`。检查清单中唯一匹配的 `openwrt-25.12.6-x86-64-rootfs.tar.gz`，不是 `generic-targz`。本库只复验[固定目录条目](../downloads/README.md#固定版本及校验依据)、压缩内容和归档结构；不代替独立验签。
2. 受信管理员将**已认证、批准且不再改写的独立副本**置于 `/var/lib/fnos-router-lxc-seeds`（root:root 0700）。文件名为 `openwrt-rootfs-x86-64-55e52bb34de582a1ebe56bd50f94ff54ac7c77f5bca9cae807656d1930456da4.tar.gz`，root:root 0400、单链接、普通文件，与该目录同设备。不能链接应用缓存。祖先逐段无链接且不能由组或其他用户写入。不得给 Web 服务或 FPK 账户提权。0400 不防已控制宿主 root 的人；管理端必须独立可信。
3. 调用 [Inspect](seed_linux.go)，输入独占且已预留的 `UIDBase`、`GIDBase` 和 [guest.Network](../guest/network.go)。MAC 使用小写本地单播格式。DHCP 客户端留空静态字段；静态模式提供私有 IPv4 CIDR、同网段独立上游网关及 1–3 个有效且不重复的 IPv4 DNS。请求中没有网桥、来源路径、目标路径、脚本或自选下载地址。MAC 绑定配方，**不**由本库配置宿主或虚拟网卡。
4. 在独立认证的本机界面审查完整 `Recipe`、来源、派生差异、地址及映射。取得管理员对**本次确切方案**的独立批准。不要直接将读到的摘要自动回填为批准，不要把完整配方、网络信息或令牌发给网页或日志。`Inspect` 不预留资源，也不验证地址是否空闲。
5. 由同一受信程序调用 `Prepare(ctx, native, request, approvedRecipeSHA256)`。只信任具备 `WithPreparedMapping` 合约的原生本机运行时。重新计算配方并在取得独占租约前匹配批准；租约内再次核实输入代际、展开清单和目标。任何错误均无可用回执。若中断或结果不确定，保留证据，由管理员独立核实，不重试、不覆盖、不自动清理未知磁盘。

## 摘要与改动

- 原包 4,828,527 字节，SHA-256 `55e52bb34de582a1ebe56bd50f94ff54ac7c77f5bca9cae807656d1930456da4`。
- 解压后原始 GNU tar 12,820,480 字节，SHA-256 `cf16679fc56a6b4ff16f95565adff6990babff8cb854c6333f540439ae1355f3`。只接受单一 gzip 成员；拒绝多余内容、非预期头、特殊节点、硬链接、特权位、越界路径和不匹配的所有者。上限 1,089 节点、单文件 1 MiB、源普通文件合计 12,009,459 字节。
- [归档清单](archive_linux.go)按路径排序，以逐行 JSON 绑定路径、UID/GID、修改时间、类型、权限、长度及内容摘要。链接仅取**原始目标文本**，不访问指向的宿主文件。源清单 SHA-256 `0f9cba4c82663b36e044de8a41dd7061ec567ab061cb8b8a5d0a04f2c2998bcd`。源为 118 个目录、753 个普通文件、218 个链接；派生为 118 个目录、754 个普通文件、216 个链接。所有条目从 0:0 平移至映射后的来宾 root，并保留本版统一的修改时间 `1792273538`。
- `Recipe.Fingerprint()` 是版本化 Go 结构体按字段顺序以 `json.Marshal` 编码后计算的 SHA-256（不追加换行），绑定原包、原 tar、两份清单、映射、网络和四项差异的前后状态。它才是该派生磁盘的 `RootfsSHA256`，**不是上游原包摘要，也不是签名或授权凭据**。后续原生封印再独立绑定实际目录和内容。新版本须重新审查来源、脚本和全部差异，不能只更换摘要。

| 位置（相对于来宾根） | 原始状态 | 仅在新副本中的变化 |
| --- | --- | --- |
| `etc/config/network` | 不存在 | 新建 0600，使用[单网卡模板](../guest/initial_lan.go)生成回环与 eth0 客户端或静态配置。 |
| `etc/config/dhcp` | 0600，1,183 字节，SHA-256 `a3ab720d8cd674dced9d6c22963a900e700480d9e666285c52c0cf0a418ba5bb` | 替换为 0600 的受限配置，保留 DNS 配置，禁止 LAN DHCPv4、DHCPv6、RA、NDP 代理；补齐厂商 `piodir` 和 `hostsdir` 默认值，避免该版 `15_odhcpd` 因缺项写回。 |
| `etc/rc.d/S35odhcpd` | 0777 链接到 `../init.d/odhcpd`，链接文本 SHA-256 `13583b51d270635701094c9f34d6ce3b0f5cf81e8a31ec8f3135c902760d645a` | 不在新盘创建此启动链接。仅关闭接口服务选项不等于禁用启动入口。保留原程序、`K85odhcpd` 停机链接、`S19dnsmasq` 及 `etc/uci-defaults/15_odhcpd`，不执行任何脚本。 |
| `etc/rc.d/S98sysntpd` | 0777 链接到 `../init.d/sysntpd`，链接文本 SHA-256 `697d5d0feb99a73868104d240265f749d61f222d01816166c3665c9d68b562a8` | 仅从新盘省略这个自启入口。保留原始启动脚本、能力声明、时钟工具和 DNS 服务的进程隔离设置。 |

**配方 v2 省略来宾校时服务自启。** [原生配置](../lxclocal/lxc_linux.go)不给来宾 `sys_time`。原件的 `etc/capabilities/ntpd.json` 要求 `CAP_SYS_TIME`，[该版 sysntpd](https://github.com/openwrt/openwrt/blob/v25.12.6/package/utils/busybox/files/sysntpd) 会请求该配置并设置失败重启。这里参考 [Linux Containers 的容器构建定义](https://github.com/lxc/lxc-ci/blob/4e018d8a4e61858814a920e2821078d7a1ebe345/images/openwrt.yaml#L163-L172)避免冲突，但只省略已核对的确切链接，不用通配符，也不采用其中关闭 dnsmasq 隔离的做法。时间由宿主管理，先确认宿主时钟准确。隔离启动后仍需另验时钟、`sysntpd` 未自启、DNS 服务能在保留隔离的情况下正常运行，并在重启或包更新后重查。

**不自动修改已有盘。** v1 的批准摘要、磁盘标识和冷备不转换为 v2。核对 v1 待用磁盘应使用留存且已核验的原版本工具与原始记录。新配方只能在独立新位置重新审核、批准和写入，不能以 v2 核验失败为由覆盖或重做旧盘。

## 写入、回读与下一步

- 必须由受信运行时在同一独占锁内验证本机专用的 65,536 个 UID 和 GID、无重叠、受保护的同设备目录和空白来宾父目录；只允许新建的 `/var/lib/fnos-router-lxc/prepared/.preparing-<数字>/rootfs`。运行时负责失败处理、独立复核、同步和无覆盖发布，不能使用现有实例、恢复副本或普通临时目录替代。
- [写入器](materialize_linux.go)固定目录描述符，逐段禁止跟随链接。先排他创建目录和普通文件，最后才按原文创建链接。所有链接只在来宾命名空间内作词法检查；除上游明确的五个 `/tmp`、`/proc` 动态目标外，拒绝悬空、环路、过深或穿过链接的目标。逐项核对内容、修改时间、模式、所有者、设备、目录项和入口身份。需要 Linux procfs 和足够目录描述符；无法核实就失败，不退回宿主解包。
- 发布后，应再用独立的 `CheckPrepared`（运行时支持时）复核配方摘要、映射和磁盘身份。创建及无网启动是另一次独立授权，不能由这个回执直接触发。运行时网卡初始配置必须为 `empty`，配置中出现 `eth0` **不代表已有网卡**。
- 隔离测试虚拟机的后续必测项：真实 UID/GID 平移与目录隔离、无网首启和正常停机、首启前后 UCI 及默认脚本变化、DHCPv4/DHCPv6 服务与 RA/NDP 代理未启动、无相关监听或广告、宿主网络状态不变。不能据模板或关闭一个启动链接推断实机结果。随后再按[离线网卡档案](../lxcnic/README.md)和[接网验收条件](../../docs/network-and-acceptance.zh-CN.md)独立复核；发现变动则保持隔离，不自动改回。

## 复核

在普通 Linux 测试账户下，从仓库根目录运行。不提供原件时，固定发行版的正向用例会明确跳过。

```sh
go vet ./internal/lxcseed ./internal/guest ./internal/lxcnic
go test -race -shuffle=on ./internal/lxcseed ./internal/guest ./internal/lxcnic
OPENWRT_ROOTFS_FIXTURE=/绝对路径/openwrt-25.12.6-x86-64-rootfs.tar.gz \
  go test -count=1 -race -run '^TestPinnedFixture' -v ./internal/lxcseed
```

正向用例读取原件的固定摘要副本，在空白临时目录实际生成 DHCP 客户端和静态两种根盘并核对全部条目。测试只使用当前测试账户的实际 UID/GID，不分配宿主子 ID，不运行 LXC、来宾或网络命令。通过这些测试不能替代上述虚拟机验收。

可选跨包复验：普通 Linux x86-64 用户在仓库根目录运行 `OPENWRT_ROOTFS_FIXTURE=/已验签原件的绝对路径 python3 tests/test_seed_cold.py`。只在测试编译时临时加入两个测试文件，由新装工具在私有临时目录生成 DHCP 和静态根盘，再用冷备库分别签名、验签、恢复，逐字节比对源盘与恢复盘的再次导出。使用当前账户、模拟租约和临时密钥，未执行来宾程序，不证明真实跨机启动、iStoreOS 或已装插件可用。
