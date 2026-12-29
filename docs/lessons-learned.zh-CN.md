# 踩坑与经验（真实飞牛设备排查记录）

本页记录本项目在真实 fnOS x86_64 NAS 上**实际遇到并验证过**的问题。每条给出「现象 → 根因 → 判定方法 → 修复」。这些结论只代表本机实测，不是对所有飞牛版本的通用承诺；排障仍以[网络与验收](network-and-acceptance.zh-CN.md)和[手动管理员包说明](../packaging/fpk/manual.zh-CN.md)为准。

## 1. 容器显示「运行中」却完全没网

这一组问题叠加出现时，`lxc-info` 是 `RUNNING`、面板显示启动成功，但容器没有 IP、宿主侧 veth 无载波、OVS 端口 `LINK_DOWN`，ping 不通。

### 1.1 官方 OpenWrt 容器 rootfs 缺少 `/etc/init.d/rcS`

- **现象**：容器内 `ps` 只有 `/sbin/procd`；`ubus list` 报 `Failed to connect to ubus`；`eth0` 始终 `DOWN` 且没有地址。
- **根因**：`/etc/inittab` 的 sysinit 指向 `/etc/init.d/rcS S boot`，而官方 `openwrt-*-rootfs.tar.gz` **不含该文件**，procd 因此不拉起任何服务（ubusd、netifd、dnsmasq、uhttpd 全部没有）。
- **判定**：`lxc-attach -P <存储> -n <id> -- sh -c 'ls /etc/init.d/rcS; ps'`。
- **修复**：创建容器时写入最小 `rcS`（按 `/etc/rc.d` 顺序执行）；若发行版自带 `rcS` 则保留不覆盖。

### 1.2 libubus 默认套接字不是 `/var/run/ubus.sock`

- **现象**：ubusd 进程在跑、socket 文件也在，但所有客户端都连不上。
- **根因**：OpenWrt 25.12 的 libubus 默认路径是 **`/var/run/ubus/ubus.sock`**。用 `-s /var/run/ubus.sock` 启动会让 procd 与所有客户端都找不到服务。
- **判定**：`strings libubus.so* | grep ubus.sock`；容器内 `ls /var/run/ubus/`。
- **修复**：ubusd 以默认路径启动（不加 `-s`），并确保 `/var/run/ubus` 存在。

### 1.3 早于 preinit 启动的 ubusd 会把 socket 藏进被覆盖的 `/tmp`

- **现象**：`/proc/net/unix` 里能看到 `/var/run/ubus/ubus.sock`，容器内却 `ls` 不到。
- **根因**：`lxc.hook.start` 在 preinit **之前**运行，此时 `/tmp` 还是 rootfs 里的普通目录；preinit 随后把 tmpfs 挂到 `/tmp`，旧 socket 被遮住。
- **判定**：在宿主侧看 `<容器目录>/rootfs/tmp/run/ubus/ubus.sock` 是否存在。
- **修复**：引导脚本先等 `/proc/mounts` 出现 ` /tmp tmpfs`，再启动 ubusd。

### 1.4 容器内 procd 的 umask 让 dnsmasq 读不到上游解析文件

- **现象**：dnsmasq 崩溃循环，日志 `cannot access path /tmp/resolv.conf.d/resolv.conf.auto: Permission denied`，容器内 DNS 不通。
- **根因**：procd 以 `umask 0077` 运行，netifd 写出的 `resolv.conf.auto` 是 `0600 root`，而 dnsmasq 降权到 `dnsmasq` 用户。
- **判定**：容器内 `cat /proc/1/status | grep Umask`；`ls -l /tmp/resolv.conf.d/`。
- **修复**：用 `umask 022; exec /sbin/init` 的 init 包装（`lxc.init.cmd`）。

### 1.5 iStoreOS 首次启动会覆盖网络配置

- **现象**：规划的静态地址没生效，容器从主路由 DHCP 拿到别的地址，还多出 `br-lan`。
- **根因**：iStoreOS 首次启动的 uci-defaults / `config_generate` 会重写 `/etc/config/network`。
- **判定**：容器内 `cat /etc/config/network`、`ubus call network.interface.lan status`。
- **修复**：创建时除写入 `/etc/config/network`、`/etc/config/dhcp` 外，另存 `/etc/fnos-router-network`、`/etc/fnos-router-dhcp`；引导脚本在 rc.d 完成后重新套用并重启网络服务；启动判定要求容器**确实使用规划地址**。

### 1.6 容器里的 docker0 会误导「第一个 IPv4」

- **现象**：诊断把 `172.17.0.1` 当成容器地址，宿主 ping 自己的 docker0 成功，误判「宿主→容器可达」。
- **修复**：连通性判定使用规划的静态地址；诊断同时列出容器全部地址。

## 2. OVS 与宿主接口

### 2.1 OVS 内部端口的 `operstate` 恒为 `unknown`

- **现象**：网桥可用但面板显示「链路待核实」。
- **根因**：OVS 内部端口的 `/sys/class/net/<桥>/operstate` 是 `unknown`，即使已启用且有载波。
- **修复**：服务端用 `IFF_UP`（`flags`）+ `carrier` 判定；前端信任服务端结论，不再要求 `operState === 'up'`。

### 2.2 包账户读不到 OVSDB

- **现象**：包账户直接执行 `ovs-vsctl` 报 `Permission denied`。
- **修复**：由 root 助手执行固定只读查询；新增 `GET /api/v1/ovs/bridges` 返回网桥与端口（ofport、链路、MAC、地址）的真实状态。

### 2.3 飞牛卸载应用会删除 `/var/lib/<应用名>`

- **现象**：卸载重装后容器全部消失。
- **修复**：容器存储放在 `/var/lib/fnos-router-lxc/instances`，归档放在 `/var/lib/fnos-router-lxc-archives`；实测卸载/重装后容器保留。

## 3. 权限、打包与本机服务

### 3.1 包账户主组是共享的 `AppUsers`

- **现象**：按「用户主组 = 应用组」校验时安装直接失败。
- **修复**：校验「用户 UID 匹配 + 应用组 GID 匹配 + 用户属于该组」。

### 3.2 应用卷 ACL 让 root 文件显示为 `0775`

- **现象**：要求精确 `0755` 的校验在飞牛卷上必然失败。
- **修复**：特权文件放宽为「无 setuid/setgid/sticky、无其他用户写、所有者可执行」，并用固定 SHA-256 绑定实际运行映像；`/var/apps`、`/var/lib` 下的特权路径仍要求精确模式。

### 3.3 重装前飞牛会把数据文件重置为 `root:root 0700`

- **现象**：包账户读不到 `.manager/lifecycle`、`management.key`，安装失败。
- **修复**：控制器在受验数据路径内只修复 root 所有的条目（目录 `0700`、普通文件 `0600`），拒绝符号链接、硬链接、特殊文件与外来属主。

### 3.4 root 服务的 umask 会让归档目录变成 `0700`

- **现象**：导出成功但面板下载返回「归档不存在」。
- **根因**：服务以 `umask 0077` 运行，`MkdirAll(0755)` 实际得到 `0700`，包账户无法穿越。
- **修复**：创建后显式 `chmod`（umask 不会影响 `chmod`）。

### 3.5 root 服务一次只处理一个连接

- **现象**：面板并发读互相超时，出现「本机服务请求未确认」。
- **修复**：客户端串行化调用；并按操作设置超时（桥/列表/诊断短，导出/导入/启动/安装长）。

### 3.6 长命令「做完了但响应超时」

- **现象**：归档文件已生成，接口却返回未确认。
- **修复**：命令上下文与套接字回复都按操作设置超时（最长 900 秒），不要用统一短超时。

### 3.7 `tar -tzf` 列表会超出输出上限

- **现象**：导入校验报「不是有效的 tar.gz」，实际归档完好。
- **根因**：命令输出被限制在 64 KiB，容器归档的成员列表远超上限。
- **修复**：用 Go 流式读取 tar 头做安全与结构校验，不缓冲成员列表；解压仍交给 `tar`。

### 3.8 工具查找只接受文件名

- **现象**：诊断里「容器→网关」恒为 `unavailable`。
- **根因**：把已解析的绝对路径又交给只接受文件名的查找函数。
- **修复**：解析一次，执行时直接使用绝对路径。

## 4. 面板

### 4.1 数据过期后整页变成「待刷新」

- **现象**：两分钟不刷新，所有指标变错误、按钮全禁用。
- **修复**：自动刷新默认开启（约 30 秒）；刷新失败保留上次核实数据并提示，只对写操作做过期门禁。

### 4.2 来宾状态一直「未确认 / 缺少可信来宾状态」

- **根因**：前端只在 `instanceControl=unavailable` 时读取 `guest`，而本机 LXC 模式返回 `local`。
- **修复**：接受 `local`，并由服务端上报 `source=local-lxc` 的实时状态。

### 4.3 24.10.8 Ruby 依赖组必然失败

- **根因**：固定的 IPK 摘要与上游当前文件不一致（实测 `libruby3.3` 由 1,391,228 字节变为 785,903 字节）。
- **修复**：从面板移除该组；本包只支持 OpenWrt/iStoreOS 25.12.6（APK）。

## 5. 工具链与流程

- **fnpack 版本**：构建脚本固定校验官方 1.3.4 的摘要；系统自带的 1.3.3 不能用于打包。
- **卸载接口**：飞牛应用中心 RPC 的 `customParameters` 必须是 `[{key,value}]`；`appcenter-cli uninstall` 不接受 `-e`，卸载需走 RPC 或网页。
- **确认词**：手动管理员包安装需要 `LOCAL-ROOT-<版本>`；普通包与手动包应用 ID 相同，不能并装，也不能用普通包覆盖提权。
- **依赖补齐**：首次安装需要可用的 Debian apt 源；本机服务会安装 `lxc`、`lxc-templates`、`uidmap`、`openvswitch-switch`、`squashfs-tools`，1.1.5 仅停用新装引入的 `lxc-net` 服务。已有 LXC 网络且工具不全时，保留网络，提示先修复宿主依赖。
- **容器就绪判定**：启动会等待容器运行、OVS 端口链路为 up、容器使用规划地址、宿主可 ping 通且来宾引导记录出现 `rcS finished`；否则返回具体原因，容器保留运行便于诊断。

## 6. 容器没网时的排查顺序

1. `lxc-info -P <存储> -n <id> -s -p -i`：状态、PID、地址。
2. `lxc-attach -P <存储> -n <id> -- sh -c 'ps; ip -4 addr; cat /etc/config/network'`：服务是否起来、网卡与配置。
3. 宿主侧 `ip -br link | grep fr`、`ovs-vsctl list-ports <桥>`：veth 与 OVS 端口。
4. 面板「网络诊断」：一次性给出状态、veth、OVS 端口、地址、连通性与问题列表。
5. 对照实例目录的 `lxc.log` 和 `rootfs/etc/fnos-boot.log`。从 1.1.7 起默认关闭宿主控制台，旧的 `console.log` 仅供追溯。遇到只读 `/dev/pts` 时先核对[控制台及启动阶段](../packaging/fpk/manual.zh-CN.md)。
