# 旁路由能打开管理页，设备却无法上网

先记录当前设备的网关和 DNS，保留一条可以直连主路由和 NAS 的管理通路。只改一台测试设备。遇到断网就把这台设备的网关与 DNS 恢复原值，或改回自动获取。

## 在面板定位故障

打开「实例与网络」，找到旁路由，点击「网络诊断」。如果容器已关机，1.1.7 会先检查网桥、计划地址和控制台。收到其他设备的 ARP 应答时，按 MAC 核对地址和代理 ARP。若启动后立即退出，请先看[启动日志](../packaging/fpk/manual.zh-CN.md)。确认运行后再检查 OpenClash。

1.1.6 起，运行中的容器可检查 IPv4 转发、DNS、OpenClash 与 TUN。下图使用演示数据。

如果刚接入时正常，一段时间后断网，先看实际 LAN 地址和 MAC。即使主路由曾分配 DHCP 租约，也可能有另一台设备应答该地址。1.1.7 的「网络诊断」会检查是否出现其他应答 MAC。保持客户端连接原主路由，从独立管理通路核对租约、静态地址和代理 ARP。消除冲突后重新获取 DHCP 地址并确认续租。需要稳定网关时，在主路由按容器 MAC 保留已验证的地址。

![运行中的 iStoreOS 网络诊断，显示局域网地址、OpenClash 内核、TUN 设备和路由](images/v117-diagnose.png)

| 现象 | 先检查哪里 |
| --- | --- |
| 宿主无法访问容器 | 网桥、OVS 端口、实际地址与规划地址是否一致。有多个地址时优先看「局域网 IPv4」 |
| 能打开 LuCI，容器自己也不能上网 | 在容器里核对默认路由和上游 DNS。容器的上游网关通常是主路由地址 |
| 容器能联网，客户端不能 | 核对客户端网关、IPv4 转发、防火墙和回程。单网口旁路由还要查看 ICMP 重定向 |
| IP 能访问，域名打不开 | 核对客户端 DNS、来宾的 UDP 53 监听和 dnsmasq 转发目标。检查是否残留指向已停止内核的转发 |
| 节点有延迟数据，代理流量却不通 | 检查 OpenClash 内核进程、所选模式、TUN 设备、utun 接口和策略路由。节点测速不能证明客户端流量已接管 |
| 启动一段时间后开关自动关闭 | 在 LuCI 查看启动日志。出现 `TUN Interface Start Failed` 或 `Core Initial Configuration Timeout` 时先检查设备和路由，修复后再启用 |

「网络诊断」不会自动打开代理、改写网络或替换订阅。应用日常刷新和启动等待也不会因此反复进入容器。DNS 检查只认可监听局域网 IPv4 或全部 IPv4 地址的 UDP 53 套接字。如果仅在回环地址或 Docker 网桥监听，面板不会建议客户端改 DNS。仍需从客户端核对实际解析结果。

## 配对主路由、容器和客户端

假设网络为 `192.168.10.0/24`，主路由地址为 `192.168.10.1`，容器的局域网地址为 `192.168.10.2`。

| 设备 | IPv4 网关 | DNS |
| --- | --- | --- |
| 飞牛宿主机 | 保留原网关 | 保留原设置 |
| 旁路由容器 | 主路由 `192.168.10.1` | 可用的上游 DNS，避免循环转发 |
| 一台测试设备 | 旁路由 `192.168.10.2` | 旁路由 `192.168.10.2`，前提是已配置 DNS 服务 |

1. 先从测试设备打开旁路由的 LuCI 及 NAS 管理页。不要填写容器里的 Docker 网桥或 utun 地址。
2. 更新 DHCP 租约或重连 Wi-Fi，确认实际默认路由与 DNS 已变化。检查浏览器加密 DNS、设备 VPN、另一块网卡和 IPv6 路由是否改变了测试路径。
3. 用 `nslookup www.example.com 192.168.10.2` 检查指定 DNS，再用 `nslookup www.example.com` 检查设备默认解析。Fake-IP 模式可能返回合成地址，需要配合对应旁路由转发。
4. 打开一个直连网页和一个由现有规则选择代理的网页，同时查看 OpenClash 仪表盘的连接和流量。确认两条路径、管理通路和恢复原网关都正常后，再考虑更多设备。

## 在飞牛上确认测试流量经过哪里

飞牛宿主机可能配置了按源地址选路的规则。直接查看默认网关，无法判断指定网卡发出的流量经过哪个网关。若测试设备就是飞牛，在宿主机执行以下只读命令。把 `192.168.10.16` 换成飞牛自己的局域网地址，把 `203.0.113.8` 换成要检查的网站解析出的 IPv4 地址。

```sh
ip -4 rule show
ip -4 route get 203.0.113.8 from 192.168.10.16
```

核对第二条的 `via`、`dev` 以及可能出现的 `table`。如果下一跳仍是主路由，飞牛的这次请求不能验证旁路由转发。尤其是拿到 Fake-IP 后，直接交给主路由可能导致连接失败。先用另一台设备单独测试，保留飞牛的管理连接和原有策略规则。不要在排障时清空路由表。

## 在来宾内复核

以下命令只读。先登录旁路由自己的 SSH 终端，避免把宿主机的配置当成来宾配置。

```sh
ip -4 route show
ip -4 rule show
ip -4 route show table all | grep utun
ip -s link show utun
ls -l /dev/net/tun
cat /proc/sys/net/ipv4/ip_forward
cat /proc/sys/net/ipv4/conf/all/send_redirects
cat /proc/sys/net/ipv4/conf/eth0/send_redirects
uci -q get openclash.config.enable
uci -q get openclash.config.en_mode
pidof clash
grep -Ei 'Start Successful|TUN Interface Start Failed|Core Initial Configuration Timeout|Already Stop' /tmp/openclash_start.log | tail -12
```

- 1.1.6 的受管开机脚本会在来宾临时设备目录里补建缺失的 `/dev/net/tun`，采用仅 root 可读写的权限，保留已有设备和自定义路径。设备节点的存在无法证明宿主内核支持或策略路由有效。请核对 [Linux TUN/TAP 说明](https://docs.kernel.org/networking/tuntap.html)。
- 单网口旁路由的流量可能从同一接口进出。检查 [Linux 的 send_redirects 设置](https://docs.kernel.org/networking/ip-sysctl.html)，`all` 和实际接口任一启用时都可能向客户端发送重定向。请仅在已确认的来宾网络内核对，不要更改飞牛宿主机的全局转发设置。
- OpenClash 的定时列表更新可能伴随一次服务重载。结合最后一条启动结果、当前进程和联网情况判断。若插件启用了 HTTP 代理认证，未携带凭据的手动代理请求会得到 407。保持认证，在 LuCI 或已配置认证的客户端内测试。
- 飞牛应用中心的 `APP_CRASH` 与来宾插件停用需要分别核对。参阅[状态探测与日志](../packaging/fpk/manual.zh-CN.md#应用中心报崩溃时)。日志、订阅、代理认证和控制器密钥不要公开上传。
