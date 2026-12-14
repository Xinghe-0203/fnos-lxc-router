# router-lxc-seed：准备第一块无网根盘

独立的 Linux x86-64 管理员命令。只支持**官方 OpenWrt 25.12.6 x86-64 的一份固定原件**，不会下载文件、执行来宾程序、调用 LXC 子进程、配置网络、启动实例或修改恢复盘。它不接受面板请求，不随 FPK 打包。不是 iStoreOS 安装器，不包含 OpenClash，不与 24.10.8 的 Ruby24 依赖集混用。

## 构建与前提

在受信工作区用普通账户单独构建。以下命令只产生独立二进制，不安装、不授予权限。

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOTOOLCHAIN=local GOPROXY=off \
  go build -buildvcs=false -trimpath -ldflags="-s -w" -o router-lxc-seed ./cmd/router-lxc-seed
```

- 只限获准的隔离测试系统。由管理员独立核验二进制与来源，保存在其他人不可写的位置。不要配置 setuid、Web 服务、无人值守任务或自动应答器。
- 需要宿主初始 UID/GID 映射，真实及有效 UID/GID 均为 0。必须在受信、私有、有人值守的前台控制终端运行。标准输入、输出和错误均须属于该终端。不能经管道、文件重定向或无控制终端的服务调用。终端检查不代替系统登录与操作员身份核验。不要外发终端内容或录屏。
- 先按[原生运行时目录和映射要求](../../internal/lxclocal/README.md#权限和存储)独立准备控制目录、锁、专用空目录和不重叠的 65,536 个子 UID/GID。另查 NSS、其他容器、进程及尚未消费的磁盘，不能复用同一组映射。工具不创建账户或更改授权。准备本身不依赖启动命令。
- 先按[原包复核流程](../../docs/istoreos-offline.zh-CN.md#哪些来源做过独立验签)独立核验清单签名、主密钥指纹、唯一同名项、长度和摘要。没有独立认证或批准时停止。工具核对固定数据和配方；不会从网络获取公钥，也不代替验签。

## 固定输入

目录固定为 `/var/lib/fnos-router-lxc-seeds`（root:root 0700）。其中两份文件均须为 root:root 0400、普通文件、单链接、同目录所在设备，所有祖先禁止链接和非管理员写入。不要使用应用缓存的链接。

1. `openwrt-rootfs-x86-64-55e52bb34de582a1ebe56bd50f94ff54ac7c77f5bca9cae807656d1930456da4.tar.gz`，即上述已核实的 4,828,527 字节原件。
2. `request.json`，最大 4,096 字节。只接收一份固定字段、顺序与大小写的 UTF-8 JSON；字段间允许排版空白。不接受任意路径、额外字段、重复键、空值、审批摘要或其他动作。

格式示例（仅说明结构，映射、MAC 和地址必须另行选择与核验）：

```json
{
  "version": 1,
  "sourceSHA256": "55e52bb34de582a1ebe56bd50f94ff54ac7c77f5bca9cae807656d1930456da4",
  "uidBase": 131072,
  "gidBase": 262144,
  "network": {
    "mac": "02:ab:cd:10:20:30",
    "addressMode": "dhcp"
  }
}
```

DHCP 指客户端，省略静态字段。需要预设静态 IPv4 时，只替换 `network` 的值，顺序如下：

```json
{
  "mac": "02:ab:cd:10:20:30",
  "addressMode": "static",
  "address": "192.168.50.2/24",
  "gateway": "192.168.50.1",
  "dns": ["192.168.50.1", "1.1.1.1"]
}
```

这两种配置都只是来宾文件和配方数据，不会分配地址、确认冲突或生成真实网卡。关于关闭 DHCP 服务、RA/NDP 及保留原始脚本的三项差异，参见[生成配方](../../internal/lxcseed/README.md#摘要与改动)。

## 操作顺序

每一步都是独立、人工发起的本机命令。不要串联命令或自动复制指纹。

1. `router-lxc-seed inspect`：只读，核验操作单、原包与目标分配，显示目标标识、完整配方及 SHA-256。独立复核映射、网络、清单和差异后，另行保管本次获准的 **64 位小写配方 SHA-256**。核对命令不会签发批准，也不预留目标。
2. `router-lxc-seed prepare`：唯一写入入口。再次展示目标和配方，但不展示预期的批准答案。操作者逐项比对后，在 60 秒内输入一行 `PREPARE <另行核准的配方摘要> <本次终端显示的随机码>`，不输入尖括号。随机码为 24 位小写十六进制。原包 SHA-256、旧随机码、多余空白、预排队响应和超时都会被拒绝。没有 `--yes` 或环境变量批准入口。
3. 工具在独占租约内通过 `WithReviewedMapping` 绑定接收端，沿用 `WithPreparedMapping` 的映射复核和禁止覆盖规则。写入前后复核输入代际及终端。60 秒限制进入写入的时间，整个命令另有 4 分钟上限。只写新临时根盘，独立封存后再用 `CheckPrepared` 回读。成功时在控制终端显示配方摘要和**待用磁盘**标识，后者不是未来实例的 ID。
4. `router-lxc-seed verify`：只读，按原始操作单、原件及同一目标配置独立复算并核对尚未使用的磁盘。磁盘已被后续创建步骤消费、输入缺失或映射被占用时，不能用这个命令确认原准备状态。不要将检查失败解读为“可以重做”。

退出码 `0` 仅代表指定步骤成功；`2` 表示拒绝或无法核实前提；`3` 表示写入后或独立复核时无法确认结果。进程中断、显示不完整或结果不明时保留目录和记录，不重试、不删除、不改名接管。后续原生创建必须另行核准，`RootfsSHA256` 使用获准的**派生配方**摘要，不是原包摘要。首次启动、DHCP/RA 检查、接网和迁移均需另行验收。

## 离线测试

```sh
go vet ./cmd/router-lxc-seed ./internal/lxcseed ./internal/lxclocal
go test -race -count=1 ./cmd/router-lxc-seed ./internal/lxcseed ./internal/lxclocal
OPENWRT_ROOTFS_FIXTURE=/绝对路径/openwrt-25.12.6-x86-64-rootfs.tar.gz \
  go test -race -count=1 -run '^TestPinnedFixture' ./internal/lxcseed
```

常规用例模拟控制终端、接收端和映射授权。可选原件测试实际核验并写入普通账户的临时根盘；没有原件时会明确跳过。均不构成真实飞牛特权映射、容器启动或网络验证。
