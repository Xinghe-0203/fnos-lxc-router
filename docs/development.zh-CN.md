# 开发、测试与 API

以下路径都从仓库根目录算起。目标是 Linux x86-64；探测模块依赖 Linux，Windows 或 macOS 上不要直接运行宿主预检。

## 1. 构建与检查

建议 Go 1.24+，使用标准库。[网页资源](../internal/panel/static)通过 `go:embed` 编进管理器，改完 HTML、CSS 或 JavaScript 要重编译，不需要 npm 打包。竞态测试在支持的 Linux 主机上需启用 CGO 并提供 C 编译器，**只在最终构建命令中**关闭 CGO。

```sh
go version
go vet ./...
go test -race -count=1 ./...
mkdir -p dist
GOENV=off GOWORK=off GOFLAGS= GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off \
  CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOAMD64=v1 go build -trimpath -buildvcs=false -ldflags '-s -w' \
  -o dist/router-manager ./cmd/router-manager
dist/router-manager --help
```

完整的本机检查还需要普通用户、Bash、Node.js、binutils、Python 3.9+、GNU coreutils、cmp 及飞牛脚本依赖。根据环境选一条：

```sh
bash packaging/fpk/check.sh           # 含本地 Unix 套接字检查
bash packaging/fpk/check.sh --offline # 跳过管理器的回环与 Unix 套接字检查
```

上面两条都会检查脚本、执行 Go 测试并在临时目录构建；**不生成正式 FPK**。离线选项不能代替套接字测试，模拟网关成功也不等于飞牛网关验收。要生成开发包，先按[打包说明](../packaging/fpk/README.md)核验官方 fnpack，再运行：

```sh
bash packaging/fpk/build.sh dist/router-manager
(cd packaging/fpk/dist && sha256sum -c *.sha256)
```

输出在 `packaging/fpk/dist/`，带 `preview-unsigned` 后缀。不要将密钥、真实缓存、磁盘、导出包或开发签名材料提交到仓库。

### 文档与截图的离线检查

在完整源码目录运行，只需要 Python 3.9+ 标准库：

```sh
python3 tools/check-docs.py
python3 tests/test_docs.py
```

[检查器](../tools/check-docs.py)扫描根目录及 `docs`、`cmd`、`internal`、`packaging` 下的 Markdown，核对行内相对链接、仓库根路径、图片和本仓库常用的 [GitHub 标题锚点](https://docs.github.com/en/get-started/writing-on-github/getting-started-with-writing-and-formatting-on-github/basic-writing-and-formatting-syntax#section-links)。对于 WebP，还核对文件头与声明长度；对 PNG 核对分块结构与 CRC，不解码像素。缺文件、错误锚点、目录越界和未闭合的代码围栏会报告位置并返回非零状态。外链不会被访问。

这不是完整的 Markdown 渲染器。自定义 HTML 锚点、引用式链接和跨行语法不在支持范围；截图内容、脱敏与布局仍需人工检查。修改下载表后另跑[演示回归](#一条命令回归演示流程)核对固定版本。

## 2. 选择运行方式

[命令行入口](../cmd/router-manager/main.go)使用同一二进制。每次实验选一个新的私有数据目录，尤其不要用模拟进程打开真实数据。

| 参数组合 | 硬件和数据行为 |
| --- | --- |
| `--runtime lxc --demo` | 模拟能力与网桥，预览 LXC 计划，不下载真实依赖。 |
| `--runtime lxc`（默认） | 读取本机能力，允许真实缓存和网络预览，不创建或运行容器。FPK 用此模式。 |
| `--runtime kvm --demo` | 模拟来宾状态，用小文件测试实例操作及迁移流程，仍会落盘。 |
| `--runtime kvm` | 探测虚拟化环境，允许真实缓存，不开放真实实例变更。 |
| `--runtime kvm --enable-live` | 真实 KVM 实验，可能创建磁盘、操作 libvirt 来宾及其网卡。仅限已验证的隔离实验机，绝非 LXC 开关。 |

`--demo` 和 `--enable-live` 互斥；LXC 拒绝 `--enable-live`。KVM 实验依赖主机自身的 KVM、libvirt（`qemu:///system`）、`virsh` 和 OVS 等能力，需要在主机上单独准备。不要把该模式加进飞牛启动脚本。

- `--data-dir` 默认 `./router-data`，`--token-file` 默认其下的 `management.key`。首次启动可自动生成；现有密钥文件须由当前用户持有，使用独立、非链接的普通文件（建议 0600）。不要用符号链接或硬链接。
- `--listen` 默认 `127.0.0.1:8975`，必须填写回环 IP 和端口，不能使用通配地址。`--socket` 改用绝对路径的 Unix 套接字，替代 TCP。非空 `--gateway-prefix` 只允许配合套接字使用 `/app/fnos-router`。

## 3. 最小可复现的预览

### 一条命令回归演示流程

编译后用普通用户运行[本机检查脚本](../tools/check-preview.py)，只传入本次受信构建的管理器路径：

```sh
python3 tools/check-preview.py dist/router-manager
```

脚本使用 Python 3.9+ 标准库，启动临时管理器，绑定 `127.0.0.1` 的随机端口。各模式使用独立临时目录和临时密钥，不接受 NAS 地址、外部归档或现有密钥。先确认 `demo=true`、`live=false`，再发送模拟操作。正常结束、检查失败或中断时会回收测试进程和临时文件。

- **LXC 演示**：校验管理密钥和状态时间。确认首页逐一引用本地脚本和样式，再核对首页及这些资源的响应类型、缓存策略和实际字节。若提示 `stale embedded panel`，请从同一份源码重新编译管理器。将演示管理器返回的固定依赖 ID、版本、字节数和摘要与[发布依据表](../internal/downloads/README.md#固定版本及校验依据)逐项比对。这只验证代码与文档一致，不访问上游站点。分别预览 DHCP 客户端及静态地址，拒绝矛盾参数和不允许的写入，确认实例、下载、导出及任务目录为空。
- **KVM 演示**：检查断网启动、模拟试接与撤回、运行时拒绝导出。对停机后的 4 KiB 合成盘写入随机标记；截断归档应被拒绝且不残留文件，完整副本应使用新 ID、保留相同字节并等待网络复核。在另一次模拟试接未确认时重启管理器，检查旧试接失效、原密钥可用、导入隔离仍在，并验证仍能停机导出和重新试接。这里模拟网卡随进程退出而消失，不能用来推断真实来宾的断链行为。

KVM 试接每次单独确认。到期后，即使页面不再打开，管理器在运行时也会复查归属并尝试撤回。读取、接口状态核实或写回失败时保留待处理状态，约 5 秒后重新检查；不会改其他实例或持久网卡。真实网卡的撤回尚未在飞牛验证，不能拿倒计时替代手动断开或[故障撤回步骤](network-and-acceptance.zh-CN.md#5-单终端试接和故障撤回)。

在页面上，超过 2 分钟的读数，以及当前无法核实的网桥或实例，不能用来提交 KVM 试接或导入后的网桥映射。这项页面保护不替代服务端复核，也不会因读数变旧而禁止断开操作。关闭原弹窗、刷新后重新核对。

默认 `bash packaging/fpk/check.sh` 会运行以上两项，`--offline` 跳过管理器的回环及 Unix 套接字检查。Go 单元测试仍可能使用本地模拟服务。脚本没有启动真实 LXC 或 KVM，不能证明 LXC 迁移、飞牛网关、实际流量或 OpenClash 可用。实测范围见[分层验收记录](validation.zh-CN.md)。

默认检查也会运行[正常停止回归](../tools/check-cache-stop.py)：分别模拟卡住的合成缓存上传、浏览器建立但未使用的连接，以及只发了一半请求头的连接。每种情况只向临时回环管理器发一次 SIGTERM。重启前后核对原管理密钥、旧缓存和索引，保留原有的无关残留，只清理本次请求写入的半包。这不是断电、SIGKILL 或后台下载任务的清理保证。

正常停止也会拒绝新后台任务，取消已有任务，并与 HTTP 清理共享最多 5 秒的等待时间；超时不会报告干净退出。[竞态测试](../cmd/router-manager/http_shutdown_test.go)验证合成后台任务先自行清除所拥有的暂存文件，再结束服务。它不保证恢复被强制中止的任务，也不自动清理历史文件。

需要复核 KVM 实验的保留上限与重启行为，可运行 [80 份合成归档回归](../tools/check-export-retention.py)：

```sh
mkdir -p dist
mkdir -m 700 dist/export-retained
python3 -OB tools/check-export-retention.py dist/router-manager \
  --work-dir "$(realpath dist/export-retained)"
```

它只启动临时本机回环演示，不读取真实备份。逐份比对管理器列出的 ID、长度、修改时间，以及重启前后下载的字节；另外核对超限拒绝与其他任务照常执行。每次运行保留独立私有子目录，包含临时管理密钥和合成文件，不要提交或对外分享。

### 可选：只测演示管理器进程

在可读取本人子进程 `/proc` 的 Linux 开发机运行 `python3 tools/check-preview.py --measure dist/router-manager`。它不进入默认构建，不接受目标地址或并发参数，也不运行日常回归。程序只启动一个回环 LXC **演示**管理器：

1. 预热 10 秒，不计入结果。随后依次记录 60 秒空闲、60 秒只读轮询，每秒采样一次。定时偏差超过半秒会中止，不追赶或增加并发。
2. 轮询阶段每 2 秒顺序读取 `status`、`bridges`、`dependencies`、`instances` 四个接口，各自使用新的回环 HTTP 连接。共 30 轮、120 个请求。报告的延迟是一轮四次请求的总用时（含连接与解析），不是单次响应或 DNS 延迟。请求失败即停止，不得只采纳出错前的数据。
3. 输出两行 JSON。[`smaps_rollup`](https://docs.kernel.org/filesystems/proc.html) 的 `Rss` 记录子进程驻留内存，单位 KiB。报告中位数和**采样最大值**，未捕获采样间峰值。按 [`stat` 字段定义](https://man7.org/linux/man-pages/man5/proc_pid_stat.5.html)取用户态与内核态 CPU 时钟滴答增量，除以 `SC_CLK_TCK` 和实际经过的秒数，换算成单核百分比。增量为 0 只表示低于计时粒度。

此处不计客户端或浏览器进程、真实宿主探测、文件传输、来宾及实际网络负载。要比较完整旁路由方案，请另按[同口径资源验收](network-and-acceptance.zh-CN.md#7-后续实验如何比较资源占用)执行。

### 可选：浏览器交互与响应式布局

在**授权的隔离开发机**上按 [Playwright for Python 官方说明](https://playwright.dev/python/docs/library)准备 Python 包和 Chromium，编译管理器后运行：

```sh
python3 tests/panel_browser.py dist/router-manager
# 若已有受信的系统 Chromium，可加 --chromium /实际路径/chromium
```

[浏览器脚本](../tests/panel_browser.py)使用临时目录与本机回环端口。与上面的纯演示脚本不同，它还会开启非演示 LXC / KVM **只读探测**，可能查询开发机已有的 OVS、Incus 或 libvirt。不要在生产 NAS 上运行，也不要为通过检测增加系统权限。Playwright 和浏览器不随 FPK 分发，不属于默认构建依赖。

检查覆盖四个页面、320 至 1440 像素的多个视口、明暗主题与无障碍显示、计划地址和实际地址分离、模拟任务中断与重新查询、锁定及密钥不落浏览器存储。测试还通过替代响应复现网关会话失效、网桥信号与地址冲突，核对提示和不自动重发的行为；**这些响应不是实际飞牛或 OVS 的探测结果**。

KVM 演示的导出和恢复使用本机 Go 管理器生成的 `.fnrb`，覆盖浏览器下载、原包导入为新副本、未映射前禁止启动、映射后断网启动和关机。还检查截断输入、缺少回执以及合成 EFI 标记时的限制。这些行为不能证明 LXC 或真实 KVM 已恢复。

[传输界面](migration.md#浏览器里的保存结果)另测两条路径：小包交给浏览器下载并读取落盘文件；流式保存使用模拟的文件选择器和可写流，分别在等待写入时取消或触发网关重新锁定，应只中止一次且不提交写入。后者不代表操作系统的原生保存窗口或大文件落盘已验证。

需要检查离线导入界面时，运行 `python3 tests/panel_browser.py dist/router-manager --cache-fixture`。它使用非演示模式管理器，向临时缓存上传含发行标记和模拟文件头的合成归档，再上传一份只用 gzip 压缩的普通文本。预期第一次导入通过，第二次显示错误，刷新后 API 和页面仍显示第一份归档的入库摘要。不解包、不启动来宾、不需要真实固件。

可选参数 `--trial-expiry` 用于 KVM 演示试接。它让浏览器时钟比服务端快一小时，保持管理器时间不变，实际等待 75 秒试接到期，检查服务端自行撤回**模拟网卡**，浏览器没有代发确认或断开请求。可和 `--cache-fixture` 同时使用；这不代表真实 OVS 端口或 LXC 网络已验证。

请勿以 `python -O` 禁用该脚本的断言。可选的 `--screenshots` 会写入包括宿主探测结果在内的截图，分享前必须检查并脱敏。

### 可选：回环上传中断与替换

先按 [iStoreOS 离线准备](istoreos-offline.zh-CN.md#本地复现)分别生成 25.12.6 和 24.10.8 两份 `staging.tar.gz`，在下例中替换两个样本路径。只接受[记录过相同字节数和摘要的衍生测试包](istoreos-offline.zh-CN.md#验证与边界)，不是原始固件、用户实例备份或任意归档。转换工具或 Go 版本不同可能得到不同字节；不匹配时先核实原因，勿直接修改脚本中的摘要。

用普通用户运行。除两份输入外，另需本地磁盘至少 1 GiB 可用空间。工作目录须已存在、归本人所有、权限 `0700`，请勿选内存盘。示例假设主目录在磁盘上。

```sh
testdir=$(mktemp -d "$HOME/router-cache-check.XXXXXXXX")
python3 tools/check-cache-transfer.py dist/router-manager \
  --work-dir "$testdir" \
  --rootfs-25 /实际路径/25/staging.tar.gz \
  --rootfs-24 /实际路径/24/staging.tar.gz
```

[检查脚本](../tools/check-cache-transfer.py)不会加入默认构建。它用本次受信构建的管理器，在独立临时子目录启用**非演示 LXC 缓存**，只连接随机回环端口的依赖清单与自备文件导入接口。先后验证 8 MiB 断传、同条目并发写入、错误摘要、正确替换和两次重启，直接读回缓存字节复算 SHA-256。正常结束、检查失败或收到可捕获的中断时会清理进程及临时子目录，保留输入和外层工作目录。详见[验证记录](validation.zh-CN.md#独立-linux-验证来源和大文件缓存)。

### 手动查看预览返回值

在终端 A 启动，记下输出的目录名，保留进程：

```sh
demo=$(mktemp -d)
echo "$demo"
dist/router-manager --runtime lxc --demo --data-dir "$demo"
```

在终端 B 把第一行路径改成上面的实际值。示例只连本机演示服务，密钥不会进入 URL 或命令行参数。

```sh
demo=/tmp/替换为本次演示目录
python3 - "$demo" <<'PY'
import http.client, json, pathlib, sys
key = (pathlib.Path(sys.argv[1]) / "management.key").read_text().strip()
def api(path, data=None):
    conn = http.client.HTTPConnection("127.0.0.1", 8975, timeout=10)
    try:
        body = None if data is None else json.dumps(data)
        conn.request("GET" if data is None else "POST", "/api/v1/" + path,
                     body, {"Authorization": "Bearer " + key, "Content-Type": "application/json"})
        response = conn.getresponse()
        if response.status != 200:
            raise RuntimeError((response.status, response.read().decode()))
        return json.load(response)
    finally:
        conn.close()

status = api("status")
if not status["demo"] or status["runtime"] != "lxc":
    raise SystemExit("不是 LXC 演示服务，停止。")
print(api("lxc/plan", {"name": "lab", "bridge": api("bridges")[0],
      "imageId": "openwrt-rootfs-x86-64", "addressMode": "dhcp",
      "memoryMiB": 512, "vcpus": 1}))
PY
```

应看到模拟网桥、隔离步骤和警告；不会拿到运行中的容器或真实租约。结束后在终端 A 按 `Ctrl+C`。

## 4. 接口速查

手动管理员包 1.1.6 的 `POST /api/v1/instances/{id}/diagnose` 沿用原有操作。运行中的 LXC 可额外返回 `guest`。布尔值 `forwarding`、`defaultRoute`、`redirects`、`dnsListening` 对应 IPv4 转发、主表默认路由、ICMP 重定向和 IPv4 UDP 53 监听。`openClash` 取值为 `running`、`stopped`、`disabled`、`absent` 或 `unknown`。`mode` 为 `tun`、`standard` 或 `unknown`。`tunDevice`、`tunInterface`、`tunRoute` 分别对应字符设备、utun 接口及匹配的 IPv4 路由。检查不可用时省略 `guest`，请同时读取 `problems`。这些值不参与权限、启动或恢复决策。

1.1.7 的实例列表和运行中诊断都可返回 `lanIPv4` 和 `gateway`。静态模式仅当来宾实际持有规划地址时返回 `lanIPv4`。DHCP 模式由宿主打开来宾 PID 对应的网络命名空间，在独立子进程中用宿主 `nsenter` 和 `ip` 只读查询 `eth0` 的 IPv4 路由。要求唯一的本地地址也出现在 `lxc-info` 的结果里，另核对主表默认网关。不会进入来宾挂载命名空间。无法核实时不选用列表首项作为 LAN 地址，也不会以 Docker 网桥可达判定启动就绪。DNS 监听检查匹配 LAN 地址或通配地址，排除只绑定回环地址或其他网桥的套接字。

对运行中的实例，诊断在单次 `lxc-attach` 内执行固定的只读脚本，结果只接受约定枚举，不会回传原始配置、节点或日志。不会在自动刷新时运行或发起外网站点测试。

1.1.7 在 `state=stopped` 时可返回 `startChecks`，只检查宿主和停机文件，不启动实例、不改写配置。请同时展示 `problems`。未执行的检查省略对应字段。

| 字段 | 值和含义 |
| --- | --- |
| `address` | 计划静态地址和前缀长度，不能当作已获取的 LAN 地址 |
| `console` | `headless` 使用受管无控制台配置，`migrate` 下次启动迁移旧默认值，`custom` 保留自定义设置，`blocked` 需要人工核对 |
| `probe` | `dhcp` 启动后申请，`passive` 仅完成本机与缓存检查，`no-reply` 主动探测无应答，`cached` 缓存冲突，`responded` 实时应答，`blocked` 网桥或地址检查被阻止，`failed` 探测异常 |

手动启动前和关机诊断会检查静态地址冲突。若宿主缺少可用的 BusyBox 或 arping 小程序，保留已有的本机、其他实例和 ARP 缓存检查。发现冲突记录不会因一次探测无应答而放行。启动完成前和手动诊断运行中的容器时，还会在所选网桥复核实际 LAN 地址的应答 MAC，包括 DHCP 地址。日常列表刷新不会触发 ARP 探测。发现其他 MAC 时，容器保持运行，面板提示核对地址。管理器只记录固定的[启动失败分类](../packaging/fpk/manual.zh-CN.md)，不记录原始应答。

以下路径相对 `/api/v1`。飞牛入口再加 `/app/fnos-router` 前缀。飞牛打包应用仅依赖平台注入的管理员身份，不需要 `Authorization` 请求头；本地独立运行时所有 API 需要单个 `Authorization: Bearer <开发密钥>`。网关的管理员身份由平台注入，不由浏览器脚本自行添加。访问边界见[架构说明](architecture.zh-CN.md)。JSON 参数提交一个对象，不加未知字段。二进制上传直接发送文件内容，不是 multipart。

| 方法和路径 | 作用与限制 |
| --- | --- |
| `GET /status` | 包含 `runtime`、`demo`、`live`、`report`、服务端探测完成时刻 `observedAt`（UTC）以及管理器进程在线时长 `managerUptimeSeconds`。两项时间均不代表旁路由或 OpenClash 的运行时长。 |
| `GET /bridges` | 当前能核实的网桥名。读取失败时不要退回任意手填桥名。 |
| `GET /dependencies` | 依赖条目、版本、摘要与缓存状态。非演示 LXC 的本地根盘可有 `inventoryPlugin` 格式提示，不是校验或安装回执。 |
| `POST /dependencies/{id}/download` | 固定发布物异步下载，不接收任意 URL。 |
| `POST /dependencies/{id}/verify` | 空请求体，手动重读已缓存的固定发布物。同步返回 `id`、`size`、`sha256`；仅通过结构检查的根文件系统和系统盘另有 `structure`（`rootfs` 或 `image`）。不联网、不验签、不安装。 |
| `POST /dependency-sets/openclash/inventory` | 仅非演示 LXC，空请求体、无参数。重读当前固定派生归档和匹配的插件；仅返回[离线清单](../cmd/openclash-check/README.md#如何解读结果)，不下载、修复或安装。忙碌或核对期间缓存变化返回 409，取消或超时 408，文件不支持或不匹配 422。 |
| `POST /dependencies/{id}/import` | 离线导入。自备条目要求 `X-Artifact-SHA256`，不能用它覆盖官方摘要。详见[条目和限制](../internal/downloads/README.md)。 |
| `GET /instances`（LXC） | `runtime=lxc`。普通预览包为 `instanceControl=unavailable`、`instances=[]`；手动管理员包为 `instanceControl=local`，返回的 `storage` 含 `instances`、`exports`、`snapshots`、`app`（各含 `total` 和 `available` 字节数，无法读取时为 null）、`reserve`、`maxArchive`。每项含 `limitsConfigured`（仅反映配置文件）、`config`、`state`、`connected`、`veth`、`ovsPort`、`ovsLink`、`addresses`、`pid`，并附 `guest`（`source=local-lxc`，仅反映首个实例，概览使用完整列表统计）。不枚举 KVM 文件。 |
| `GET /lxc/review` | 仅启动身份已核实的非演示 FPK。由 `GET /instances` 的 `reviewProtocol=local-once/v1` 标识。手动查询候选窗口，不主动连接。`reason` 为 `not-configured`、`untrusted`、`busy` 或 `local-review-required`，仅最后一个返回 `available=true`，不等于已授权。 |
| `POST /lxc/offline/{action}` | 网页面向单次本机核对的断网入口。仅 `prepared`、`create`、`start`、`stop`、`status`，请求体与 `POST /lxc/review` 的同步核对格式相同，路径和正文动作必须相同。请求头 `X-Fnos-Operation` 为独立的随机 32 位小写十六进制查询编号，非全零、不同于票号。`202 accepted` 仅为受理。相同编号、票号和动作的重复请求只返回原受理结果，不再次发送。相同编号改动作或票号返回 409；相同票号换编号、跨入口重复或繁忙返回 429。 |
| `GET /lxc/offline/result` | 同样的双重认证和 `X-Fnos-Operation`，不带查询串或正文，不触达宿主。核对 `operation`、`action` 和 `phase`：`pending` 等待本机，`not-submitted` 未发送，`unknown` 结果不明，`observed` 才有 `local-terminal` 的回读状态及 `observedAtMs`、`checkedAtMs`。`prepared` 只接受 `disk-verified`，不能用实例状态或恢复回执代替。回执有效期不足 30 秒，查不到编号返回 404。失联时只读查询，禁止重发。详见[交接说明](native-review.zh-CN.md#提交后怎样看结果)。 |
| `POST /lxc/review` | 旧同步入口不接受 `prepared`。严格匹配[一次性请求](../internal/offlinerequest/README.md)，`application/json`，最多 128 字节。仅[本机 root 终端](native-review.zh-CN.md)明确确认且后端核实最终状态才返回 200 和 `source=local-terminal`、`action`、`state`、`observedAtMs`。409 未能交接，429 请求忙，502 结果未确认。错误不自动重试。 |
| `POST /lxc/plan` | 仅 LXC 模式，只读规划，须选择当前可见的 OVS 网桥。`imageId` 可省略或留空；非空需为清单中的 rootfs 编号，不执行镜像校验。不保存实例，不分配地址。 |
| `GET /ovs/bridges` | 仅手动管理员包的非演示 LXC。返回每个 OVS 网桥的真实宿主状态：`status`、`operState`、`carrier`、`adminUp`、`mtu`、`mac`、`flags`、`addresses`，以及端口列表（`name`、`ofport`、`link`、`admin`、`type`、`mac`）。只读，不改网桥、端口或流表。 |
| `POST /instances`（LXC） | 仅手动管理员包。异步创建停止状态的容器；`imageId` 可为已缓存的 rootfs 或系统盘镜像（系统盘由本机服务校验摘要后转换为 rootfs）。静态地址会先检查本机地址、网桥 ARP 与其他容器，冲突返回失败任务并说明原因。 |
| `POST /instances/{id}/{action}`（LXC） | `start` 同时核对 `ok`、`state=running` 和 `networkReady=true`。已运行的实例也检查网络。`stop` 等待正常关机。`remove` 删除停机实例。`diagnose` 读取状态、veth、OVS、地址和问题列表。`install` 接受 `artifactId`，由来宾包管理器安装。 |
| `POST /instances/{id}/configure`（LXC） | 仅关机状态，提交表单中的 `revision` 和可编辑配置。可指定 `applyLimits=true` 补写 CPU 与内存配额。保存成功须同时收到 `ok=true` 和 `state=stopped`。 |
| `POST /instances/{id}/export`、`snapshot`、`restore`（LXC） | 前两者发送空对象。恢复必须提交 `{"snapshot":"本实例文件名","sha256":"64 位小写十六进制摘要"}`。返回 HTTP 202 和任务，查询结果见下文。 |
| `GET /lxc/archives?kind=snapshots&page=1&container={id}` | `kind` 为 `exports` 或 `snapshots`，可省略容器筛选。返回 `page`、`pages`、`total`、`bytes` 和 `items`。每页最多 20 份，含文件名、大小、创建时间、实例及 `version`。兼容入口省略 `page` 时返回含摘要的数组。 |
| `GET /lxc/archives/{kind}/{name}/digest?version={version}` | 文件版本标识仅供核对选择，不能当作内容摘要。按需计算并返回 `name`、`version`、`sha256`。文件已变化时须重新选择。 |
| `GET /lxc/archives/{kind}/{name}` | 下载一个归档；`kind` 为 `exports` 或 `snapshots`。 |
| `POST /lxc/snapshots/delete` | `{"snapshot":"…","sha256":"…"}`，删除一个本机快照。旧客户端可省略摘要。 |
| `POST /lxc/exports/delete` | `{"export":"…","sha256":"…"}`，删除一个本机备份。文件名和 64 位小写十六进制摘要均必填。 |
| `POST /lxc/import` | 上传容器备份（请求体为归档原始字节），恢复为**新容器**（新 ID、新 MAC）。可选请求头 `X-Fnos-Import` 为 JSON，可附加 `sha256`（64 位小写十六进制），非 ASCII 字符需使用 JSON Unicode 转义。可覆盖 `name`、`bridge`、`addressMode`、`address`、`gateway`、`dns`、`mac`。地址冲突时返回 409 并说明。 |
| `GET /jobs/{id}` | HTTP 202 仅代表已受理。`status` 从 `running` 变为 `done` 或 `failed`。LXC 归档另有 `unconfirmed`，需人工核查结果。 |

**LXC 归档任务**由管理器接管，刷新后从 `GET /status` 的 `archiveJobs` 恢复跟踪。`kind` 分别为 `lxc-export`、`lxc-snapshot`、`lxc-restore`，`target` 是实例 ID。提交可附随机的 `X-Fnos-Operation`（32 位小写十六进制且非全零）。管理器保留记录期间，同一编号和同一请求会返回原任务，参数不一致会拒绝。记录仅在内存中保留，重启或记录淘汰后不可依赖该机制重试。

同一时间只执行一项归档写入，操作期间拒绝对目标实例的其他写入。特权命令的 15 分钟预算含排队时间。收到 `done` 后检查 `archive` 的实例、名称、大小和摘要。恢复任务的 `archive` 表示**恢复前的自动快照**，后续步骤失败时也可能返回该快照。中断后应先只读查询任务及实例，勿自动重发。

仅经启动校验的非演示 FPK 可以读取[管理员提供的同机快照](offline-incus.zh-CN.md#给面板提供一次来宾快照)。`GET /instances` 不接受查询参数和请求体。仅当 `guest.source=operator-snapshot`、`reason=observed` 时，`running` / `stopped` 表示采样时的状态。时间戳是服务器的毫秒时间；`checkedAtMs - observedAtMs` 必须在 [0, 30000) 内，前端还会扣去请求耗时并在到期后独立清除显示。`source=none` 时状态为 `unknown`：`not-configured` / `no-sample` 表示缺少登记或快照，`untrusted` / `invalid-or-expired` 表示来源、代号、格式或时效未核实，`standalone` / `demo` 不读这两个文件。没有任何返回值能启用容器操作。

非演示 LXC 的 `status.report.bridgeLinks` 描述网桥**本地接口**：`bridge`、`operState`、`carrier`、`status` 及可选的 `mtu`。查询桥名成功不等于接口已启用，更不证明上联正常。网络预览返回的 `network.verdict` 与 `report.ready` 是两个独立判断：

- `blocked`：有冲突、信息不完整，或链路尚未确认可用。即便 HTTP 返回 200，也不能继续接入。
- `review`：在本次读取范围内没有命中冲突，仍需人工核对租约、VLAN 与离线设备。`rollback` 是文字建议，不会触发自动回退。
- 老版本、演示或无证据时可能没有这些字段。不要把缺失值、未分配的 DHCP 地址或 `not_seen` 渲染成“安全可用”。[字段语义与观测范围](../internal/lxcprobe/README.md#如何读候选地址检查)

网络请求参数：`name` 为非空名称，最长 60 个字符；`memoryMiB` 为 128–8192，`vcpus` 为 1–8。`addressMode=dhcp` 时不提交静态字段；`static` 时提供 `address`（私网 CIDR）、`gateway` 和 `dns`（字符串数组）。MAC 可省略。数值是输入上限，不是已为容器分配的资源。

**以下是 KVM 实验接口，不是 LXC 迁移接口。** LXC 不读取 KVM 实例清单，创建、导入和实例动作（含 `console-plan`）均返回 409；KVM 也不能获取 LXC 网络计划。不要跨模式共用数据目录。KVM 实例相关写操作限于模拟或显式开放的实机模式：

| 接口 | 作用 |
| --- | --- |
| `GET /instances`、`POST /instances` | 列表、异步创建。真实创建用受支持的磁盘而非 rootfs。 |
| `POST /instances/{id}/{action}` | `console-plan` 获取控制台建议，`review` 复核导入映射，`start` / `stop` 启停，`connect` / `confirm` / `disconnect` 试接、确认与断开，`export` 停机导出。确认须提交试接时从列表读到的 `{"trialId":"…"}`，旧代次、缺失和过期均不保留网卡。 |
| `GET /exports` | 只读列出 KVM 实验保留的归档 ID、字节数和文件修改时间。最多 80 条，截断标记不代表已有档案被删除。 |
| `GET /exports/{id}` | 使用归档 ID（最初的导出任务 ID）下载保留文件，不是实例 ID；管理器重启后仍可用。 |
| `POST /import` | 上传受支持的整机归档，导入为新实例，不能直接作为 LXC 恢复。 |

常见响应：`400` 输入或校验错误，`401` 密钥错误，`403` 飞牛身份不符合要求，`409` 当前模式或状态不允许，`429` 任务队列已满，`503` 无法查询网桥。先区分是网关还是应用在应答：未登录时，某些 fnOS 版本会以 HTTP 200 返回纯文本 `invalid token`。状态接口必须同时核对 JSON 类型和预期字段，不能只看响应码。应用返回失败时先读 `error`，再结合[排障表](README.md)判断。接口定义以 [HTTP 路由与处理器](../cmd/router-manager/http.go) 为准。
