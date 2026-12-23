# 飞牛旁路由管理器 · FPK 构建与安装

> 这页默认说明 **普通包**（包账户）。若仅供自己手动安装，需要受限 root 本机服务（真正创建/运行 LXC 旁路由、读取 OVS 端口详情、安装 OpenClash、容器备份与恢复），请看[手动管理员包](manual.zh-CN.md)。两种包拥有相同应用 ID，不可同时安装，也不能把普通包原地提权。普通包的复核命令会拒绝手动包，不能混用送签材料。

仅面向隔离的 Linux x86_64 / fnOS 测试环境，统一网关要求 fnOS 1.1.3100 或更高。**当前仅可构建未签名调试包，不能用于生产网络。** 本包固定 `--runtime lxc`，不传 `--enable-live`。可检查环境、管理镜像、预览网络方案并提交本机复核请求。Web 进程不能直接启动容器或虚拟机。没有独立 TCP 端口，不内置固件、根盘、OpenClash 插件或内核、LXC、OVS 等第三方依赖。

应用中心和桌面入口使用「飞牛旁路由管理器」。应用 ID、桌面启动键和统一网关路径不变。名称不表示通过生产验收；调试包仍按下文处理。

**管理器可复现，不等于整包可复现。** 2026-12-14 从[同一源码提交](https://github.com/Xinghe-0203/fnos-lxc-router/commit/e195d585cf60522bd72813fa069f4d914e07bac4)在两个本地目录用固定版本的 Go 和 fnpack 各构建一次。管理器及包内业务文件一致，但 fnpack 写入了不同的归档成员时间，连带改变内层归档和外层校验字段，导致两份 FPK 的 SHA-256 不同。每个包单独校验，不能互用摘要或将旧包的安装结果套到新包。这两份都是未签名、未发布的调试产物，不代表生产版签名或安装验收。

## 一个 FPK 里有什么

应用中心只直接启动 `app/server/router-manager`，以普通包用户运行。管理面板内嵌在管理器中。另有一个不可执行的 `app/server/operator-kit.tar`（0644），用于把**同一次构建**的本机工具一并交接，不必再逐个寻找匹配版本。它不在网页目录，不会由安装脚本解开或启动。

| 工具 | 用途 |
| --- | --- |
| `router-lxc-seed`、`router-lxc-review`、`router-lxc-acceptance` | 首盘准备、本机操作复核、独立观察核对 |
| `router-lxc-cold`、`router-lxc-pending` | 冷备迁移、未决记录检查 |
| `router-lxc-ovs-lab`、`router-lxc-ovs-worker` | 隔离桥接检查、未登记信任根的参考工作进程 |
| `openclash-check` | 检查 OpenClash 配套材料，不是插件或内核 |

工具包固定为 USTAR，只有 `operator-kit.json` 和上表八个 0600 普通文件。清单 `fnos-operator-kit/v1` 绑定管理器与每个工具的 SHA-256。**包内清单不是独立授权。** 不能从可被包用户写入的目录直接提权运行工具。工具的可信来源、独立安装、本机确认、监督与故障撤回仍需单独核准；随包携带不表示能直接接入网桥。

### 只读核对未签名包

在[独立复核环境](../../docs/helper-pair.zh-CN.md)用普通用户执行。先从独立可信记录取得 40 位 Git 根树 `TREE`（不是分支或提交 ID）、目标版本 `TARGET`、包的绝对路径 `FPK` 和整包 SHA-256 `FPK_SHA`。只使用可信源码和本地工具链，不运行待检包中的文件。

```sh
python3 -IB packaging/fpk/helper_pair.py inspect-kit "$TREE" "$TARGET" "$FPK" "$FPK_SHA"
```

程序离线重编管理器及八个工具，逐字节比较后输出 `debug_kit_bytes_only`。记录 `operatorKitSha256` 和 `bundledToolSha256`。重打包并重写自带清单也不能替代可信重编。此命令不生成安装目录，不验签，不确认设备兼容性。正式送签材料另走[两阶段复核](#复核送签前后对应的本机工具)。

## 本地构建

在仓库根目录，用 Go 1.24+、Linux、Bash、binutils、Python 3.9+、GNU coreutils、cmp 和[官方 fnpack](https://developer.fnnas.com/docs/cli/fnpack/)：

```sh
mkdir -p packaging/fpk/.work
curl -q -fSL --proto '=https' --proto-redir '=https' https://static2.fnnas.com/fnpack/fnpack-1.3.4-linux-amd64 \
  -o packaging/fpk/.work/fnpack
echo "f1c8579c161b4dea79cbe193343a32a52b238a77312c73ade7672880408a0269  packaging/fpk/.work/fnpack" | sha256sum -c -
chmod 755 packaging/fpk/.work/fnpack
GOENV=off GOWORK=off GOFLAGS= GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off \
  CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOAMD64=v1 go build -trimpath -buildvcs=false -ldflags="-s -w" \
  -o packaging/fpk/.work/router-manager ./cmd/router-manager
packaging/fpk/build.sh packaging/fpk/.work/router-manager
(cd packaging/fpk/dist && sha256sum -c *.sha256)
```

这个 SHA-256 是本次从官方 HTTPS 下载后记录的文件指纹，不是官方签名。构建器在执行工具前强制复核其字节，包括通过环境变量或 PATH 指定的工具。已有 fnpack 可用 `FNPACK=/绝对路径/fnpack` 指定。验证器可选：将 `FNOS_VALIDATOR` 指向 [FNOSP 官方校验脚本 `scripts/validate_fnos_project.py`](https://github.com/FNOSP/fnos-developer-skill/blob/ef941f19266db51ea8f8f3654e1c4ffc5d2a7286/scripts/validate_fnos_project.py) 的本地绝对路径，再运行构建。构建只复制白名单文件，并复查成品内外两层归档、进程身份、网关参数和二进制摘要。生成 `dist/*-preview-unsigned.fpk` 与 SHA-256 文件。

暂存根目录必须是 0700；内部目录、生命周期脚本和管理器必须是 0755，其他文件（包括内层归档 `app.tgz`）必须是 0644。构建会统一这些权限，不依赖构建者的 umask。`verify.py` 在暂存和打包后分别核对权限，过宽或过窄都会报错；最终写入的未签名 FPK 文件为 0600。

`fnpack build --nosign` 只供开发者本地调试，不能当正式发行包分发或上架。正式提交前需完成真机验收，再按[官方签名说明](https://developer.fnnas.com/docs/quick-started/app-signing/)使用开发者证书重建；私钥留在仓库外。

打包与暂存检查都会用当前源码及本地 Go 工具链离线重建管理器和八个工具，将管理器与传入的已测试文件逐字节比较，并在打包后再次核对工具包摘要。即使面板相同，后端或构建参数不同也可能导致检查失败。请用上面的命令在同一源码树、同一工具链下重新构建并复测，不要跳过检查。比对只证明本次构建一致，不验证代码来源、签名或运行能力。

开发构建不写入本机源码路径或 Git 提交戳。复核时仍应分别记录源码树、Go 和 fnpack 版本、管理器与整包的 SHA-256。相同管理器字节不意味着整个 FPK 可逐字节复现。

## 首次准备无网根盘：配套独立工具

从零准备[固定版本的 OpenWrt 根盘](../../cmd/router-lxc-seed/README.md)时，除了普通包用户运行的管理器、独立复核工具和观察器，还需要 `router-lxc-seed`。按[离线配对说明](../../docs/helper-pair.zh-CN.md)分别取得和独立复核各项摘要；新装流程的三个命令都要带 `-fresh`：

```sh
python3 -IB packaging/fpk/helper_pair.py export-fresh "$TREE" "$TARGET" "$FPK" "$FPK_SHA" "$BUNDLE"
# 审核人在独立可信环境重新构建和比对；不得将导出结果直接当作批准摘要。
python3 -IB packaging/fpk/helper_pair.py check-fresh "$TREE" "$TARGET" "$FPK" "$FPK_SHA" "$BUNDLE" "$APPROVED_PAIR_SHA"
# 仅在获准的隔离测试结束并取得独立见证记录后使用。
python3 -IB packaging/fpk/helper_pair.py audit-fresh "$TREE" "$TARGET" "$FPK" "$FPK_SHA" \
  "$BUNDLE" "$APPROVED_PAIR_SHA" "$EVIDENCE" "$LAUNCH_SHA" "$WITNESS_SHA" "$RECIPE_SHA"
```

- 所有配对模式都先用同一 Git 树重建并核对全部九个程序。`fnos-helper-pair/fresh-v1` 只登记管理器、复核、观察和首盘四个角色，外部目录多一个不可直接执行的 0600 文件 `router-lxc-seed`。原三个命令和 v1 文件集不变，不能混用或降级核验。
- `fnos-helper-witness/fresh-v1` 在原见证字段上增加 `seed`（与 `helper` 相同的单独安装、属主和权限要求，摘要改为 seed 的摘要）。`proofs` 另需五份不同的原件索引：`approvedSeedSource`、`separateSeedInstall`、`seedInspect`、`seedPrepare`、`seedVerify`。准备工作先于 `create`，原九行观察记录不变。配方摘要与准备盘身份须按根盘说明分别核验，不要上传私密资料。
- 配对工具不安装、授权或执行 seed 和 root 复核工具；二者只以非执行数据随包携带，不注册服务。离线核对不能证明系统支持、安装成功或已放行。只适用于未签名的隔离调试包，不能替代正式签名和真机验收。

## 签名前交接（不生成安装包）

构建机不接触签名材料。在 Linux 上用普通用户和 GNU tar，选择已通过测试的管理器。只需上面的 Go 构建步骤和本地测试依赖，不需要下载 fnpack。

```sh
bash packaging/fpk/build.sh packaging/fpk/.work/router-manager --prepare-signer
```

这一步离线重建、比对管理器并检查应用目录和生命周期。它不调用 fnpack、外部验证器或签名服务。输出是临时目录中权限为 0600 的 `fnos-router-signer-input.*.tar` 和它的 SHA-256。归档只包含应用目录，统一成员时间和属主，**不是 FPK，也不是签名成功、功能完备或可以发布的证明**。将源码提交、管理器摘要和交接摘要通过可信渠道交给审核人。只交接这个 tar，不要把工作区或私钥一并传输。

1. 持证人在独立签名机上对收到的 tar 运行 `sha256sum`，和审核记录逐字核对。不同就停止。使用普通用户，在空的私有目录里用 `env -u TAR_OPTIONS tar --no-same-owner --same-permissions -xf /绝对路径/交接文件.tar` 解包。不要执行里面的脚本，不要把证书或密钥放进解包目录。
2. 只有应用归属和签名授权确认后，才按[官方签名流程](https://developer.fnnas.com/docs/quick-started/app-signing/)在签名机上使用飞牛开发者中心为该开发者签发的有效证书及匹配私钥。申请证书只上传 CSR。已在本机配置证书的持证人先检查 `fnpack cert status`，再在解包目录运行核对过来源和版本的 `fnpack build`，不可使用 `--nosign`。
3. 记录最终 FPK 自己的 SHA-256。工具生成的 `META-INF` 不能手工补写。这里的 `verify.py` 只接受暂存目录和原有调试包，**不验正式签名**。本地证书检查也不能确认平台注销状态或应用归属。仍需按[官方测试说明](https://developer.fnnas.com/docs/quick-started/test-application)对同一份签名包做安装校验和功能验收；任何内容改动均须重新交接、签名、复测。签名不改变当前容器和网络功能的限制。

## 签名机回传后的载荷比对（不验签）

在**独立、可信的复核机**上，使用与送签时相同的已审查源码树和 Python 3.9+。将签名前审核人记录的交接 tar、管理器两个 SHA-256，以及持证人独立交付的最终 FPK 和批准使用的公开证书文件两个 SHA-256 填入以下环境变量。均为 64 位小写十六进制。最后一个是**包内公开证书文件的预期原始字节摘要**，不是 X.509 指纹。不要从待检查包本身反推批准值；没有可信记录时停止。复核机不需要私钥或单独的证书文件。

```sh
python3 -OB packaging/fpk/compare_return.py "$HANDOFF_TAR" "$RETURNED_FPK" \
  --handoff-sha256 "$APPROVED_HANDOFF_SHA256" \
  --manager-sha256 "$TESTED_MANAGER_SHA256" \
  --package-sha256 "$RETURNED_PACKAGE_SHA256" \
  --certificate-sha256 "$APPROVED_CERTIFICATE_FILE_SHA256"
```

工具不联网、不解包到磁盘、不执行包内脚本。它核对交接和回传两份归档、管理器与证书文件的摘要，比较生命周期脚本、配置、向导、图标、界面、管理器和完整的工具包，清单只允许 fnpack 的空格对齐和 `checksum`。只接受当前交接格式与 fnpack 1.3.4 使用的短名 USTAR 子集，FPK 输入、外层解压内容、管理器各限 32 MiB；未压缩的交接 tar 和解压后的应用层各限 80 MiB，工具包限 64 MiB，单个工具限 16 MiB；拒绝未知成员、链接、冲突配置及隐藏尾部内容。只按[官方文档](https://developer.fnnas.com/docs/quick-started/app-signing/)检查三项 `META-INF` 文件的存在性、范围及 JSON 语法，**不解释签名算法，也不核验平台信任关系**。工具、格式或证书字节变化时需重新确认，不手工修改包。

退出码 0 和 JSON 的 `payload_match_only` 仅表示文件内容比对通过；`signature_verified`、`platform_accepted`、`release_authorized` 恒为 `false`。非零时停止交接。回归覆盖无安装能力的合成数据，尚未取得官方签名实包用于兼容性验证。必须另行由飞牛平台验证证书、签名及归属，对具有同一最终摘要的包执行隔离安装、升级、卸载、数据和网络验收。不要用本命令的成功退出码触发发布。

## 不依赖 fnpack 的检查

仓库根目录执行 `bash packaging/fpk/check.sh`。如环境禁止 Unix 套接字，可使用 `bash packaging/fpk/check.sh --offline`，这会明确跳过演示管理器回环检查和 Unix 套接字检查，Go 测试仍可能启动本机模拟服务。需要 Linux x86_64 非 root 用户、支持竞态检测的 Go/C 工具链、Node、Bash、binutils、GNU tar、Python 3.9+ 与下述系统工具。

检查脚本对管理面板 JS 和 Shell 做语法检查，执行 `go vet`、Go 竞态测试、静态编译，在临时目录生成与正式打包相同的文件布局，校验清单及嵌入资源。暂存目录只接受预期的普通文件和目录，拒绝链接、额外目录及不安全的可执行文件权限。这一步不执行 fnpack，不下载固件，不发布 FPK，不启动 LXC、KVM 或调整网桥。默认还会用[临时管理器](../../tools/check-preview.py)验证 LXC 预览、KVM 模拟盘冷备份与重启，再验证本地 Unix 套接字。测试请求只访问本机临时进程。完整 FPK 的双层归档验证由本地构建单独执行。

## 手动安装与签名提示

在隔离、可回滚的 x86-64 fnOS 测试系统，确认已建立可用的应用存储空间。以测试管理员进入 **应用中心 → 手动安装 → 从电脑上传**，选中本次自建并已核对摘要的 FPK。按[飞牛官方测试说明](https://developer.fnnas.com/docs/quick-started/test-application)区分以下提示：

| 应用中心提示 | 处理 |
| --- | --- |
| 未经验证应用安全提示 | 使用 `--nosign` 的本地包可能出现。仅在获准的隔离开发机上核对本次包的来源和摘要，按系统对**这个包**的提示操作。 |
| 安装文件校验失败 | 停止安装，检查证书有效性、注销状态和应用归属，不按普通的未签名提示处理。 |
| 无法校验安装文件 | 停止安装，核对测试机到校验服务的连接。不要关闭签名验证、信任任意来源或更改宿主网络来绕过。 |

安装向导完成后，在应用中心点「打开」。[隔离虚拟机实测记录](../../docs/validation.zh-CN.md)包含 0.1.2 的仪表盘与复测清单。[appcenter-cli](https://developer.fnnas.com/docs/cli/appcentercli) 的交互和手动安装不一定相同；从项目目录安装也不能证明最终 FPK 可用。

## 安装、运行与数据

- 飞牛创建专用包用户，不授予 root、额外用户组、共享目录或开放 API 权限。系统需有 Bash、coreutils、grep、flock、支持 Unix 套接字的 curl 及正常的 Linux /proc。缺少能力时不自动安装、不降级到公共端口。
- **仅管理员可见，无独立管理密钥。** 应用在 `app/ui/config` 中设置 `allUsers=false`，只通过飞牛统一网关 `/app/fnos-router` 对管理员开放；后端校验网关注入的唯一 `X-Trim-Isadmin: true`，并保留管理员会话过期/普通账户被拒绝的提示。首装向导不再收集管理密钥，应用不创建 `management.key` 文件；旧版本遗留的密钥文件不会再被读取或要求。
- 只通过[统一网关](https://developer.fnnas.com/docs/core-concepts/gateway-registration)的 `/app/fnos-router` 进入。管理员入口不可改为普通用户可见。管理器只监听 `TRIM_APPDEST/app.sock`（0600），前端嵌入 Go 二进制。网关需能访问该套接字并注入管理员身份；本包不设置独立管理密钥。若网关或虚拟化访问被拒，请先确认 fnOS 权限模型，不放宽成 0666 或改用 root 运行。
- 业务数据保存在 `TRIM_PKGVAR`，不在安装文件目录。启停、升级及卸载钩子不创建网桥、不改宿主路由、不删除磁盘。日志在 `.manager/manager.log`，每次启动重新写入。**卸载时 fnOS 自身可能删除应用数据目录**，包括导出到本地的包。

### 更新、卸载与失败恢复

先关闭测试来宾，结束写入任务，把要保留的数据备份到应用目录之外并验证可读。**输入确认词不会创建或核验备份。** 从 0.1.6 起，更新与卸载使用不同的确认词。

| 操作 | 确认词格式（不输入尖括号） | 0.1.7 示例 | 1.1.4 候选源码示例 |
| --- | --- | --- | --- |
| 更新 | `UPDATE-<新包版本号>` | `UPDATE-0.1.7` | `UPDATE-1.1.4` |
| 卸载 | `REMOVE-<已装版本号>` | `REMOVE-0.1.7` | `REMOVE-1.1.4` |

按向导要求区分大小写。更新时，旧包兼容项 `BACKUP` 可能由系统预填，**不能代替本次确认，也不是卸载词**。如果本版专用框或旧版唯一确认框已预填，请取消操作。表格仅说明向导和脚本约定，不是发行或卸载成功记录。实测范围见[原位更新记录](../../docs/upgrade.zh-CN.md#版本记录)。

若更新失败、旧版仍显示已安装但入口返回 502，先从应用中心尝试重新启用旧版，并检查原密钥和缓存。若未出现更新向导或备份确认未传给旧版，记录系统和应用版本，不改旧钩子、不关闭校验，也不直接卸载。当前实测结果见[版本验收记录](../../docs/validation.zh-CN.md)。

## 验收边界

用非 root 用户，只对自己刚构建的可信包运行：

```sh
version=$(awk '$1 == "version" {print $3}' packaging/fpk/src/manifest)
pkg="packaging/fpk/dist/fnos-router-$version-x86-preview-unsigned.fpk"
bash packaging/fpk/smoke.sh "$pkg" --offline
bash packaging/fpk/smoke.sh "$pkg" --socket
```

前者在临时目录检查向导输入、密钥权限、重复安装、路径归属、失效 PID、升级及卸载确认。后者额外启动真实管理器，检查本地 Unix 套接字、模拟网关请求、静态资源、密钥和重复启停。两者都不在 NAS 上安装，也不操作任何虚拟机。云端若禁用 Unix 套接字，第二步会失败，不能算作通过。

最后需在隔离的 fnOS 测试机复核：安装向导和权限；管理员入口与普通用户隔离；真实网关转发；无依赖时的提示；重启、升级数据保留与卸载备份；无宿主网络变化。真实来宾接入、桥接回滚、跨机恢复和实际内存占用属于后续独立验收。

## 排查

| 现象 | 先检查什么 |
|---|---|
| 工具指纹不一致 | 停止构建。确认官方版本、Linux amd64 架构及来源，不要直接把报错文件的哈希填入脚本。 |
| 提示前端缺失或已过期 | 重新编译整个 `./cmd/router-manager`，确认使用当前源码中的 HTML、样式和 JS，再打包。 |
| 启动失败、403 或 401 | 查看专用用户权限、套接字和应用日志。403 通常表示未通过网关管理员校验，401 表示独立密钥未通过。不要改成裸 TCP 服务或放宽套接字权限。 |
| 运行路径、锁文件或进程归属异常 | 先在应用中心停止服务，确认安装与数据目录属于本应用，核实是否遗留进程或异常链接。不要手工按 PID 杀进程或删除磁盘。 |
| 检测缺项或显示待确认 | 可能是专用用户无法读取宿主状态，并不一定缺少组件。当前包不会自动安装依赖或申请额外系统组。 |

## 复核送签前后对应的本机工具

签名会改变整包字节。不要把调试包的配对记录移到另一份 FPK 上，也不要删除签名文件来套用调试流程。[两阶段复核](return_inventory.py)按同一份源码树重建管理器和八个程序，核对工具包内容及各自的 SHA-256。它不导出可执行文件、不运行助手、不签名，也不接收任何人声明“已通过”的验收文件。

在可信、只读的完整 Git 检出中，以普通用户运行。使用[独立复核环境](../../docs/helper-pair.zh-CN.md)规定的工具链，选择对应的完整 Git 根树和目标 fnOS 版本。所有文件输入均为绝对路径、本地单链接普通文件；使用私有目录。核准值来自独立渠道，不从待检文件自行反推。

1. **送签前。** 确认构建机交接的 tar、测试过的管理器和批准源码树。审核人在独立环境重建，核对下面输出的清单。用单独保存的原始输出文件（含末尾换行）的 SHA-256 作为第二步的 BEFORE_SHA；不要从接收的回传材料中读取这一值。

~~~sh
python3 -IB packaging/fpk/return_inventory.py before "$TREE" "$TARGET" \
  "$HANDOFF_TAR" "$APPROVED_HANDOFF_SHA256" "$TESTED_MANAGER_SHA256"
~~~

2. **持证人回传后。** 分别取得回传整包的摘要和经独立确认的包内公开证书文件摘要。第二步重新构建、重算第一步的完整清单，核对后才比较最终 FPK 载荷。不读取私钥。使用与送签前相同的构建环境和相同的 tar。

~~~sh
python3 -IB packaging/fpk/return_inventory.py after "$TREE" "$TARGET" \
  "$HANDOFF_TAR" "$APPROVED_HANDOFF_SHA256" "$TESTED_MANAGER_SHA256" \
  "$BEFORE_SHA" "$RETURNED_FPK" "$RETURNED_PACKAGE_SHA256" "$APPROVED_CERTIFICATE_FILE_SHA256"
~~~

`source_bytes_only`、`returned_payload_only` 分别表示源文件与交接内容匹配、回传内容与前次重建匹配。`bundledToolSha256` 列出本机核对、采样、首盘、冷备、OVS 检查、[隔离接入工作进程](../../cmd/router-lxc-ovs-worker/README.md)、未决记录检查和插件检查的参考摘要，未授权安装任何一个。

清单 v3 用 `operatorKitSha256` 绑定整份工具包，`bundledToolSha256` 替代旧的外置摘要字段。标准 OVS 工作进程只是未登记的参考字节，调试配对目录不导出它。摘要不能代替受控构建身份和独立部署复核。旧 v1/v2 清单不能用于 v3 回传检查，请重新执行第一步。

`verify.py` 的 `package_structure_only` 只核对内容和文件属性，不执行安装、服务启停或接桥。树、工具链、目标、交接文件或助手变化都须重新审核。

`return_inventory.py` 退出码 2 为用法错误，3 为拒绝；异常或无输出时停止。即使退出码是 0，平台验签、实际安装、运行和放行也都没有得到证明。仍须独立核实开发者归属、证书与[同包验收](../../docs/production-acceptance.zh-CN.md)，不得自动发布。
