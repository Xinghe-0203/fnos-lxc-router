# 手动管理员包：飞牛网关访问与本机受限检查

**适用对象：**在隔离环境自行验证、手动安装的 fnOS x86_64 管理员。它请求 root 权限，不适用于普通应用商店上架。没有独立的管理 TCP 端口，但只要飞牛管理页能从外部访问，网关仍可能对外可达。**“不额外开端口”不等于“只有本机能访问”。**

[飞牛应用模型](https://github.com/FNOSP/fnos-developer-skill/blob/main/references/package-model.md)列出了包账户、脚本运行账户、生命周期与统一网关约定；[安全审查清单](https://github.com/FNOSP/fnos-developer-skill/blob/main/references/security-review.md)要求控制特权范围。它们不是对任一具体系统版本可用性或安全性的承诺。构建成功也不代表应用中心会接受、保留额外文件并按预期分配权限。

## 安装后谁在做什么

| 组件 | 身份与入口 | 能做什么 |
| --- | --- | --- |
| 外层 `cmd/main`、`cmd/router-root-ctl` | fnOS 生命周期钩子，root，**不监听** | 验证安装身份、确认词、程序摘要及私有记录；调用降权启动器并管理观察器 |
| `app/server/router-manager` | 独立包账户 `fnos-router`，`TRIM_APPDEST/app.sock`，0600 | 飞牛统一网关 `/app/fnos-router`；保留管理员身份与独立管理密钥检查 |
| 外层 `cmd/router-root-service` | root，本机 Unix 消息套接字 `/run/fnos-router/control.sock`，0660，父目录 0710 | 仅向已匹配的管理器返回 LXC、OVS 程序及存储布局检查；不接收路径、命令或网络配置 |
| `app/server/operator-kit.tar` | 数据文件，不可直接执行 | 同版本的八件独立工具。生命周期脚本不会在宿主自动解开、授权或执行 |

管理器启动前以 `setpriv` 切换到指定非零 UID、GID，清空附加组和能力，并禁止再次取得新特权。先由包用户核对管理器文件，再由观察器核验运行中的内核进程映像、凭据与出生时间。网关、应用数据和包用户持有的 PID 不赋予 root 操作权限。root 不会向网页或包用户给出的 PID 发信号。

**范围限制：**检查到程序文件并不表示能成功启动容器、加入 OVS、分配独立 IP 或转发流量。此观察器不会创建、启停或改动来宾，不负责批准 OVS 端口，也不替代 iStoreOS 镜像、OpenClash 插件及内核的可信来源核验。依赖、密钥、根盘、订阅和个人数据均不随包嵌入。涉及真实宿主的独立审批及测试仍需另行完成。

## 离线构建与交接

从经审查的源码树开始，按[普通包构建说明](README.md#本地构建)准备 Go、GNU tar、其他本地工具及同一版本的管理器。使用非 root 构建账户。以下命令只选择明确标名的手动模式，不改变默认构建：

```sh
MANAGER=packaging/fpk/.work/router-manager
go test -race -count=1 ./packaging/fpk ./cmd/router-root-service ./internal/lxcroot
python3 -IB packaging/fpk/test_manual_profile.py
bash packaging/fpk/build-manual.sh "$MANAGER" --check-offline
bash packaging/fpk/build-manual.sh "$MANAGER" --prepare-signer
```

- `--check-offline`：对标准包运行非特权离线检查，再重编外层命令，检查手动包结构、脚本语法和拒绝非 root 调用。不会运行 root 进程、创建真实监听器或改动网络。Go 用例会在临时目录执行普通账户的配置、停止及拒绝流程，模拟双进程状态转换；不能代替实机验收。
- `--prepare-signer`：生成权限 0600、规范化的 `fnos-router-manual-signer-input.*.tar`。记录 Git 根树、工具链、交接文件及构建输出中管理器、控制器、观察器的 SHA-256。由审核人在独立可信环境从同一源码重编，对照交接文件及三项程序摘要。只有符合审查记录的交接材料才能交给有权签名的人。私钥不进入仓库或构建目录。
- 仅在本机构建调试包时使用 `bash packaging/fpk/build-manual.sh "$MANAGER" --build-unsigned`。它固定校验官方 fnpack 1.3.4 Linux amd64，产物为 `packaging/fpk/dist/fnos-router-<版本>-x86-manual-unsigned.fpk` 和独立摘要记录。**不能把 `--nosign` 产物当作正式包分发或发布。**

正式交接按[签名流程](README.md#签名前交接不生成安装包)办理，但必须使用本页的**手动包交接 tar** 和下列专用对照命令。审核时在可信源码树上以普通用户运行，填入此前独立记录的绝对路径和小写十六进制摘要；不能从待检查包自身反推批准值：

```sh
python3 -IB packaging/fpk/compare_manual.py "$HANDOFF_TAR" "$RETURNED_FPK" \
  --handoff-sha256 "$TAR_SHA" --package-sha256 "$FPK_SHA" \
  --manager-sha256 "$MANAGER_SHA" --controller-sha256 "$CONTROLLER_SHA" \
  --service-sha256 "$SERVICE_SHA" --certificate-sha256 "$CERT_FILE_SHA"
```

最后一项为批准使用的**公开证书文件原始字节**摘要，不是证书指纹。仅比对本地调试包时，把最后一项及其值换成单独的 `--local-unsigned`。两种模式不混用。对照读取受限的归档成员，核对外层程序、钩子与权限、内层管理器、资源和工具包，不执行候选文件。结果 `manual_payload_match_only` 或 `local_unsigned_match_only` 只说明字节对应，不验证签名、证书状态、安装成功或放行条件。

## 交给隔离飞牛测试机的核对顺序

1. **事先核准。** 先由管理员确认包来源、签名、测试机、独立管理通路和备份。不要在运行生产业务的 NAS 上首次测试。手动包和普通包的应用 ID 均为 `fnos-router`，不并装，不支持覆盖普通包来获取 root。新装需从安装向导明确确认 `LOCAL-ROOT-<版本>`。确认词是操作提示，不是认证密钥。
2. **先核实宿主。** 确认应用中心能保留外层 `/var/apps/fnos-router/cmd` 的两个 ELF，并在执行任何特权脚本前保护整个目录和各级祖先。要求 root 所有且非组/其他可写，特权程序为 0755 的 root:root 单链接常规文件。生命周期脚本须以真实 root 身份执行；`TRIM_UID/GID` 则必须是独立、非零的包账户标识，不能与 `TRIM_RUN_UID/GID` 混淆。静态控制器需要本机账户和组记录可见；仅通过外部账户服务提供时可能不能识别。另需检查 `/usr/bin/setpriv`、Bash、curl、flock、procfs 和本机命名空间。
3. **确认数据及网关权限。** 包账户须能在自己的数据目录保存私有记录，并在目标目录建立 `app.sock`。若不可写、框架不允许 root 配置、账户缺失或系统不保留外层程序，停止测试，记录版本与错误。不要递归改属主、开放权限、把观察器挪入可写目录或改用 TCP。
4. **核对启动。** 先检查包账户管理器，再检查观察器。核实管理器四组身份、无附加组、能力清空、禁止新增权限；观察器仅有上述 Unix 入口。验证无管理员身份的请求被拒绝、无独立管理密钥不能执行受保护操作，记录三个检查项及不可用时的提示。核对未新增管理 TCP 监听、默认路由及 OVS 状态未改变。不要把口令、管理密钥、令牌或订阅写入报告。
5. **核对停止、重启与维护。** 包用户启动器先核对管理器本轮正常停止回执。观察器随已绑定进程离开而退出；控制器同时要求对应进程退出、本轮私有记录为完整的 `ready` / `stopped` 两行、文件锁释放、套接字消失。维护前另行确认来宾状态与独立备份。升级需按向导完成备份、本版本更新和本机权限确认；卸载需本版本独立确认。没有回执或身份变化时不得继续更新和卸载。

控制器仅在显式新装时建立 `/var/lib/fnos-router/service`（root:root，0700），保存 0600 的登记记录与本轮状态。此处不存管理密钥。卸载后保留已退出标记；`/run/fnos-router` 可能保留空目录。若发生异常中断、状态为 `launching`、重装时组号发生改变或仍有旧套接字，保留现场，先由独立管理员核实两进程及目录归属。若记录是 `drained`，只允许显式停止并重新核对双层回执后再完成清理；证据缺失时继续拒绝。不要手动伪造回执、清锁、强制终止或递归删除目录来绕过检查。
