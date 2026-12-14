# 只接本机的 Incus 离线执行器

这是给**独立、受约束的管理员执行器**使用的 Go 库，不是面板的通用 Incus 代理。普通 FPK 不应获得 Incus 管理套接字权限。测试使用内存中的 REST 应答和断线注入，**不能据此声称在飞牛上跑通了容器、iStoreOS 或 OpenClash**。

本模块只做四件事：从管理员已经核验并导入本机的完整镜像指纹**创建关机实例**，**检查**受管实例，**离线启动**，以及**正常关机**。没有删除、强停、联网、执行来宾命令、自动装依赖或改权限的接口。

## 必须提前具备的条件

- Linux 本机单节点 Incus，标准路径 `/var/lib/incus/unix.socket`。检查目录和套接字所有者与权限、连接对端 `SO_PEERCRED`、`auth=trusted`、服务端身份及 API 扩展。拒绝集群、远端、用户套接字、重定向和代理。只与本机守护进程通信不代表该进程本身没有网络权限。
- 预先存在专用项目 `fnos-router`，由同一个可信执行器排他管理。必须设置 `restricted=true`、`restricted.containers.privilege=isolated`、`restricted.devices.nic=block`，并开启本项目的 `features.images`、`features.profiles`、`features.storage.volumes`。不允许放宽低层配置、嵌套、设备直通或绑定宿主目录。**不要为让检查通过而修改生产项目**。
- 管理员预先选定的本地存储池（`dir`、`btrfs`、`lvm` 或 `zfs`），状态 `Created`。只使用池中的根盘，不能额外挂载目录、卷、TUN、代理或网卡。池后端和可用空间仍需独立核验。
- 本项目内的本机架构容器镜像（`x86_64` 或 `aarch64`），完整 64 位小写 SHA-256，非 OCI、非自动缓存、无远端更新来源。指纹是 **Incus 镜像**的指纹，不是任一 rootfs 包的摘要。调用方必须独立验证发布者、签名、镜像内容和来源；本库只核实守护进程返回的指纹，不为来源背书。
- 支持非特权、隔离的 UID/GID 映射，每类 65536 个 ID；申请 1 个 CPU、512 MiB 内存上限和 256 个进程上限。这里检查的是配置，不是内核实际资源用量。来宾只允许 `lo`，不能依赖默认 LAN、软件桥或额外虚拟接口来完成启动。即使只是来宾内部自建的接口也会触发保守拒绝。

## 调用约定

1. 通过本地管理员策略核定镜像和池，调用 `Reserve(fingerprint, pool)`。名称为 `fnos-router-<随机 32 位小写十六进制 ID>`。绝不能从 HTTP 直接接收 `Record` 或操作路径。
2. 由执行器在排他锁内，将 `Record` 和待处理动作以私有权限、不可覆盖方式持久化，确保文件和目录同步落盘。记录含随机密钥，不进日志、浏览器或迁移清单。只将与项目、名称、池和镜像绑定的 HMAC 标记作为 `user.fnos-router.owner` 发送给 Incus。标记本身不是持有密钥的证明；仍须匹配独立保存的 UUID。
3. 持锁调用 `CheckCreate(ctx, r)`，在写入待处理标记前只读检查服务、项目、镜像、池、实例名和根卷，失败则不触发写操作。成功后先记录待处理动作，`CreateOffline(ctx, r)` 重新核实上述条件后，仅提交一次不启动的创建请求。`profiles: []` 必须显式存在，以免套用镜像关联或默认 profile。完成后重新核验本机项目、实例局部及展开配置、根盘、UID/GID、UUID、状态和 PID。只有确认关机成功才将返回的 `Status.UUID` 写入 `r.UUID` 并原子持久化，再清除待处理标记。
4. `Inspect(ctx, r)` 只读，未绑定 UUID 时只能用于核查，不能自动领养。只有已绑定 UUID 才能 `StartOffline(ctx, r)` 或 `Stop(ctx, r)`；每次修改前同样需持久化待处理标记。只允许从完全关机状态启动；正常关机使用正超时且不强制，已关机直接返回。
5. `ErrRolledBack` 仅表示启动任务明确完成，但运行网络不是可核实的单一回环，随后重新核验归属并确认正常关机。**不代表删除实例或恢复磁盘**。若发现配置、身份或状态变化，未必能安全关机。
6. `errors.Is(err, incuslocal.ErrUncertain)`、执行器崩溃、写盘失败或无法读回时保留记录和待处理动作，停止后续写操作，先由管理员复核。仅轮询受校验的任务 ID，不重放原操作，不自动删除、取消任务或强停。客户端内存隔离不跨进程；重建客户端、只读检查成功或看到同名前缀都不能自动解除隔离。

Incus 的状态更新按实例名寻址，不能把先读后写视为原子比较交换。不得允许其他管理端在检查与执行之间重命名、替换或修改目标。需要多控制器协作、有额外设备或已联网的实例，不属于这条离线路径。

## 本地验收入口（不随 FPK 安装）

可用 `go build -o router-offline ./cmd/router-offline` 构建实验性命令，并用 `./router-offline --help` 查看命令。真正操作只能由隔离 Linux 测试机的本地管理员执行。命令把私有身份记录和待处理动作分别同步写入专属目录；重启或超时后如仍有待处理记录，只允许只读检查，不会猜测上一个动作结果或自动清除标记。不能把此命令放进网页、给普通用户授权或设为 setuid。[独立 Debian 实测](../../docs/offline-incus.zh-CN.md#复测确认正常关机)中，首轮工具没能确认 OpenWrt 已关机；修订后在独立副本完成启停，未清除或重放首轮的待处理动作。

## 回归与依据

```bash
go test -race -count=1 ./internal/incuslocal
go vet ./internal/incuslocal
```

覆盖完整模拟生命周期、冲突、重定向、截断或过大响应、异步任务错配、丢包与超时、重入、保护配置、展开设备漂移、非回环回滚和回滚前被替换。上述单元测试不连接真实 Incus、不调整宿主网络，也不包含真实 ARM 运行验证。

上游依据：[本机 REST 与异步任务](https://linuxcontainers.org/incus/docs/main/rest-api/)、[项目限制](https://linuxcontainers.org/incus/docs/main/reference/projects/)、[实例选项](https://linuxcontainers.org/incus/docs/main/reference/instance_options/)、[创建时的 profile 选择](https://github.com/lxc/incus/blob/stable-6.0/cmd/incusd/instances_post.go)、[状态更新和关机超时](https://github.com/lxc/incus/blob/main/cmd/incusd/instance_state.go)、[UID/GID 映射](https://github.com/lxc/incus/blob/main/internal/server/instance/drivers/driver_lxc.go)。
