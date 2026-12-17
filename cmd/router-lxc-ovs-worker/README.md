# OVS 单轮接入与撤回工作进程

**适用范围：已独立授权、双向阻断的隔离验收。** FPK 只归档未预置授权公钥的标准构建，不安装或启动此进程。它不接受面板请求、网桥名、路径、私钥或任意 OVSDB 请求。直接运行标准构建时退出码为 `3`。即使一轮观测和撤回完整，也保留待核查状态，不能用退出码判断已接通、解除隔离或自动重试。长期运行和正向转发不在本程序职责内。

## 由谁启动

1. [原持有方](../../internal/lxcnic/activation_launch_owner_linux.go)只能在同一代次、仍持有原始描述符的交接回调中启动它。持有方检查专用工作文件 `/usr/libexec/fnos-lxc/router-lxc-ovs-worker` 的归属、权限和预先批准的 SHA-256，从已打开的同一 inode 执行。监督进程在匿名管道上等待；初始进程没有命令参数、环境变量或签名句柄。
2. [准入记录](../../internal/lxcnic/activation_launch_grant_linux.go)绑定本次启动、机器本次引导标识、实例、端点、持有权转交、监督 PID 与出生时间、各服务程序身份、独立隔离计划及其账本。受控构建在 `fnos-router/internal/lxcnic.nativeTrust` 固定持有方、隔离方、复核方、批准方的四把不同 Ed25519 **公钥**，按该顺序各 64 个小写十六进制字符无分隔拼接。常规构建留空；不从运行时文件、套接字或环境获取信任根。四方必须分别同意同一计划；此步骤不能代替后续两次独立确认。
3. 预先准备由 root 独占、模式 0700 的 `/run/fnos-lxc-ovs` 和 `/var/lib/.fnos-lxc-ovs-archive`。祖先不得为符号链接，必须由 root 持有且不可被组或其他人写入。每轮另建监督 PID 专属目录；授权文件 `launch.v1` 只写一次。所有独立服务就绪后，原持有方才放行监督进程。监督进程与协调子进程各自[复核启动记录](../../internal/lxcnic/activation_launch_worker_linux.go)，不采信管道传来的摘要作为授权。
4. [连接实现](../../internal/lxcnic/activation_launch_transport_linux.go)为持有证明和逐次决策使用不同的 Unix 顺序包连接。主动端与服务端核对进程凭据、可执行文件、命名空间、消息凭据和接收状态。服务方依据监督者保留的内核 PID 句柄、两条匿名管道和直接父子关系独立确定协调器，而非根据请求中自报的 PID。要求同一宿主 PID 命名空间和访问原进程 `/proc` 信息的能力，缺失时拒绝，不回退为按名称选进程。相关 Linux 接口：[clone(2)](https://man7.org/linux/man-pages/man2/clone.2.html)、[unix(7)](https://man7.org/linux/man-pages/man7/unix.7.html)。
5. 协调器仅能提交单次受限插入，监督者仅能按本次归属和回执撤回。两者都需要当前的双重保管证明与独立复核。协调器失联不等于退出回执；不能确定目标时不猜测、不重发、保留阻断。监督者在独立目录保存并回读本轮读回档案，隔离方再核验档案摘要后才能签署留存确认。

## 尚需独立安装与实测

- 工作进程不能代替外部服务。安装方仍须提供同代次创建时的原始端点、可验证的原生保管者、独立隔离与管理链路见证、外部持续阻断、两个复核主体及各自批准的身份和密钥。不得把一个程序、一个密钥或调用方自行声明的布尔值当成这些角色。
- 需要在隔离的 fnOS 测试环境中核验真实双向阻断、原始进程身份和服务端通道、同代次 OVSDB 读写、精确撤回、失联保持阻断、管理链路不变及留存证据。离线测试和交叉构建不能替代这些结果。见[接入边界](../../internal/lxcnic/activation.zh-CN.md)和[只读准备检查](../router-lxc-ovs-lab/README.md)。
- 离线回归：`go test -race -vet=all -count=1 -run '^Test(NativeLaunch|NativeGuardian|StockWorker)' ./internal/lxcnic ./internal/ovscontain ./cmd/router-lxc-ovs-worker`。测试使用隔离临时目录、单元测试中的合成签名、未联网的普通子进程和匿名管道，不装入服务密钥，也不操作实际网桥。
